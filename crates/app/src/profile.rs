//! Saved profiles (decision 0010 §12): `profiles.json`, in the platform's config directory,
//! versioned by its `schema` field and migrated forward on load. A profile holds what
//! `client::Config` needs except its secrets, which it refers to by [`SecretId`]; it can be
//! exported to and imported from the node config file of decision 0015 §17, without secrets.
//!
//! The file is the user's, but it is read as if it were not: strictly (unknown fields refused),
//! within a size cap and per-field bounds, and refused, not downgraded, when its schema is newer
//! than this build's. It is written private to its owner (`fsperm::replace_private`).

use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;
use std::time::Duration;

use chisel_core::control::{hides_or_moves_text, safe_text};
use chisel_core::duration::parse_duration;
use chisel_core::remote::{Remote, decode_remote};
use chisel_rs::client;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::secrets::Secret;

/// The schema this build writes.
pub const SCHEMA: u32 = 2;

/// The largest profile file, or node config to import, that is read.
pub const MAX_FILE_BYTES: usize = 1 << 20;

/// The most profiles a file holds.
pub const MAX_PROFILES: usize = 256;

/// The most remotes, and headers, a profile holds.
pub const MAX_REMOTES: usize = 256;
pub const MAX_HEADERS: usize = 64;

/// The longest text field (a URL, a path, a header value), in bytes.
pub const MAX_TEXT: usize = 2048;

/// The longest profile name shown, in characters.
pub const MAX_NAME: usize = 200;

/// The longest profile id.
pub const MAX_ID: usize = 64;

/// Why a profile file, or a profile, was refused.
#[derive(Debug)]
pub enum ProfileError {
    /// Larger than [`MAX_FILE_BYTES`]: not read.
    TooLarge,
    /// Written by a newer build, in this schema: refused rather than read as an older one.
    FutureSchema(u32),
    /// Malformed, out of bounds, or holding what a profile may not.
    Invalid(String),
    /// A secret the profile refers to was not given.
    MissingSecret(SecretId),
    /// The file could not be read or written.
    Io(std::io::Error),
}

impl std::fmt::Display for ProfileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProfileError::TooLarge => {
                write!(f, "profile file is larger than {MAX_FILE_BYTES} bytes")
            }
            ProfileError::FutureSchema(n) => write!(
                f,
                "profile file has schema {n}, newer than this build's {SCHEMA}: update the app"
            ),
            ProfileError::Invalid(why) => write!(f, "invalid profile: {why}"),
            ProfileError::MissingSecret(id) => write!(f, "secret {id} is not available"),
            ProfileError::Io(e) => write!(f, "profile file: {e}"),
        }
    }
}

impl std::error::Error for ProfileError {}

fn invalid(why: impl Into<String>) -> ProfileError {
    ProfileError::Invalid(why.into())
}

/// Where a secret a profile refers to is stored: `chisel-rs/profile/<id>/<what>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecretId {
    profile: String,
    what: SecretKind,
}

/// Which of a profile's secrets.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SecretKind {
    /// The `--auth` password of `user`.
    Auth,
    /// The proxy's password, for `proxy_user`.
    Proxy,
    /// The identity private key.
    Identity,
    /// The value of the header of this name.
    Header(String),
}

impl SecretId {
    pub fn new(profile: &str, what: SecretKind) -> SecretId {
        SecretId {
            profile: profile.to_owned(),
            what,
        }
    }

    /// The profile it belongs to.
    pub fn profile(&self) -> &str {
        &self.profile
    }

    pub fn kind(&self) -> &SecretKind {
        &self.what
    }
}

impl std::fmt::Display for SecretId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "chisel-rs/profile/{}/", self.profile)?;
        match &self.what {
            SecretKind::Auth => f.write_str("auth"),
            SecretKind::Proxy => f.write_str("proxy"),
            SecretKind::Identity => f.write_str("identity"),
            SecretKind::Header(name) => write!(f, "header/{name}"),
        }
    }
}

/// Where a profile's engine runs (decision 0010 §4, engine hosts).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EngineHost {
    /// In the app's own process.
    #[default]
    InProcess,
    /// In the daemon, which keeps running when the app quits.
    Daemon,
}

/// A header sent with the WebSocket upgrade: its value in the profile, or, when `secret`, in
/// the secret store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub name: String,
    pub value: Option<String>,
    pub secret: bool,
}

impl Header {
    pub fn plain(name: impl Into<String>, value: impl Into<String>) -> Header {
        Header {
            name: name.into(),
            value: Some(value.into()),
            secret: false,
        }
    }

    /// A header whose value is a secret, stored apart.
    pub fn secret(name: impl Into<String>) -> Header {
        Header {
            name: name.into(),
            value: None,
            secret: true,
        }
    }
}

/// TLS settings for an `https://` server: `client::TlsConfig`, where `key` is a file path.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    pub skip_verify: bool,
    pub ca: String,
    pub cert: String,
    pub key: String,
    pub server_name: String,
}

/// A remote as a structured mapping: the fields of Go's `settings.Remote`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mapping {
    pub local_host: String,
    pub local_port: String,
    pub local_proto: String,
    pub remote_host: String,
    pub remote_port: String,
    pub remote_proto: String,
    pub socks: bool,
    pub udpsocks: bool,
    pub reverse: bool,
    pub stdio: bool,
}

impl Mapping {
    /// A remote string, as `chisel client` takes it.
    pub fn parse(remote: &str) -> Result<Mapping, String> {
        decode_remote(remote)
            .map(Mapping::from)
            .map_err(|e| format!("remote {:?}: {e}", safe_text(remote, MAX_NAME)))
    }

    /// A mapping in its JSON form.
    pub fn deserialize_json(value: &Value) -> Result<Mapping, String> {
        Mapping::deserialize(value).map_err(|e| e.to_string())
    }

    /// The remote string the engine is given: Go's `Remote.Encode`.
    pub fn encode(&self) -> String {
        self.to_remote().encode()
    }

    fn to_remote(&self) -> Remote {
        Remote {
            local_host: self.local_host.clone(),
            local_port: self.local_port.clone(),
            local_proto: self.local_proto.clone(),
            remote_host: self.remote_host.clone(),
            remote_port: self.remote_port.clone(),
            remote_proto: self.remote_proto.clone(),
            socks: self.socks,
            udpsocks: self.udpsocks,
            reverse: self.reverse,
            stdio: self.stdio,
        }
    }

    /// The mapping is one Go would make: its encoding decodes back to it.
    fn check(&self) -> Result<(), String> {
        match decode_remote(&self.encode()) {
            Ok(back) if Mapping::from(back.clone()) == *self => Ok(()),
            _ => Err(format!(
                "mapping {:?} is not a valid remote",
                safe_text(&self.encode(), MAX_NAME)
            )),
        }
    }
}

impl From<Remote> for Mapping {
    fn from(r: Remote) -> Mapping {
        Mapping {
            local_host: r.local_host,
            local_port: r.local_port,
            local_proto: r.local_proto,
            remote_host: r.remote_host,
            remote_port: r.remote_port,
            remote_proto: r.remote_proto,
            socks: r.socks,
            udpsocks: r.udpsocks,
            reverse: r.reverse,
            stdio: r.stdio,
        }
    }
}

/// A saved link: what `client::Config` needs, with its secrets referred to, not held.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// A plain name (`[a-z0-9-]`, from a letter or digit), unique in the file.
    pub id: String,
    /// The name shown.
    pub name: String,
    pub server: String,
    /// The server's pinned SHA256 fingerprint; empty until the user confirms one.
    pub fingerprint: String,
    /// The `--auth` user; its password is the [`SecretKind::Auth`] secret.
    pub user: Option<String>,
    /// An HTTP CONNECT or SOCKS5 proxy URL, without credentials.
    pub proxy: String,
    /// The proxy's user; its password is the [`SecretKind::Proxy`] secret.
    pub proxy_user: Option<String>,
    pub headers: Vec<Header>,
    pub tls: Tls,
    pub remotes: Vec<Mapping>,
    /// The SSH keepalive, as a Go duration; `None` for the default.
    pub keepalive: Option<String>,
    pub extended: bool,
    pub require_pq: bool,
    /// Whether an identity key is saved (the [`SecretKind::Identity`] secret).
    pub identity: bool,
    pub auto_connect: bool,
    pub engine_host: EngineHost,
}

impl Profile {
    /// A profile with only its server set.
    pub fn new(id: &str, name: &str, server: &str) -> Profile {
        Profile {
            id: id.into(),
            name: name.into(),
            server: server.into(),
            fingerprint: String::new(),
            user: None,
            proxy: String::new(),
            proxy_user: None,
            headers: Vec::new(),
            tls: Tls::default(),
            remotes: Vec::new(),
            keepalive: None,
            extended: false,
            require_pq: false,
            identity: false,
            auto_connect: false,
            engine_host: EngineHost::InProcess,
        }
    }

    /// The secrets this profile refers to, in a fixed order.
    pub fn secret_ids(&self) -> Vec<SecretId> {
        let id = |what| SecretId::new(&self.id, what);
        let mut ids = Vec::new();
        if self.user.is_some() {
            ids.push(id(SecretKind::Auth));
        }
        if self.proxy_user.is_some() {
            ids.push(id(SecretKind::Proxy));
        }
        if self.identity {
            ids.push(id(SecretKind::Identity));
        }
        for h in self.headers.iter().filter(|h| h.secret) {
            ids.push(id(SecretKind::Header(h.name.clone())));
        }
        ids
    }

    /// The client's settings, with `secrets` filled in; each one the profile refers to must be
    /// there.
    pub fn to_client_config(
        &self,
        secrets: &[(SecretId, Secret)],
    ) -> Result<client::Config, ProfileError> {
        self.check()?;
        let get = |what: SecretKind| {
            let id = SecretId::new(&self.id, what);
            secrets
                .iter()
                .find(|(have, _)| *have == id)
                .map(|(_, s)| s.expose())
                .ok_or(ProfileError::MissingSecret(id))
        };
        let mut config = client::Config::default();
        config.server = self.server.clone();
        config.fingerprint = self.fingerprint.clone();
        config.remotes = self.remotes.iter().map(Mapping::encode).collect();
        if let Some(user) = &self.user {
            config.auth = format!("{user}:{}", get(SecretKind::Auth)?);
        }
        config.proxy = match &self.proxy_user {
            Some(user) => with_userinfo(&self.proxy, user, get(SecretKind::Proxy)?),
            None => self.proxy.clone(),
        };
        for h in &self.headers {
            let value = match &h.value {
                Some(v) if !h.secret => v.clone(),
                _ => get(SecretKind::Header(h.name.clone()))?.to_owned(),
            };
            config.headers.push((h.name.clone(), value));
        }
        if self.identity {
            config.identity = get(SecretKind::Identity)?.to_owned();
        }
        config.tls.skip_verify = self.tls.skip_verify;
        config.tls.ca = self.tls.ca.clone();
        config.tls.cert = self.tls.cert.clone();
        config.tls.key = self.tls.key.clone();
        config.tls.server_name = self.tls.server_name.clone();
        if let Some(keepalive) = self.keepalive() {
            config.keepalive = keepalive;
        }
        config.extended = self.extended;
        config.require_pq = self.require_pq;
        Ok(config)
    }

    fn keepalive(&self) -> Option<Duration> {
        self.keepalive
            .as_deref()
            .and_then(|k| parse_duration(k).ok())
    }

    /// Everything a profile must be, whoever wrote it.
    fn check(&self) -> Result<(), ProfileError> {
        check_id(&self.id)?;
        let texts = [
            ("name", self.name.as_str()),
            ("server", &self.server),
            ("fingerprint", &self.fingerprint),
            ("user", self.user.as_deref().unwrap_or("")),
            ("proxy", &self.proxy),
            ("proxy user", self.proxy_user.as_deref().unwrap_or("")),
            ("TLS CA", &self.tls.ca),
            ("TLS certificate", &self.tls.cert),
            ("TLS key", &self.tls.key),
            ("TLS server name", &self.tls.server_name),
            ("keepalive", self.keepalive.as_deref().unwrap_or("")),
        ];
        for (what, text) in texts {
            check_text(what, text)?;
        }
        if self.name.chars().count() > MAX_NAME {
            return Err(invalid(format!(
                "name is longer than {MAX_NAME} characters"
            )));
        }
        if self.server.is_empty() {
            return Err(invalid("no server"));
        }
        if has_userinfo(&self.proxy) {
            return Err(invalid(
                "the proxy URL holds credentials: save them as the proxy user and password",
            ));
        }
        if let Some(k) = &self.keepalive {
            parse_duration(k).map_err(|e| invalid(format!("keepalive: {e}")))?;
        }
        if self.headers.len() > MAX_HEADERS {
            return Err(invalid(format!("more than {MAX_HEADERS} headers")));
        }
        for h in &self.headers {
            check_header_name(&h.name)?;
            match (&h.value, h.secret) {
                (Some(v), false) => check_text("header value", v)?,
                (None, true) => {}
                _ => {
                    return Err(invalid(format!(
                        "header {}: a secret header holds no value, a plain one holds one",
                        h.name
                    )));
                }
            }
        }
        if self.remotes.len() > MAX_REMOTES {
            return Err(invalid(format!("more than {MAX_REMOTES} remotes")));
        }
        for m in &self.remotes {
            for text in [&m.local_host, &m.local_port, &m.local_proto] {
                check_text("remote", text)?;
            }
            for text in [&m.remote_host, &m.remote_port, &m.remote_proto] {
                check_text("remote", text)?;
            }
            m.check().map_err(invalid)?;
        }
        Ok(())
    }
}

/// `[a-z0-9][a-z0-9-]*`, at most [`MAX_ID`] long: safe in a secret's name and a file name.
fn check_id(id: &str) -> Result<(), ProfileError> {
    let plain = id.len() <= MAX_ID
        && id
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if plain {
        Ok(())
    } else {
        Err(invalid(format!(
            "id {:?} is not a plain name ([a-z0-9-], at most {MAX_ID})",
            safe_text(id, MAX_ID + 1)
        )))
    }
}

/// Within [`MAX_TEXT`], with nothing that hides or moves text.
fn check_text(what: &str, text: &str) -> Result<(), ProfileError> {
    if text.len() > MAX_TEXT {
        return Err(invalid(format!("{what} is longer than {MAX_TEXT} bytes")));
    }
    if text.chars().any(hides_or_moves_text) {
        return Err(invalid(format!(
            "{what} {:?} holds a control or invisible character",
            safe_text(text, MAX_NAME)
        )));
    }
    Ok(())
}

/// An HTTP token (RFC 9110 §5.6.2), at most 128 bytes.
fn check_header_name(name: &str) -> Result<(), ProfileError> {
    let token = !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
    if token {
        Ok(())
    } else {
        Err(invalid(format!(
            "header name {:?} is not a token",
            safe_text(name, MAX_NAME)
        )))
    }
}

/// The URL's authority holds `user[:pass]@`.
fn has_userinfo(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    authority.contains('@')
}

/// `url` with `user:pass@` before its host, both percent-encoded.
fn with_userinfo(url: &str, user: &str, pass: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("http", url));
    format!(
        "{scheme}://{}:{}@{rest}",
        encode_userinfo(user),
        encode_userinfo(pass)
    )
}

/// Percent-encodes all but RFC 3986's unreserved characters.
fn encode_userinfo(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// The profile file.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Profiles {
    profiles: Vec<Profile>,
}

/// The file in this schema.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    schema: u32,
    profiles: Vec<Profile>,
}

impl Profiles {
    /// The file's content, migrated to this schema.
    pub fn parse(bytes: &[u8]) -> Result<Profiles, ProfileError> {
        if bytes.len() > MAX_FILE_BYTES {
            return Err(ProfileError::TooLarge);
        }
        let value: Value =
            serde_json::from_slice(bytes).map_err(|e| invalid(format!("not JSON: {e}")))?;
        let schema = value
            .get("schema")
            .and_then(Value::as_u64)
            .ok_or_else(|| invalid("no schema"))?;
        let profiles = match schema {
            1 => v1::migrate(value)?,
            2 => {
                File::deserialize(value)
                    .map_err(|e| invalid(e.to_string()))?
                    .profiles
            }
            n => match u32::try_from(n) {
                Ok(n) if n > SCHEMA => return Err(ProfileError::FutureSchema(n)),
                _ => return Err(invalid(format!("unknown schema {n}"))),
            },
        };
        let mut file = Profiles::default();
        for profile in profiles {
            file.insert(profile)?;
        }
        Ok(file)
    }

    /// The file at `path`; an empty store when there is none.
    pub fn load(path: &Path) -> Result<Profiles, ProfileError> {
        let file = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Profiles::default()),
            Err(e) => return Err(ProfileError::Io(e)),
        };
        let mut bytes = Vec::new();
        file.take(MAX_FILE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(ProfileError::Io)?;
        Profiles::parse(&bytes)
    }

    /// Writes the file, private to its owner, making its directory.
    pub fn save(&self, path: &Path) -> Result<(), ProfileError> {
        chisel_core::fsperm::write_private_file(path, &self.to_json()).map_err(ProfileError::Io)
    }

    /// The file's content, in this schema.
    pub fn to_json(&self) -> Vec<u8> {
        let file = File {
            schema: SCHEMA,
            profiles: self.profiles.clone(),
        };
        let mut text = serde_json::to_vec_pretty(&file).expect("plain data");
        text.push(b'\n');
        text
    }

    pub fn profiles(&self) -> &[Profile] {
        &self.profiles
    }

    pub fn get(&self, id: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.id == id)
    }

    /// Adds `profile`, or replaces the one with its id.
    pub fn upsert(&mut self, profile: Profile) -> Result<(), ProfileError> {
        profile.check()?;
        match self.profiles.iter_mut().find(|p| p.id == profile.id) {
            Some(slot) => *slot = profile,
            None => self.insert(profile)?,
        }
        Ok(())
    }

    /// Removes a profile, returning it so its secrets can be deleted too.
    pub fn remove(&mut self, id: &str) -> Option<Profile> {
        let at = self.profiles.iter().position(|p| p.id == id)?;
        Some(self.profiles.remove(at))
    }

    /// Adds a profile whose id must be new.
    fn insert(&mut self, profile: Profile) -> Result<(), ProfileError> {
        profile.check()?;
        if self.get(&profile.id).is_some() {
            return Err(invalid(format!(
                "two profiles have the id {:?}",
                profile.id
            )));
        }
        if self.profiles.len() >= MAX_PROFILES {
            return Err(invalid(format!("more than {MAX_PROFILES} profiles")));
        }
        self.profiles.push(profile);
        Ok(())
    }
}

/// Schema 1: remotes as strings, before structured mappings, the engine host and auto-connect.
mod v1 {
    use super::*;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct File {
        #[allow(dead_code)]
        schema: u32,
        profiles: Vec<Profile>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Profile {
        id: String,
        name: String,
        server: String,
        fingerprint: String,
        user: Option<String>,
        proxy: String,
        proxy_user: Option<String>,
        headers: Vec<Header>,
        tls: Tls,
        remotes: Vec<String>,
        keepalive: Option<String>,
        extended: bool,
        require_pq: bool,
        identity: bool,
    }

    /// Every field carried over by name (no `..`, so a field added to schema 1 cannot be
    /// dropped by accident), and every remote kept, or the migration refused.
    pub(super) fn migrate(value: Value) -> Result<Vec<super::Profile>, ProfileError> {
        let file = File::deserialize(value).map_err(|e| invalid(e.to_string()))?;
        if file.profiles.len() > MAX_PROFILES {
            return Err(invalid(format!("more than {MAX_PROFILES} profiles")));
        }
        file.profiles
            .into_iter()
            .map(|old| {
                let Profile {
                    id,
                    name,
                    server,
                    fingerprint,
                    user,
                    proxy,
                    proxy_user,
                    headers,
                    tls,
                    remotes,
                    keepalive,
                    extended,
                    require_pq,
                    identity,
                } = old;
                if remotes.len() > MAX_REMOTES {
                    return Err(invalid(format!("more than {MAX_REMOTES} remotes")));
                }
                let remotes = remotes
                    .iter()
                    .map(|r| Mapping::parse(r))
                    .collect::<Result<_, _>>()
                    .map_err(invalid)?;
                Ok(super::Profile {
                    id,
                    name,
                    server,
                    fingerprint,
                    user,
                    proxy,
                    proxy_user,
                    headers,
                    tls,
                    remotes,
                    keepalive,
                    extended,
                    require_pq,
                    identity,
                    auto_connect: false,
                    engine_host: EngineHost::InProcess,
                })
            })
            .collect()
    }
}

/// Why a node config was not imported.
#[derive(Debug)]
pub enum ImportError {
    /// Larger than [`MAX_FILE_BYTES`]: not read.
    TooLarge,
    /// Malformed, or holding a setting a profile cannot hold.
    Invalid(String),
}

impl std::fmt::Display for ImportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ImportError::TooLarge => write!(f, "node config is larger than {MAX_FILE_BYTES} bytes"),
            ImportError::Invalid(why) => write!(f, "cannot import the node config: {why}"),
        }
    }
}

impl std::error::Error for ImportError {}

/// An imported profile, and the secret settings that were left out of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Imported {
    pub profile: Profile,
    /// The settings that hold a secret (`auth`, `identity`), which an import never takes:
    /// the user enters them in the app.
    pub skipped_secrets: Vec<String>,
}

/// The `client` settings that hold a secret.
const SECRET_SETTINGS: &[&str] = &["auth", "identity"];

/// Imports the `client` section of a node config file (decision 0015 §17) as a profile `id`
/// shown as `name`. The file is untrusted: bounded, strictly read (an unknown setting, or one a
/// profile does not hold, is refused rather than dropped), and its text checked like a
/// profile's; `name` goes through the safe-text path.
pub fn import_node_config(bytes: &[u8], id: &str, name: &str) -> Result<Imported, ImportError> {
    let bad = |why: String| ImportError::Invalid(why);
    if bytes.len() > MAX_FILE_BYTES {
        return Err(ImportError::TooLarge);
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|e| bad(format!("not JSON: {e}")))?;
    let file = value
        .as_object()
        .ok_or_else(|| bad("a node config is a JSON object".into()))?;
    for key in file.keys() {
        if !["client", "server", "public_url"].contains(&key.as_str()) {
            return Err(bad(format!(
                "unknown section {:?}",
                safe_text(key, MAX_NAME)
            )));
        }
    }
    let section = file
        .get("client")
        .and_then(Value::as_object)
        .ok_or_else(|| bad("it has no client section".into()))?;
    let mut profile = Profile::new(id, &safe_text(name, MAX_NAME), "");
    let mut skipped = BTreeSet::new();
    for (key, value) in section {
        let key = key.replace('_', "-");
        let text = || {
            value
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| bad(format!("{key} is not a string")))
        };
        let switch = || {
            value
                .as_bool()
                .ok_or_else(|| bad(format!("{key} is not true or false")))
        };
        let list = || -> Result<Vec<String>, ImportError> {
            let items = value
                .as_array()
                .ok_or_else(|| bad(format!("{key} is not a list")))?;
            if items.len() > MAX_REMOTES {
                return Err(bad(format!("{key} has more than {MAX_REMOTES} items")));
            }
            items
                .iter()
                .map(|v| v.as_str().map(str::to_owned))
                .collect::<Option<_>>()
                .ok_or_else(|| bad(format!("{key} is not a list of strings")))
        };
        match key.as_str() {
            "server" => profile.server = text()?,
            "remotes" => {
                profile.remotes = list()?
                    .iter()
                    .map(|r| Mapping::parse(r))
                    .collect::<Result<_, _>>()
                    .map_err(bad)?;
            }
            "fingerprint" => profile.fingerprint = text()?,
            "proxy" => profile.proxy = text()?,
            "header" => {
                for header in list()? {
                    let (name, value) = header.split_once(':').ok_or_else(|| {
                        bad(format!(
                            "header {:?} has no ':'",
                            safe_text(&header, MAX_NAME)
                        ))
                    })?;
                    profile
                        .headers
                        .push(Header::plain(name.trim(), value.trim()));
                }
            }
            "hostname" => profile.headers.push(Header::plain("Host", text()?)),
            "tls-skip-verify" => profile.tls.skip_verify = switch()?,
            "tls-ca" => profile.tls.ca = text()?,
            "tls-cert" => profile.tls.cert = text()?,
            "tls-key" => profile.tls.key = text()?,
            "sni" => profile.tls.server_name = text()?,
            "keepalive" => profile.keepalive = Some(text()?),
            "extended" => profile.extended = switch()?,
            "require-pq" => profile.require_pq = switch()?,
            secret if SECRET_SETTINGS.contains(&secret) => {
                skipped.insert(secret.to_owned());
            }
            other => {
                return Err(bad(format!(
                    "setting {:?} is not one a profile holds",
                    safe_text(other, MAX_NAME)
                )));
            }
        }
    }
    profile.check().map_err(|e| bad(e.to_string()))?;
    Ok(Imported {
        profile,
        skipped_secrets: skipped.into_iter().collect(),
    })
}

/// The profile as a node config file (decision 0015 §17): its `client` section, with the
/// settings that differ from the defaults, and no secret (no `auth`, no `identity`, no secret
/// header, no proxy credentials).
pub fn export_node_config(profile: &Profile) -> Value {
    let mut client = Map::new();
    let mut put = |key: &str, value: Value| {
        client.insert(key.to_owned(), value);
    };
    put("server", json!(profile.server));
    if !profile.remotes.is_empty() {
        let remotes: Vec<String> = profile.remotes.iter().map(Mapping::encode).collect();
        put("remotes", json!(remotes));
    }
    let texts = [
        ("fingerprint", &profile.fingerprint),
        ("proxy", &profile.proxy),
        ("tls-ca", &profile.tls.ca),
        ("tls-cert", &profile.tls.cert),
        ("tls-key", &profile.tls.key),
        ("sni", &profile.tls.server_name),
    ];
    for (key, text) in texts {
        if !text.is_empty() {
            put(key, json!(text));
        }
    }
    let headers: Vec<String> = profile
        .headers
        .iter()
        .filter_map(|h| {
            Some(format!(
                "{}: {}",
                h.name,
                h.value.as_ref().filter(|_| !h.secret)?
            ))
        })
        .collect();
    if !headers.is_empty() {
        put("header", json!(headers));
    }
    if let Some(k) = &profile.keepalive {
        put("keepalive", json!(k));
    }
    for (key, on) in [
        ("tls-skip-verify", profile.tls.skip_verify),
        ("extended", profile.extended),
        ("require-pq", profile.require_pq),
    ] {
        if on {
            put(key, json!(true));
        }
    }
    json!({ "client": client })
}
