//! What a profile must be, whoever wrote it, and how it becomes the client's settings: the
//! checks, the remote encoding and the secrets filled in. Needs the engine (`chisel_core`,
//! `chisel_rs`), so the control API's types do not.

use std::time::Duration;

use chisel_core::control::{hides_or_moves_text, safe_text};
use chisel_core::duration::parse_duration;
use chisel_core::remote::{Remote, decode_remote};
use chisel_rs::client;
use serde::Deserialize;
use serde_json::Value;
use zeroize::Zeroizing;

use super::{
    MAX_FILE_BYTES, MAX_HEADERS, MAX_ID, MAX_NAME, MAX_REMOTES, MAX_TEXT, Mapping, Profile, SCHEMA,
    SecretId, SecretKind,
};
use crate::secrets::Secret;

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

pub(super) fn invalid(why: impl Into<String>) -> ProfileError {
    ProfileError::Invalid(why.into())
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

    /// The mapping is one Go would make, its encoding (which holds every field) within bounds
    /// and with no control or invisible character, decoding back to it.
    fn check(&self) -> Result<(), String> {
        check_text("remote", &self.encode()).map_err(|e| e.to_string())?;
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

impl Profile {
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
        let mut config = self.common_config();
        config.fingerprint = self.fingerprint.clone();
        config.remotes = self.remotes.iter().map(Mapping::encode).collect();
        if let Some(user) = &self.user {
            // Built in place, so no partial copy of the password is left behind.
            let pass = get(SecretKind::Auth)?;
            let mut auth = String::with_capacity(user.len() + 1 + pass.len());
            auth.push_str(user);
            auth.push(':');
            auth.push_str(pass);
            config.auth = auth;
        }
        if let Some(user) = &self.proxy_user {
            config.proxy = with_userinfo(&self.proxy, user, get(SecretKind::Proxy)?);
        }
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
        config.vpn = match &self.vpn {
            Some(vpn) => vpn.to_config()?,
            None => None,
        };
        Ok(config)
    }

    /// The client's settings for learning an unpinned server's key, and nothing more: no
    /// secret (no password, identity, proxy credentials or secret header), no mapping, and a
    /// pin no key has, so the client stops at the host key, before it authenticates, and
    /// [`client::Client::host_key`] holds the key the server presented.
    pub fn to_probe_config(&self) -> Result<client::Config, ProfileError> {
        self.check()?;
        let mut config = self.common_config();
        config.fingerprint = PROBE_PIN.into();
        for h in &self.headers {
            if let (Some(v), false) = (&h.value, h.secret) {
                config.headers.push((h.name.clone(), v.clone()));
            }
        }
        Ok(config)
    }

    /// The settings every connection of the profile has, holding no secret: the server, the
    /// proxy without credentials, TLS, keepalive and the extension switches.
    fn common_config(&self) -> client::Config {
        let mut config = client::Config::default();
        config.server = self.server.clone();
        config.proxy = self.proxy.clone();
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
        config
    }

    fn keepalive(&self) -> Option<Duration> {
        self.keepalive
            .as_deref()
            .and_then(|k| parse_duration(k).ok())
    }

    /// Everything a profile must be, whoever wrote it.
    pub(super) fn check(&self) -> Result<(), ProfileError> {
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
            m.check().map_err(invalid)?;
        }
        if let Some(vpn) = &self.vpn {
            vpn.check(self.extended)?;
        }
        Ok(())
    }
}

/// The SHA-256 of a key no server has (32 zero bytes, base64): the pin of a probe.
const PROBE_PIN: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

/// A SHA-256 host key fingerprint as the client pins it and the server prints it: 32 bytes in
/// padded standard base64 (43 characters, the last carrying no stray bits, then `=`).
pub fn is_sha256_fingerprint(text: &str) -> bool {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let b = text.as_bytes();
    b.len() == 44
        && b[43] == b'='
        && b[..43].iter().all(|c| ALPHABET.contains(c))
        && ALPHABET
            .iter()
            .position(|c| *c == b[42])
            .is_some_and(|i| i % 4 == 0)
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
pub(super) fn check_text(what: &str, text: &str) -> Result<(), ProfileError> {
    if text.len() > MAX_TEXT {
        return Err(invalid(format!("{what} is longer than {MAX_TEXT} bytes")));
    }
    if text.chars().any(hides_or_moves_text) {
        return Err(invalid(format!(
            "{what} {:?} holds a control or invisible character",
            safe_text(&without_userinfo(text), MAX_NAME)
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

/// `text` with the credentials of a URL in it shown as `[redacted]`, for a message.
fn without_userinfo(text: &str) -> String {
    let (scheme, rest) = match text.split_once("://") {
        Some((scheme, rest)) => (format!("{scheme}://"), rest),
        None => (String::new(), text),
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    match rest[..end].rfind('@') {
        Some(at) => format!("{scheme}[redacted]@{}", &rest[at + 1..]),
        None => text.to_owned(),
    }
}

/// `url` with `user:pass@` before its host, both percent-encoded. Built in buffers of the
/// final size, and the encoded password in one wiped when dropped, so no partial copy of the
/// password is left behind.
fn with_userinfo(url: &str, user: &str, pass: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("http", url));
    let user = encode_userinfo(user);
    let pass = encode_userinfo(pass);
    let mut out =
        String::with_capacity(scheme.len() + 3 + user.len() + 1 + pass.len() + 1 + rest.len());
    for part in [scheme, "://", &user, ":", &pass, "@", rest] {
        out.push_str(part);
    }
    out
}

/// Percent-encodes all but RFC 3986's unreserved characters, into a buffer that is never
/// reallocated (so never copied) and is wiped when dropped.
fn encode_userinfo(text: &str) -> Zeroizing<String> {
    use std::fmt::Write;
    let mut out = Zeroizing::new(String::with_capacity(text.len() * 3));
    for b in text.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char);
            }
            _ => {
                let _ = write!(out, "%{b:02X}");
            }
        }
    }
    out
}
