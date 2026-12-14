//! Saved profiles (decision 0010 §12): `profiles.json`, in the platform's config directory,
//! versioned by its `schema` field and migrated forward on load. A profile holds what
//! `client::Config` needs except its secrets, which it refers to by [`SecretId`]; it can be
//! exported to and imported from the node config file of decision 0015 §17, without secrets.
//!
//! The file is the user's, but it is read as if it were not: strictly (unknown fields refused),
//! within a size cap and per-field bounds, and refused, not downgraded, when its schema is newer
//! than this build's. It is written private to its owner (`fsperm::replace_private`).

use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[cfg(feature = "engine")]
mod node_config;
#[cfg(feature = "engine")]
mod rules;
#[cfg(feature = "engine")]
mod store;
#[cfg(feature = "engine")]
mod vpn;

#[cfg(feature = "engine")]
pub use node_config::{ImportError, Imported, export_node_config, import_node_config};
#[cfg(feature = "engine")]
pub use rules::{ProfileError, is_sha256_fingerprint};
#[cfg(feature = "engine")]
pub use store::Profiles;

/// The schema this build writes: 3 added the VPN settings.
pub const SCHEMA: u32 = 3;

/// The largest profile file, or node config to import, that is read.
pub const MAX_FILE_BYTES: usize = 1 << 20;

/// The most profiles a file holds.
pub const MAX_PROFILES: usize = 256;

/// The most remotes, and headers, a profile holds.
pub const MAX_REMOTES: usize = 256;
pub const MAX_HEADERS: usize = 64;

/// The most routes in a VPN's include or exclude list, and offers in its offer list.
pub const MAX_ROUTES: usize = 256;

/// The longest text field (a URL, a path, a header value), in bytes.
pub const MAX_TEXT: usize = 2048;

/// The longest profile name shown, in characters.
pub const MAX_NAME: usize = 200;

/// The longest profile id.
pub const MAX_ID: usize = 64;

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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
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
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    pub skip_verify: bool,
    pub ca: String,
    pub cert: String,
    pub key: String,
    pub server_name: String,
}

/// A remote as a structured mapping: the fields of Go's `settings.Remote`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
// Named apart from the engine's `Mapping` (a live mapping and its counters) in the frontend's types.
#[ts(rename = "ProfileMapping")]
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

/// How the VPN carries traffic (decision 0019): as streams, or as packets when the engine has
/// a packet device and the server grants L3. Packets fall back to streams, and say so.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
#[ts(rename = "ProfileVpnMode")]
#[serde(rename_all = "kebab-case")]
pub enum VpnMode {
    /// Each connection and flow on its own (0007): the default.
    #[default]
    Streams,
    /// Raw IP packets (0019, L3).
    Packets,
}

/// A profile's VPN (decision 0007, 0013, 0019): off until the user turns it on.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
#[ts(rename = "ProfileVpn")]
#[serde(deny_unknown_fields)]
pub struct Vpn {
    /// Whether the link asks for the VPN.
    pub on: bool,
    pub mode: VpnMode,
    /// The networks to route; empty for every one the server grants.
    pub include: Vec<String>,
    /// Networks never routed, whatever is granted.
    pub exclude: Vec<String>,
    /// Networks this node offers (`NET[:PORTS][/PROTO]`, or `REAL=NET` for a translated
    /// offer): its own, so never routed through the VPN either.
    pub offers: Vec<String>,
    /// A SOCKS5 proxy into the VPN, on a loopback `host:port`; `None` for none.
    pub socks: Option<String>,
}

/// A saved link: what `client::Config` needs, with its secrets referred to, not held.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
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
    /// The VPN's settings; `None` for none, which is off. Schema 3, and optional in the API.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub vpn: Option<Vpn>,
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
            vpn: None,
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
}
