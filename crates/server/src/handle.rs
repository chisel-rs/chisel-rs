//! The embedding API's server handle (decision 0004), a port of Go's `server.Server`
//! (`server/server.go:56-246`).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chisel_core::extensions::{Capability, Negotiation, require_domain, require_extended};
use chisel_core::fleet::enrol::JOINED_FILE;
use chisel_core::keys::HostKey;
use chisel_core::lifecycle::Lifecycle;
use chisel_core::log::{LogSink, Logger};
use chisel_core::redact::{self, Secret};
use chisel_core::vpn::pool::Pool;
use tokio::sync::{oneshot, watch};

use crate::identities::{ExtPolicy, Identities};
use crate::join::Joins;
use crate::log::info;
use crate::sessions::{Registry, SessionChanges, SessionStats};
use crate::status::{Publisher, Status, StatusChanges};
use crate::users::{Users, pinned_users};
use crate::{acme, http, session};

/// A server's settings: Go's `server.Config`. `""` means unset, as an empty flag does.
///
/// Unlike the `chisel` binary, the library reads none of `$AUTH`, `$CHISEL_KEY` or
/// `$CHISEL_KEY_FILE`; it does read the `CHISEL_*` tuning variables, as Go's library does.
#[derive(Clone)]
#[non_exhaustive]
pub struct Config {
    /// Seed for the ECDSA host key (Go `KeySeed`, the deprecated `--key`). Empty: random.
    pub key_seed: String,
    /// Path to a PEM SSH private key, or the inline `ck-` key; wins over `key_seed`.
    pub key_file: String,
    /// Path to a `users.json`, reloaded whenever it changes.
    pub auth_file: String,
    /// `<user>:<pass>`: a user with full access, kept across authfile reloads.
    pub auth: String,
    /// Another HTTP server to proxy plain HTTP requests to (Go `Proxy`, `--backend`).
    pub backend: String,
    /// Let clients use the built-in SOCKS5 proxy.
    pub socks5: bool,
    /// Let clients ask for reverse (`R:`) remotes.
    pub reverse: bool,
    /// SSH keepalive interval; zero disables it.
    pub keepalive: Duration,
    /// TLS termination.
    pub tls: TlsConfig,
    /// Debug lines, for this server only (Go `s.Debug`).
    pub verbose: bool,
    /// Where this server's log lines go. `None`: Go's stamped `server: …` lines on stderr.
    pub log: Option<LogSink>,
    /// chisel-rs extension mode (decision 0005): offer or accept extensions beyond Go chisel,
    /// negotiated with the peer. `false` (the default) is plain Go chisel, byte for byte.
    pub extended: bool,
    /// The domain of extensions' wire names, `<name>@<domain>` (decision 0005 §4), sent to
    /// clients in the answer. Needs `extended`. Empty: extensions with wire names are off.
    pub extension_domain: String,
    /// Path to the key identities file (decision 0006 §2), reloaded whenever it changes. An
    /// extension setting: valid only with `extended`. `""`: none.
    pub identities: String,
    /// Path to the pending invites file (decision 0015 §16): `chisel join` may enrol a new
    /// identity into `identities`. An extension setting that needs `identities` and
    /// `extension_domain`. `""`: nobody joins.
    pub invites: String,
    /// Turn dynamic mappings off (decision 0011 §2). An extension setting.
    pub no_mappings: bool,
    /// Dynamic mappings across all sessions (0011 §7); 1024 by default. An extension setting.
    pub mappings_max: usize,
    /// Let mapping rules' port ranges include ports below 1024 (0011 §3). An extension setting.
    pub mappings_allow_privileged: bool,
    /// Append every mapping event, and every extension's audit event, to this file as a JSON
    /// line (0011 §4, 0016 §7). An extension setting. `""`: none.
    pub audit: String,
    /// The older name of [`Self::audit`], from when only mappings were audited (0016 open
    /// question 3). Set one of the two, or both to the same path.
    pub mappings_audit: String,
    /// Failed logins tolerated per address or username before each further one is answered
    /// later and later, up to 30 s (B-204, T-AUTH-1); 5 by default, 0 turns the backoff off.
    /// An extension setting.
    pub login_throttle: u32,
    /// Unauthenticated connections one address may hold open (B-204); 32 by default, 0 for no
    /// cap. An extension setting.
    pub max_unauthenticated: usize,
    /// VPN mode (decision 0007): offer the `vpn` extension to clients. An extension setting:
    /// valid only with `extended`, and agreed only with an `extension_domain`.
    pub vpn: bool,
    /// The VPN address pool (0007 §3): at most one IPv4 prefix (`/8` to `/30`) and one IPv6
    /// prefix (`/16` to `/126`), each replacing that family's default. The default is a
    /// `/16` inside `100.64.0.0/10` and a ULA `/48`, drawn from the host key's fingerprint, so
    /// it is the same on every start with the same key. Needs `vpn`.
    pub vpn_pool: Vec<String>,
    /// Resolvers granted to VPN clients whose identity names none and whose policy reaches
    /// them (0007 §3). Needs `vpn`.
    pub vpn_dns: Vec<String>,
    /// Accept `vpn-offer@D` from VPN clients (decision 0013 §2): identities offer networks
    /// they may reach to the server. An extension setting that needs `vpn`.
    pub vpn_offer: bool,
    /// Offer the L3 packet mode (decision 0019 §8): raw IPv6 and IPv4 packets in QUIC
    /// datagrams. `vpn-l3` is agreed with clients that ask, and granted to those whose identity has
    /// `vpn.l3`. An extension setting that needs `vpn`.
    pub vpn_l3: bool,
    /// The device the L3 mode's packets leave and enter the server by (decision 0019 §4):
    /// a TUN, or an embedder's own end of a [`packet_device`](crate::packet_device). Without
    /// one the server grants no session the mode. Needs `vpn_l3`.
    pub vpn_device: Option<crate::PacketDevice>,
    /// The server's own addresses, which the L3 mode treats as internal (decision 0019
    /// §6.4): prefixes such as `192.0.2.1/32`. `None`: the kernel's local routes, read again
    /// every few seconds (Linux). An embedder or a test that knows better sets them.
    pub vpn_local_addresses: Option<Vec<String>>,
    /// Path to the global policy file (0013 §10): `{"allow": [..], "deny": [..]}`, rules that
    /// apply to every identity's VPN flows and mappings on top of its own, read and reloaded
    /// with the identities file. An extension setting that needs `identities`. `""`: none.
    pub vpn_policy: String,
    /// Where a SOCKS5 proxy into the offered networks listens, `[ADDR:]PORT` (decision 0013 §5);
    /// empty: none. The address defaults to `127.0.0.1`. Needs `vpn_offer`.
    pub vpn_offer_socks: String,
    /// Where an HTTP `CONNECT` proxy into the offered networks listens, as `vpn_offer_socks`.
    pub vpn_offer_http: String,
    /// What the proxies, as `@local`, may reach (0013 §5): rules as `TO[:PORTS][/PROTO]`, for
    /// example `192.168.1.0/24:22,443/tcp`. None: the proxies reach nothing. Needs `vpn_offer`.
    pub vpn_offer_local: Vec<String>,
    /// A JSON file of named consumers of the proxies, `{"name": {"password": "...", "allow":
    /// ["TO[:PORTS][/PROTO]"], "deny": [...]}}` (crs-wwxa.19); empty: none, and every local
    /// process is `@local`. Set, each request must log in, and the consumer's own rules apply
    /// in place of `vpn_offer_local`. Needs `vpn_offer`.
    pub vpn_offer_consumers: String,
    /// Concurrent TCP flows per offering identity (0013 §5). Default 1024.
    pub vpn_offer_max_flows: usize,
    /// How long an offer is held after its owner's last session ends (0013 §8). Default ten
    /// minutes.
    pub vpn_offer_hold: Duration,
    /// Offer only hybrid post-quantum key exchange, in SSH (`mlkem768x25519-sha256`) and in
    /// TLS (`X25519MLKEM768`, `secp256r1MLKEM768`), for both `--tls-key` and ACME
    /// certificates: a client that cannot do it fails the handshake instead of falling back
    /// to a classical exchange. Off by default, because it refuses older peers. A local
    /// restriction of what the server offers, so it is not an extension and works with or
    /// without `extended`.
    pub require_pq: bool,
    /// Serve the read-only node admin API to identities with an `admin` grant (decision 0015),
    /// on the `admin@D` channel of their own session. An extension setting: needs `extended`,
    /// `extension_domain` and `identities`. Off by default.
    pub admin: bool,
    /// A display label for this node in the admin API's `describe`. Needs `admin`.
    pub admin_name: String,
    /// The longest an admin grant's `not_after` may be, in days. Default 30. Needs `admin`.
    pub admin_max_grant: u32,
    /// The admin audit file, one JSON object per line; empty: beside the identities file,
    /// `<identities>.admin-audit.jsonl`. Needs `admin`.
    pub admin_audit: String,
    /// The node's admin limits file (decision 0015 §7): the scopes, ceilings and approvals
    /// that bound every admin; empty: the defaults. Reloaded when it changes. Needs `admin`.
    pub admin_limits: String,
    /// The node's generation store (decision 0015 §8), a directory of applied bundles;
    /// empty: beside the identities file, `<identities>.fleet.d`. Needs `admin`.
    pub admin_store: String,
    /// While this file exists the node refuses every apply (decision 0015 §7); empty: no
    /// freeze file. Needs `admin`.
    pub admin_freeze_file: String,
    /// The node's own admin listener (decision 0015 §2, 0017 §3.7 route 3): `PORT` (on
    /// loopback) or `IP:PORT` (an IP literal), serving the admin API and nothing else, for when no server or
    /// direct path reaches the node. Empty: none. Needs `admin`.
    pub admin_listen: String,
    /// Auto-join (decision 0015 §14): the fleet this node consents to join by enrolment token;
    /// empty: none. Needs `admin` and `fleet_trust`. The joined grant is
    /// `joined.fleet.json` in the admin store; without this setting it is dropped.
    pub fleet_join: String,
    /// The trust anchor file: the fleet admin's public key, the only key a token may be signed
    /// by, or `cert-authority <key>` for a fleet CA (§14.3, credential 2). Needs `fleet_join`.
    pub fleet_trust: String,
    /// A certificate join: the node's host certificate from the fleet CA, principal
    /// `<fleet>/<node>`. Needs `fleet_join` and `fleet_join_url`.
    pub fleet_join_cert: String,
    /// The accepting node a certificate join dials. Needs `fleet_join_cert`.
    pub fleet_join_url: String,
    /// The accepting side's token store (`chisel admin token`); empty: no enrolment is taken.
    /// An extension setting with a wire name (`fleet-join@D`).
    pub fleet_tokens: String,
    /// Take enrolments (§14.2). Off by default, and audited either way. Needs `fleet_tokens`.
    pub fleet_accept_auto_join: bool,
    /// The most nodes that may join; 0: no cap. Needs `fleet_tokens`.
    pub fleet_max_nodes: usize,
    /// The source ranges enrolments may come from (CIDR); empty: any. Needs `fleet_tokens`.
    pub fleet_join_from: Vec<String>,
    /// The credential types taken: `token` (the default) or `cert`, which needs
    /// `fleet_join_ca` and `fleet_join_host_cert`. Needs `fleet_tokens`.
    pub fleet_join_credentials: Vec<String>,
    /// The fleet CA's public key file, read at every certificate join. Needs `fleet_tokens`.
    pub fleet_join_ca: String,
    /// This server's own host certificate from the fleet CA (principal `<fleet>` for each fleet
    /// it serves), sent to a joining node so it can check this server. Needs `fleet_tokens`.
    pub fleet_join_host_cert: String,
    /// The fleet CA's key revocation list (OpenSSH's KRL), read at every certificate join; one
    /// that cannot be read refuses every certificate join. Needs `fleet_tokens`.
    pub fleet_krl: String,
    /// Hold each joined node as pending until `chisel admin token accept`. Needs
    /// `fleet_tokens`.
    pub fleet_join_confirm: bool,
    /// The extensions this binary registers (decision 0016 §3). Registered ones are checked;
    /// only those named in `enabled_extensions` run. Needs the `ext` feature.
    #[cfg(feature = "ext")]
    pub extensions: Vec<std::sync::Arc<dyn chisel_core::ext::Extension>>,
    /// The registered extensions to run, by name; needs `extended`. Fixed at `Server::new`:
    /// nothing can be enabled once the server is running (0016 §8).
    #[cfg(feature = "ext")]
    pub enabled_extensions: Vec<String>,
    /// Each extension's settings object, by name; `{}` when absent.
    #[cfg(feature = "ext")]
    pub extension_settings: std::collections::BTreeMap<String, serde_json::Value>,
    /// Serve a QUIC data path next to the TCP listener, on the same port number (decision
    /// 0008, amendment 1): clients that ask get an endpoint, a pinned certificate and a
    /// single-use token over their SSH session. An extension setting: needs `extended` and
    /// `extension_domain`. Off by default.
    pub quic: bool,
    /// The `host:port` to tell clients to use for QUIC, for a server whose UDP is published
    /// elsewhere. Empty: the host the client used, with the UDP port. Needs `quic`.
    pub quic_advertise: String,
    /// How long an extension's `accept` or global request handler may take before the core
    /// answers failure (0016 §5). Default 30 s.
    #[cfg(feature = "ext")]
    pub extension_request_timeout: Duration,
    /// The most channels extensions may hold open across the whole server (0016 §5). Default
    /// 1024.
    #[cfg(feature = "ext")]
    pub extension_max_channels: usize,
    /// How long an extension's handler may run on once its session ended or it was disabled,
    /// before the core drops it (0016 §5). Default 5 s.
    #[cfg(feature = "ext")]
    pub extension_grace_period: Duration,
}

impl std::fmt::Debug for Config {
    /// Everything but the credentials: the key seed, an inline key, `auth` and the TLS key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("Config");
        d.field("key_seed", &Secret(&self.key_seed))
            .field("key_file", &Secret(&self.key_file))
            .field("auth_file", &self.auth_file)
            .field("auth", &Secret(&self.auth))
            .field("backend", &redact::url(&self.backend))
            .field("socks5", &self.socks5)
            .field("reverse", &self.reverse)
            .field("keepalive", &self.keepalive)
            .field("tls", &self.tls)
            .field("verbose", &self.verbose)
            .field("log", &self.log)
            .field("extended", &self.extended)
            .field("extension_domain", &self.extension_domain)
            .field("identities", &self.identities)
            .field("invites", &self.invites)
            .field("no_mappings", &self.no_mappings)
            .field("mappings_max", &self.mappings_max)
            .field("mappings_allow_privileged", &self.mappings_allow_privileged)
            .field("audit", &self.audit)
            .field("mappings_audit", &self.mappings_audit)
            .field("vpn", &self.vpn)
            .field("vpn_pool", &self.vpn_pool)
            .field("vpn_dns", &self.vpn_dns)
            .field("vpn_l3", &self.vpn_l3)
            .field("vpn_device", &self.vpn_device)
            .field("vpn_local_addresses", &self.vpn_local_addresses)
            .field("require_pq", &self.require_pq)
            .field("admin", &self.admin)
            .field("admin_name", &self.admin_name)
            .field("admin_max_grant", &self.admin_max_grant)
            .field("admin_audit", &self.admin_audit)
            .field("admin_limits", &self.admin_limits)
            .field("admin_store", &self.admin_store)
            .field("admin_freeze_file", &self.admin_freeze_file)
            .field("fleet_join", &self.fleet_join)
            .field("fleet_trust", &self.fleet_trust)
            .field("fleet_join_cert", &self.fleet_join_cert)
            .field("fleet_join_url", &self.fleet_join_url)
            .field("fleet_tokens", &self.fleet_tokens)
            .field("fleet_accept_auto_join", &self.fleet_accept_auto_join)
            .field("fleet_max_nodes", &self.fleet_max_nodes)
            .field("fleet_join_from", &self.fleet_join_from)
            .field("fleet_join_credentials", &self.fleet_join_credentials)
            .field("fleet_join_ca", &self.fleet_join_ca)
            .field("fleet_join_host_cert", &self.fleet_join_host_cert)
            .field("fleet_krl", &self.fleet_krl)
            .field("fleet_join_confirm", &self.fleet_join_confirm)
            .field("quic", &self.quic)
            .field("quic_advertise", &self.quic_advertise);
        #[cfg(feature = "ext")]
        d.field(
            "extensions",
            &self
                .extensions
                .iter()
                .map(|e| e.capability().name().to_owned())
                .collect::<Vec<_>>(),
        )
        .field("enabled_extensions", &self.enabled_extensions);
        d.finish()
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            key_seed: String::new(),
            key_file: String::new(),
            auth_file: String::new(),
            auth: String::new(),
            backend: String::new(),
            socks5: false,
            reverse: false,
            keepalive: Duration::from_secs(25),
            tls: TlsConfig::default(),
            verbose: false,
            log: None,
            extended: false,
            extension_domain: String::new(),
            identities: String::new(),
            invites: String::new(),
            no_mappings: false,
            mappings_max: crate::mappings::DEFAULT_MAX,
            mappings_allow_privileged: false,
            audit: String::new(),
            mappings_audit: String::new(),
            login_throttle: crate::throttle::DEFAULT_FREE,
            max_unauthenticated: crate::throttle::DEFAULT_MAX_PENDING,
            vpn: false,
            vpn_pool: Vec::new(),
            vpn_dns: Vec::new(),
            vpn_offer: false,
            vpn_l3: false,
            vpn_device: None,
            vpn_local_addresses: None,
            vpn_policy: String::new(),
            vpn_offer_socks: String::new(),
            vpn_offer_http: String::new(),
            vpn_offer_local: Vec::new(),
            vpn_offer_consumers: String::new(),
            vpn_offer_max_flows: DEFAULT_MAX_FLOWS,
            vpn_offer_hold: OFFER_HOLD,
            require_pq: false,
            admin: false,
            admin_name: String::new(),
            admin_max_grant: ADMIN_MAX_GRANT,
            admin_audit: String::new(),
            admin_limits: String::new(),
            admin_store: String::new(),
            admin_freeze_file: String::new(),
            admin_listen: String::new(),
            fleet_join: String::new(),
            fleet_trust: String::new(),
            fleet_join_cert: String::new(),
            fleet_join_url: String::new(),
            fleet_tokens: String::new(),
            fleet_accept_auto_join: false,
            fleet_max_nodes: 0,
            fleet_join_from: Vec::new(),
            fleet_join_credentials: Vec::new(),
            fleet_join_ca: String::new(),
            fleet_join_host_cert: String::new(),
            fleet_krl: String::new(),
            fleet_join_confirm: false,
            #[cfg(feature = "ext")]
            extensions: Vec::new(),
            #[cfg(feature = "ext")]
            enabled_extensions: Vec::new(),
            #[cfg(feature = "ext")]
            extension_settings: std::collections::BTreeMap::new(),
            quic: false,
            quic_advertise: String::new(),
            #[cfg(feature = "ext")]
            extension_request_timeout: Duration::from_secs(30),
            #[cfg(feature = "ext")]
            extension_max_channels: 1024,
            #[cfg(feature = "ext")]
            extension_grace_period: Duration::from_secs(5),
        }
    }
}

/// A server's TLS settings (Go `server.TLSConfig`).
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct TlsConfig {
    /// PEM private key; TLS is on when both `key` and `cert` are set.
    pub key: String,
    /// PEM certificate chain.
    pub cert: String,
    /// Domains to get LetsEncrypt certificates for; exclusive with `key`/`cert`.
    pub domains: Vec<String>,
    /// PEM CA bundle (file or directory) that client certificates must chain to (mutual TLS).
    pub ca: String,
    /// `"system"` trusts the operating system's roots for client certificates instead of
    /// `ca` (decision 0006 §11.6a); empty is the default, `ca` or no client certificates.
    pub client_roots: String,
}

impl std::fmt::Debug for TlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsConfig")
            .field("key", &Secret(&self.key))
            .field("cert", &self.cert)
            .field("domains", &self.domains)
            .field("ca", &self.ca)
            .field("client_roots", &self.client_roots)
            .finish()
    }
}

/// A user for [`Server::reset_users`]: a name, a password and the address patterns
/// (Go regex sources, unanchored; `""` matches anything) the user may reach.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct User {
    pub name: String,
    pub pass: String,
    pub addrs: Vec<String>,
}

impl std::fmt::Debug for User {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("User")
            .field("name", &self.name)
            .field("pass", &Secret(&self.pass))
            .field("addrs", &self.addrs)
            .finish()
    }
}

impl User {
    pub fn new(
        name: impl Into<String>,
        pass: impl Into<String>,
        addrs: impl IntoIterator<Item = impl Into<String>>,
    ) -> User {
        User {
            name: name.into(),
            pass: pass.into(),
            addrs: addrs.into_iter().map(Into::into).collect(),
        }
    }

    /// Compile the patterns, failing on the first bad one (`server.go:221-228`).
    fn compile(self) -> Result<chisel_core::users::User, Error> {
        let addrs = self
            .addrs
            .into_iter()
            .map(|pattern| {
                chisel_core::users::AddrPattern::new(pattern.clone())
                    .map_err(|_| Error::UserPattern { pattern })
            })
            .collect::<Result<_, _>>()?;
        Ok(chisel_core::users::User {
            name: self.name,
            pass: self.pass,
            addrs,
        })
    }
}

/// Why a server could not be built, started or kept running. `Display` is the line the
/// `chisel` binary prints.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// `auth` is not `<user>:<pass>`.
    Auth(String),
    /// The authfile cannot be read or parsed.
    AuthFile(String),
    /// The identities file cannot be read or parsed.
    Identities(String),
    /// The host key cannot be read or parsed.
    Key(String),
    /// The backend URL is invalid.
    Backend(String),
    /// The TLS settings are invalid or their files unreadable.
    Tls(String),
    /// An address pattern given to [`Server::add_user`] or [`Server::reset_users`] is not a
    /// valid regex.
    UserPattern { pattern: String },
    /// The listening socket could not be opened.
    Listen(std::io::Error),
    /// Accepting connections failed while running.
    Serve(String),
    /// [`Server::start`] was called on a server that is already started.
    AlreadyStarted,
    /// [`Server::wait`] was called before [`Server::start`].
    NotStarted,
    /// An extension setting is invalid, or set without `extended` (decision 0005).
    Extension(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Auth(m)
            | Error::AuthFile(m)
            | Error::Identities(m)
            | Error::Key(m)
            | Error::Backend(m)
            | Error::Tls(m)
            | Error::Serve(m)
            | Error::Extension(m) => f.write_str(m),
            Error::UserPattern { pattern } => write!(f, "Invalid address regex: {pattern}"),
            Error::Listen(e) => e.fmt(f),
            Error::AlreadyStarted => f.write_str("already started"),
            Error::NotStarted => f.write_str("not started yet"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Listen(e) => Some(e),
            _ => None,
        }
    }
}

/// How long an offer is held after its owner's last session ends (0013 §8) by default.
const OFFER_HOLD: Duration = Duration::from_secs(600);

/// The longest an admin grant may last (0015 §10) by default, in days.
const ADMIN_MAX_GRANT: u32 = 30;

/// Concurrent TCP flows per offering identity (0013 §5) by default.
const DEFAULT_MAX_FLOWS: usize = 1024;

/// The `@local` rules of `--vpn-offer-local`: each written as a rule without its source.
fn offer_local(entries: &[String]) -> Result<Vec<chisel_core::policy::Rule>, Error> {
    entries
        .iter()
        .map(|entry| {
            format!("@local -> {entry}")
                .parse()
                .map_err(|e| Error::Extension(format!("vpn_offer_local {entry:?}: {e}")))
        })
        .collect()
}

/// The named consumers at start (crs-wwxa.19): `None` for no file, and an error for a file
/// that does not load or for one given with `vpn_offer_local`, which it replaces.
fn load_consumers(
    path: &str,
    local: &[String],
) -> Result<Option<HashMap<String, crate::offer_flows::ConsumerEntry>>, Error> {
    if path.is_empty() {
        return Ok(None);
    }
    if !local.is_empty() {
        return Err(Error::Extension(
            "vpn_offer_consumers replaces vpn_offer_local: give one".into(),
        ));
    }
    read_consumers(path).map(Some)
}

/// The named consumers in the file at `path` (crs-wwxa.19), read at start and on every reload
/// (crs-3j2z): each a password and rules written as `TO[:PORTS][/PROTO]`, for `@local`-style
/// flows of its own.
fn read_consumers(path: &str) -> Result<HashMap<String, crate::offer_flows::ConsumerEntry>, Error> {
    let fail = |why: String| Error::Extension(format!("vpn_offer_consumers: {why}"));
    let text = std::fs::read_to_string(path).map_err(|e| fail(format!("{path}: {e}")))?;
    let entries: HashMap<String, serde_json::Map<String, serde_json::Value>> =
        serde_json::from_str(&text).map_err(|e| fail(format!("{path}: {e}")))?;
    entries
        .into_iter()
        .map(|(name, entry)| {
            let text = |key: &str| match entry.get(key) {
                Some(serde_json::Value::String(text)) => Ok(text.clone()),
                _ => Err(fail(format!("{name}: {key} is not a string"))),
            };
            let rules = |key: &str| -> Result<Vec<chisel_core::policy::Rule>, Error> {
                let list = match entry.get(key) {
                    None => return Ok(Vec::new()),
                    Some(serde_json::Value::Array(list)) => list,
                    Some(_) => return Err(fail(format!("{name}: {key} is not a list"))),
                };
                list.iter()
                    .map(|rule| {
                        let rule = rule.as_str().unwrap_or_default();
                        format!("@local -> {rule}")
                            .parse()
                            .map_err(|e| fail(format!("{name}: {rule:?}: {e}")))
                    })
                    .collect()
            };
            let password = text("password")?;
            if password.is_empty() {
                return Err(fail(format!("{name}: the password is empty")));
            }
            let consumer = crate::offer_flows::ConsumerEntry {
                password,
                allow: rules("allow")?,
                deny: rules("deny")?,
            };
            Ok((name, consumer))
        })
        .collect()
}

/// The extensions this server implements (decision 0005 §4). Each extension adds its
/// [`Capability`] here, subject to its own settings and policy.
fn capabilities(config: &Config) -> Vec<Capability> {
    let mut capabilities = Vec::new();
    // Decision 0008, amendment 1: only a server with a QUIC listener.
    if config.quic {
        capabilities.push(chisel_core::quic::CAPABILITY);
    }
    // Decision 0006 §6: only a server with key identities can bind one.
    if !config.identities.is_empty() {
        capabilities.push(chisel_core::identities::CAPABILITY);
        // Decision 0011 §2: dynamic mappings are granted to key identities only.
        if !config.no_mappings {
            capabilities.push(chisel_core::mappings::wire::CAPABILITY);
        }
    }
    // Decision 0007 §2.4: only a server started with VPN mode.
    if config.vpn {
        capabilities.push(chisel_core::vpn::CAPABILITY);
        // Decision 0013 §2: offers need `vpn`, whose identities and pool they build on.
        if config.vpn_offer {
            capabilities.push(chisel_core::vpn::OFFER_CAPABILITY);
        }
        // Decision 0019 §8: the L3 mode is agreed only by a server started with `--vpn-l3`.
        if config.vpn_l3 {
            capabilities.push(chisel_core::vpn::l3::CAPABILITY);
        }
    }
    // Decision 0015 §2: only a node started with `--admin`.
    if config.admin {
        capabilities.push(chisel_core::admin::CAPABILITY);
    }
    capabilities
}

/// The extension settings of `config` that are set and need an `extension_domain`, because
/// their extension has wire names (decision 0005 §4), by field name. Each extension with wire
/// names adds its own.
fn domain_settings(config: &Config) -> Vec<&'static str> {
    let mut set = mappings_settings(config);
    if config.vpn {
        set.push("vpn");
    }
    if config.vpn_offer {
        set.push("vpn_offer");
    }
    set.extend(offer_settings(config));
    set.extend(quic_settings(config));
    if !config.invites.is_empty() {
        set.push("invites");
    }
    if config.admin {
        set.push("admin");
    }
    if !config.fleet_tokens.is_empty() {
        set.push("fleet_tokens");
    }
    set
}

/// The QUIC settings of `config` that are set, by field name (decision 0008, amendment 1):
/// `quic` has wire names, and its advertised address needs `quic`.
fn quic_settings(config: &Config) -> Vec<&'static str> {
    [
        (config.quic, "quic"),
        (!config.quic_advertise.is_empty(), "quic_advertise"),
    ]
    .into_iter()
    .filter_map(|(set, name)| set.then_some(name))
    .collect()
}

/// The settings of the offers (decision 0013) that are set apart from `vpn_offer` itself, by
/// field name: they need `vpn_offer`.
fn offer_settings(config: &Config) -> Vec<&'static str> {
    [
        (!config.vpn_offer_socks.is_empty(), "vpn_offer_socks"),
        (!config.vpn_offer_http.is_empty(), "vpn_offer_http"),
        (!config.vpn_offer_local.is_empty(), "vpn_offer_local"),
        (
            !config.vpn_offer_consumers.is_empty(),
            "vpn_offer_consumers",
        ),
        (
            config.vpn_offer_max_flows != DEFAULT_MAX_FLOWS,
            "vpn_offer_max_flows",
        ),
        (config.vpn_offer_hold != OFFER_HOLD, "vpn_offer_hold"),
    ]
    .into_iter()
    .filter_map(|(set, name)| set.then_some(name))
    .collect()
}

/// The explicit mappings settings of `config` that are set, by field name (not `no_mappings`,
/// which turns the feature off): they need `extended`, and a domain for the wire names.
fn mappings_settings(config: &Config) -> Vec<&'static str> {
    let mut set = Vec::new();
    if config.mappings_max != crate::mappings::DEFAULT_MAX {
        set.push("mappings_max");
    }
    if config.mappings_allow_privileged {
        set.push("mappings_allow_privileged");
    }
    if !config.mappings_audit.is_empty() {
        set.push("mappings_audit");
    }
    set
}

/// The extension settings of `config` that are set, by field name: each needs `extended`
/// (decision 0005 §7). Each extension adds its own, as the binary's `extension_flags` does.
fn extension_settings(config: &Config) -> Vec<&'static str> {
    let mut set = Vec::new();
    if !config.extension_domain.is_empty() {
        set.push("extension_domain");
    }
    #[cfg(feature = "ext")]
    if !config.enabled_extensions.is_empty() {
        set.push("enabled_extensions");
    }
    if !config.identities.is_empty() {
        set.push("identities");
    }
    if !config.invites.is_empty() {
        set.push("invites");
    }
    if config.no_mappings {
        set.push("no_mappings");
    }
    set.extend(mappings_settings(config));
    if !config.audit.is_empty() {
        set.push("audit");
    }
    if config.login_throttle != crate::throttle::DEFAULT_FREE {
        set.push("login_throttle");
    }
    if config.max_unauthenticated != crate::throttle::DEFAULT_MAX_PENDING {
        set.push("max_unauthenticated");
    }
    if config.vpn {
        set.push("vpn");
    }
    if !config.vpn_pool.is_empty() {
        set.push("vpn_pool");
    }
    if !config.vpn_dns.is_empty() {
        set.push("vpn_dns");
    }
    if config.vpn_offer {
        set.push("vpn_offer");
    }
    if config.vpn_l3 {
        set.push("vpn_l3");
    }
    if config.vpn_device.is_some() {
        set.push("vpn_device");
    }
    if config.vpn_local_addresses.is_some() {
        set.push("vpn_local_addresses");
    }
    if !config.vpn_policy.is_empty() {
        set.push("vpn_policy");
    }
    set.extend(offer_settings(config));
    set.extend(quic_settings(config));
    if config.admin {
        set.push("admin");
    }
    set.extend(admin_settings(config));
    set.extend(fleet_settings(config));
    set
}

/// The VPN address pool and the server's resolvers (decision 0007 §3): `None` without `vpn`.
/// The default pool is drawn from `fingerprint`.
fn vpn_addressing(config: &Config, fingerprint: &str) -> Result<Option<VpnAddressing>, Error> {
    for (set, name) in [
        (!config.vpn_pool.is_empty(), "vpn_pool"),
        (!config.vpn_dns.is_empty(), "vpn_dns"),
        (config.vpn_offer, "vpn_offer"),
        (config.vpn_l3, "vpn_l3"),
    ] {
        if set && !config.vpn {
            return Err(Error::Extension(format!("{name} requires vpn")));
        }
    }
    if let Some(name) = offer_settings(config).first()
        && !config.vpn_offer
    {
        return Err(Error::Extension(format!("{name} requires vpn_offer")));
    }
    if config.vpn_device.is_some() && !config.vpn_l3 {
        return Err(Error::Extension("vpn_device requires vpn_l3".into()));
    }
    if config.vpn_local_addresses.is_some() && !config.vpn_l3 {
        return Err(Error::Extension(
            "vpn_local_addresses requires vpn_l3".into(),
        ));
    }
    if !config.vpn {
        return Ok(None);
    }
    let pool = Pool::derived(fingerprint)
        .with(&config.vpn_pool)
        .map_err(Error::Extension)?;
    let dns = config
        .vpn_dns
        .iter()
        .map(|d| {
            d.parse().map_err(|_| {
                Error::Extension(format!(
                    "--vpn-dns: invalid resolver {d:?}: not an IP address"
                ))
            })
        })
        .collect::<Result<_, _>>()?;
    let local = config
        .vpn_local_addresses
        .as_ref()
        .map(|list| {
            list.iter()
                .map(|p| {
                    p.parse()
                        .map_err(|why| Error::Extension(format!("vpn_local_addresses: {why}")))
                })
                .collect::<Result<Vec<chisel_core::prefix::Prefix>, _>>()
        })
        .transpose()?;
    Ok(Some(VpnAddressing { pool, dns, local }))
}

/// A VPN server's addressing (decision 0007 §3).
#[derive(Debug, Clone)]
struct VpnAddressing {
    pool: Pool,
    /// `--vpn-dns`: resolvers for identities that name none.
    dns: Vec<IpAddr>,
    /// The server's own addresses as configured; `None`: the kernel's.
    local: Option<Vec<chisel_core::prefix::Prefix>>,
}

/// A chisel server (Go `server.Server`). Needs a tokio runtime from [`Server::start`] on.
/// Dropping it closes it.
pub struct Server {
    config: Config,
    key: Arc<HostKey>,
    fingerprint: String,
    pub(crate) users: Arc<Users>,
    /// `--invites`: new boxes may join.
    joins: Option<Arc<Joins>>,
    /// Key identities: `Some` in extension mode with an identities file.
    identities: Option<Arc<Identities>>,
    log: Logger,
    backend: Option<http::Backend>,
    tls: Option<session::Tls>,
    extensions: Option<Negotiation>,
    /// The registered extensions that are enabled, initialised at `Server::new` (0016 §8).
    #[cfg(feature = "ext")]
    ext_host: Arc<chisel_core::ext::Host>,
    /// Dynamic mappings: `Some` in extension mode unless `no_mappings`.
    mappings: Option<Arc<crate::mappings::Hub>>,
    /// The node admin API: `Some` with `admin`.
    admin: Option<Arc<crate::admin::Hub>>,
    /// `admin_listen`, read at load: the host and port of the node's own admin listener.
    admin_listen: Option<(String, String)>,
    /// The accepting side of auto-join: `Some` with `fleet_tokens`.
    fleet_joins: Option<Arc<crate::fleet_join::Accept>>,
    /// The VPN address pool and resolvers: `Some` with `vpn`.
    vpn: Option<VpnAddressing>,
    /// What the offer proxies, as `@local`, may reach.
    offer_local: Vec<chisel_core::policy::Rule>,
    /// The named consumers of the proxies, when `vpn_offer_consumers` is set.
    offer_consumers: Option<HashMap<String, crate::offer_flows::ConsumerEntry>>,
    lifecycle: Lifecycle<String>,
    running: Mutex<Option<Running>>,
    /// What the server is doing, for [`Server::status`].
    status: Arc<Publisher>,
    /// The configured sessions, for [`Server::sessions`].
    sessions: Arc<Registry>,
}

struct Running {
    addr: SocketAddr,
    /// The node's own admin listener's address (`admin_listen`).
    admin_addr: Option<SocketAddr>,
    /// The offer proxies' addresses (0013 §5): SOCKS5, HTTP.
    offer_proxies: (Option<SocketAddr>, Option<SocketAddr>),
    /// [`Server::shutdown`]: the graceful stop.
    stop: Option<oneshot::Sender<()>>,
    /// [`Server::close`]: the immediate stop. Dropping it (with the server) stops it too.
    kill: watch::Sender<bool>,
}

impl Server {
    /// Load the users, the host key, the backend and the TLS files (Go `NewServer`). Does not
    /// touch the network.
    pub fn new(config: Config) -> Result<Server, Error> {
        require_extended(config.extended, &extension_settings(&config), "extended")
            .map_err(Error::Extension)?;
        require_domain(
            !config.extension_domain.is_empty(),
            &domain_settings(&config),
            "extension_domain",
        )
        .map_err(Error::Extension)?;
        let log = Logger::new("server", config.verbose, config.log.clone());
        let audit = audit_file(&config)?;
        #[cfg_attr(not(feature = "ext"), allow(unused_mut))]
        let mut capabilities = capabilities(&config);
        #[cfg(feature = "ext")]
        let ext_policy;
        #[cfg(not(feature = "ext"))]
        let ext_policy = ExtPolicy;
        #[cfg(feature = "ext")]
        let ext_host = {
            let enabled = chisel_core::ext::plan_registration(
                &config.extensions,
                &config.enabled_extensions,
                &config.extension_settings,
                &capabilities.iter().map(|c| c.name).collect::<Vec<_>>(),
                !config.extension_domain.is_empty(),
            )
            .map_err(|e| Error::Extension(e.to_string()))?;
            ext_policy = chisel_core::ext::ExtPolicy::new(&config.extensions, &enabled);
            let host = chisel_core::ext::Host::new(
                &enabled,
                config.extension_request_timeout,
                config.extension_max_channels,
                config.extension_grace_period,
                log.clone(),
            )
            .with_policy(ext_policy.store())
            .with_audit(Arc::new(chisel_core::ext::ExtAudit::new(
                log.clone(),
                audit
                    .clone()
                    .map(|file| file as Arc<dyn chisel_core::ext::AuditWriter>),
                "a session without a key",
            )));
            capabilities.extend(host.capabilities());
            Arc::new(host)
        };
        let extensions =
            Negotiation::from_config(config.extended, &config.extension_domain, capabilities)
                .map_err(Error::Extension)?;
        let pinned = pinned_users(non_empty(&config.auth)).map_err(Error::Auth)?;
        let users = Users::load(pinned, non_empty(&config.auth_file), log.clone())
            .map_err(Error::AuthFile)?;
        let users = Arc::new(users);
        // A key file is read as in Go, but one that others can read gets a warning (T-ID-4).
        if let Some(path) = non_empty(&config.key_file).filter(|k| !k.starts_with("ck-"))
            && let Some(warning) = chisel_core::fsperm::key_file_warning(path)
        {
            info!(log, "{warning}");
        }
        let key = chisel_core::keys::server_key(
            non_empty(&config.key_file),
            non_empty(&config.key_seed),
            &|_| None,
        )
        // Go's `server.Errorf` (server/server.go:99,107,111) prefixes `server: `.
        .map_err(|e| Error::Key(format!("server: {e}")))?;
        let vpn = vpn_addressing(&config, &key.fingerprint())?;
        if !config.admin {
            if let Some(name) = admin_settings(&config).first() {
                return Err(Error::Extension(format!("{name} requires admin")));
            }
        } else if config.identities.is_empty() {
            return Err(Error::Extension("admin requires identities".into()));
        }
        let admin_listen = non_empty(&config.admin_listen)
            .map(admin_listen_addr)
            .transpose()
            .map_err(|e| Error::Extension(format!("admin_listen: {e}")))?;
        check_fleet_settings(&config).map_err(Error::Extension)?;
        let identities = load_identities(
            &config,
            &users,
            &log,
            vpn.as_ref().map(|v| v.pool),
            ext_policy,
        )?;
        // Identity-only servers are valid, so no error; but mappings need wire names (0005 §4).
        if config.extension_domain.is_empty()
            && !config.no_mappings
            && identities.as_ref().is_some_and(|i| i.grants_mappings())
        {
            info!(
                log,
                "identities grant mappings, but dynamic mappings are not offered \
                 without --extension-domain"
            );
        }
        let mappings = mappings_hub(&config, audit.clone());
        let joins = joins(&config, identities.as_ref(), &log)?;
        let admin = admin_hub(&config, &key, identities.as_ref(), &log)?;
        let fleet_joins = fleet_accept(&config, &key, &log)?;
        let backend = non_empty(&config.backend)
            .map(http::Backend::parse)
            .transpose()
            .map_err(Error::Backend)?;
        acme::check_exclusive(
            &config.tls.domains,
            non_empty(&config.tls.key),
            non_empty(&config.tls.cert),
        )
        .map_err(Error::Tls)?;
        let trust = client_trust(&config.tls, identities.as_ref(), &log).map_err(Error::Tls)?;
        let tls = tls_acceptor(&config.tls, config.require_pq, trust, &log)
            .map_err(Error::Tls)?
            .map(session::Tls::Static);
        Ok(Server {
            fingerprint: key.fingerprint(),
            key: Arc::new(key),
            users,
            identities,
            log,
            backend,
            tls,
            extensions,
            #[cfg(feature = "ext")]
            ext_host,
            mappings,
            joins,
            admin,
            admin_listen,
            fleet_joins,
            vpn,
            offer_local: offer_local(&config.vpn_offer_local)?,
            offer_consumers: load_consumers(&config.vpn_offer_consumers, &config.vpn_offer_local)?,
            config,
            lifecycle: Lifecycle::default(),
            running: Mutex::new(None),
            status: Arc::new(crate::status::idle()),
            sessions: Arc::default(),
        })
    }

    /// Stop agreeing the extension `name` and cancel its part in every session (decision 0016
    /// §8): `cancelled()` completes, handlers still running after the grace period are
    /// dropped, `session_closed` is called, and the session closes unless the extension keeps
    /// it. There is no way to enable it again short of a new `Server`. Disabling it twice is
    /// fine; naming one that this server does not run is an error.
    #[cfg(feature = "ext")]
    pub fn disable_extension(&self, name: &str) -> Result<(), Error> {
        if self.ext_host.disable(name, "disabled by the embedder") {
            Ok(())
        } else {
            Err(Error::Extension(format!(
                "extension \"{name}\": this server does not run it"
            )))
        }
    }

    /// Every registered extension, in registration order, with its state (0016 §8).
    #[cfg(feature = "ext")]
    pub fn extensions(&self) -> Vec<chisel_core::ext::ExtensionInfo> {
        self.config
            .extensions
            .iter()
            .map(|ext| self.ext_host.info(&ext.capability()))
            .collect()
    }

    /// The VPN address pool (decision 0007 §3), with `vpn`: what the L3 device routes
    /// (decision 0019 §4).
    pub fn vpn_pool(&self) -> Option<chisel_core::vpn::pool::Pool> {
        self.vpn.as_ref().map(|v| v.pool)
    }

    /// The host key's SHA256 fingerprint, for clients' `--fingerprint` (Go `GetFingerprint`).
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Listen on `host:port` and serve in the background (Go `Start`). Port `"0"` picks a
    /// free port; see [`Server::local_addr`].
    pub async fn start(&self, host: &str, port: &str) -> Result<(), Error> {
        if !self.lifecycle.begin() {
            return Err(Error::AlreadyStarted);
        }
        let started = self.serve(host, port).await;
        if let Err(e) = &started {
            self.status.set(Status::Stopped {
                error: Some(e.to_string()),
            });
            self.lifecycle.abandon();
        }
        started
    }

    async fn serve(&self, host: &str, port: &str) -> Result<(), Error> {
        let watcher = tokio::spawn(self.users.clone().watch());
        let identities_watcher = self.identities.clone().map(|i| tokio::spawn(i.watch()));
        // The tasks that stop with the server besides the watchers above: the TLS files' watcher,
        // and the offers' proxies and reserved prefixes' feed, added below.
        let offer_tasks = Arc::new(Mutex::new(Vec::<tokio::task::JoinHandle<()>>::new()));
        if let Some(session::Tls::Static(live)) = &self.tls {
            offer_tasks
                .lock()
                .unwrap()
                .push(tokio::spawn(live.clone().watch()));
        }
        let stop_watchers = {
            let offer_tasks = offer_tasks.clone();
            move || {
                watcher.abort();
                if let Some(w) = &identities_watcher {
                    w.abort();
                }
                for task in offer_tasks.lock().unwrap().drain(..) {
                    task.abort();
                }
            }
        };
        if self.config.reverse {
            info!(self.log, "Reverse tunnelling enabled");
        }
        info!(self.log, "Fingerprint {}", self.fingerprint);
        if !self.users.is_empty() {
            info!(self.log, "User authentication enabled");
        }
        if self.backend.is_some() {
            info!(self.log, "Reverse proxy enabled");
        }
        let (tls, extra) = with_acme(
            &self.config.tls.domains,
            self.tls.clone(),
            port,
            self.config.require_pq,
            &self.log,
        );
        let (listener, addr, quic) = match bind_serving(host, port, |udp| {
            if !self.config.quic {
                return Ok(None);
            }
            crate::quic::Quic::start(
                udp,
                self.config.quic_advertise.clone(),
                self.config.require_pq,
                self.log.clone(),
            )
            .map(Some)
        })
        .await
        {
            Ok(bound) => bound,
            Err(e) => {
                stop_watchers();
                return Err(e);
            }
        };
        let proto = if tls.is_some() { "https" } else { "http" };
        info!(self.log, "Listening on {proto}://{host}:{port}{extra}");
        let own = match self.bind_admin_listener(proto).await {
            Ok(own) => own,
            Err(e) => {
                stop_watchers();
                if let Some(quic) = &quic {
                    quic.close();
                }
                return Err(Error::Listen(e));
            }
        };
        let admin_addr = own.as_ref().map(|(_, addr)| *addr);
        if let Some(vpn) = &self.vpn {
            info!(
                self.log,
                "VPN address pool {}, {}", vpn.pool.v4, vpn.pool.v6
            );
        }
        let offers = self
            .vpn
            .as_ref()
            .filter(|_| self.config.vpn_offer)
            .map(|v| {
                Arc::new(
                    crate::vpn::Offers::new(
                        self.config.vpn_offer_hold,
                        chisel_core::offers::Limits {
                            pool: vec![v.pool.v4, v.pool.v6],
                            local: Some(addr.ip())
                                .filter(|ip| !ip.is_unspecified())
                                .into_iter()
                                .collect(),
                        },
                    )
                    .with_flows(crate::offer_flows::FlowConfig {
                        max_flows: self.config.vpn_offer_max_flows,
                        local: self.offer_local.clone(),
                        consumers: self.offer_consumers.clone(),
                    }),
                )
            });
        let mut offer_proxies = (None, None);
        if let Some(offers) = &offers {
            offer_tasks
                .lock()
                .unwrap()
                .extend(self.follow_offerable_prefixes(offers));
            offer_tasks
                .lock()
                .unwrap()
                .extend(self.follow_consumers_file(offers));
            match self.start_offer_proxies(offers).await {
                Ok((addrs, tasks)) => {
                    offer_proxies = addrs;
                    offer_tasks.lock().unwrap().extend(tasks);
                }
                Err(e) => {
                    stop_watchers();
                    if let Some(quic) = &quic {
                        quic.close();
                    }
                    return Err(Error::Listen(e));
                }
            }
        }
        if let Some(admin) = &self.admin {
            let (socks, http) = offer_proxies;
            let listen = [Some(addr), admin_addr, socks, http];
            admin.serving(
                listen.iter().flatten().map(ToString::to_string).collect(),
                self.vpn
                    .as_ref()
                    .map(|v| [v.pool.v4.to_string(), v.pool.v6.to_string()]),
                offers.clone(),
            );
            let warnings = tokio::spawn(admin.clone().warn_hourly(self.log.clone()));
            let limits = tokio::spawn(admin.clone().watch_limits(self.log.clone()));
            let local = tokio::spawn(admin.clone().watch_local(self.log.clone()));
            let pulls = tokio::spawn(admin.clone().pull_every());
            offer_tasks
                .lock()
                .unwrap()
                .extend([warnings, limits, local, pulls]);
        }
        if let Some(quic) = &quic {
            info!(self.log, "QUIC listening on udp://{}", quic.local_addr());
        }
        let options = session::Options {
            quic: quic.clone(),
            keepalive: self.config.keepalive,
            reverse: self.config.reverse,
            socks5: self.config.socks5,
            require_pq: self.config.require_pq,
            users: self.users.clone(),
            identities: self.identities.clone(),
            vpn: self
                .config
                .vpn
                .then(|| crate::icmp::egress(self.log.clone())),
            vpn_dns: self.vpn.as_ref().map(|v| v.dns.clone()).unwrap_or_default(),
            vpn_offers: offers.clone(),
            vpn_l3: self.config.vpn_l3,
            vpn_l3_hub: self.config.vpn_device.clone().map(|device| {
                let own = match self.vpn.as_ref().and_then(|v| v.local.clone()) {
                    Some(own) => crate::l3::OwnSource::Fixed(own),
                    None => crate::l3::OwnSource::Read(std::sync::Arc::new(crate::l3::read_local)),
                };
                crate::l3::Hub::start(device, own)
            }),
            tls,
            backend: self.backend.clone(),
            extensions: self.extensions.clone(),
            admin: self.admin.clone(),
            #[cfg(feature = "ext")]
            ext: Some(self.ext_host.clone()),
            mappings: self.mappings.clone(),
            joins: self.joins.clone(),
            fleet_joins: self.fleet_joins.clone(),
            // One throttle for every listener: a source's failures and its unauthenticated
            // connections count the same wherever it connects.
            throttle: self.config.extended.then(|| {
                crate::throttle::Throttle::new(
                    self.config.login_throttle,
                    self.config.max_unauthenticated,
                )
            }),
            log: self.log.clone(),
            sessions: self.sessions.clone(),
            ..session::Options::from_env(&|k| std::env::var(k).ok())
        };
        let own = own.map(|(listener, _)| (listener, options.admin_only()));
        let (stop, stopped) = oneshot::channel();
        let (kill, mut killed) = watch::channel(false);
        let key = self.key.clone();
        let finisher = self.lifecycle.finisher();
        let status = self.status.clone();
        // Before the task that publishes the stop can run.
        status.set(Status::Listening { addr });
        tokio::spawn(async move {
            let shutdown = async {
                let _ = stopped.await;
            };
            // The admin listener runs on its own: its failure stops it alone, never the main
            // listener. A stop of the server stops it too.
            let (halt, halted) = watch::channel(false);
            let own = own.map(|(listener, options)| {
                tokio::spawn(serve_admin_listener(listener, key.clone(), options, halted))
            });
            let shutdown = async {
                shutdown.await;
                let _ = halt.send(true);
            };
            let (result, graceful) = tokio::select! {
                result = session::serve(listener, &key, options, shutdown) => {
                    let graceful = result.is_ok();
                    (result, graceful)
                }
                _ = killed.wait_for(|k| *k) => (Ok(()), false),
            };
            if let Some(own) = own {
                match graceful {
                    true => {
                        let _ = own.await;
                    }
                    false => own.abort(),
                }
            }
            if let Some(quic) = &quic {
                quic.close();
            }
            // The serve future, with the listener, is dropped by now, so nothing listens once
            // `wait` returns. Established SSH sessions run in tasks of their own and live on,
            // like Go's hijacked connections.
            stop_watchers();
            status.set(Status::Stopped {
                error: result
                    .as_ref()
                    .err()
                    .map(|e| Error::Serve(e.clone()).to_string()),
            });
            finisher.finish(result);
        });
        *self.lock() = Some(Running {
            addr,
            admin_addr,
            offer_proxies,
            stop: Some(stop),
            kill,
        });
        Ok(())
    }

    /// Bind the node's own admin listener (`admin_listen`, 0015 §2), if set: the listener and
    /// its address. A port alone was read as loopback; any other address is logged as
    /// reachable from the network.
    async fn bind_admin_listener(
        &self,
        proto: &str,
    ) -> std::io::Result<Option<(tokio::net::TcpListener, SocketAddr)>> {
        let Some((host, port)) = &self.admin_listen else {
            return Ok(None);
        };
        let listener = bind(host, port).await?;
        let addr = listener.local_addr()?;
        let reach = match addr.ip().is_loopback() {
            true => "loopback only",
            false => "reachable from the network",
        };
        info!(
            self.log,
            "Admin listening on {proto}://{addr}: the admin API only, {reach}"
        );
        if addr.ip().is_unspecified() {
            info!(
                self.log,
                "Warning: the admin listener is on every address of this host, reachable from \
                 the network: name one address, or keep it behind a firewall"
            );
        }
        Ok(Some((listener, addr)))
    }

    /// Keep the registry's reserved prefixes (0013 §8) those the identities' `offer` rules name
    /// now, and the proxies' view of the global policy file (0013 §10), after every reload; the
    /// task that does it, if there are identities.
    fn follow_offerable_prefixes(
        &self,
        offers: &Arc<crate::vpn::Offers>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let ids = self.identities.clone()?;
        offers.set_reserved(ids.offerable());
        offers.set_global(ids.global());
        let offers = offers.clone();
        let mut changed = ids.subscribe();
        Some(tokio::spawn(async move {
            while changed.changed().await.is_ok() {
                offers.set_reserved(ids.offerable());
                offers.set_global(ids.global());
            }
        }))
    }

    /// Reload the consumers file (crs-3j2z) into the proxies whenever it changes, keeping the
    /// consumers they have when it does not load; the task that does it, if there is a file.
    fn follow_consumers_file(
        &self,
        offers: &Arc<crate::vpn::Offers>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let path = non_empty(&self.config.vpn_offer_consumers)?.to_owned();
        let (offers, log) = (offers.clone(), self.log.clone());
        let watching =
            chisel_core::watch::watch_file(path.clone(), move || match read_consumers(&path) {
                Ok(consumers) => {
                    info!(log, "{} consumers reloaded from: {path}", consumers.len());
                    offers.set_consumers(consumers);
                }
                Err(e) => info!(log, "Failed to reload the consumers file: {e}"),
            });
        Some(tokio::spawn(watching))
    }

    /// Bind and serve the offer proxies (0013 §5) that are set: their addresses (SOCKS5, HTTP)
    /// and tasks. Both are bound before either is served, so a failure leaves nothing running.
    #[allow(clippy::type_complexity)]
    async fn start_offer_proxies(
        &self,
        offers: &Arc<crate::vpn::Offers>,
    ) -> std::io::Result<(
        (Option<SocketAddr>, Option<SocketAddr>),
        Vec<tokio::task::JoinHandle<()>>,
    )> {
        let bind = |setting: &str| {
            let setting = setting.to_owned();
            let log = self.log.clone();
            async move {
                match setting.as_str() {
                    "" => Ok(None),
                    setting => offer_proxy_listener(setting, &log).await.map(Some),
                }
            }
        };
        let socks = bind(&self.config.vpn_offer_socks).await?;
        let http = bind(&self.config.vpn_offer_http).await?;
        let addr =
            |l: &Option<tokio::net::TcpListener>| l.as_ref().and_then(|l| l.local_addr().ok());
        let addrs = (addr(&socks), addr(&http));
        let mut tasks = Vec::new();
        if let Some(listener) = socks {
            tasks.push(tokio::spawn(crate::offer_proxy::serve_socks(
                listener,
                offers.clone(),
                self.log.clone(),
            )));
        }
        if let Some(listener) = http {
            tasks.push(tokio::spawn(crate::offer_proxy::serve_http(
                listener,
                offers.clone(),
                self.log.clone(),
            )));
        }
        Ok((addrs, tasks))
    }

    /// The address of the SOCKS5 proxy into the offered networks, once started.
    pub fn offer_socks_addr(&self) -> Option<SocketAddr> {
        self.lock().as_ref().and_then(|r| r.offer_proxies.0)
    }

    /// The address of the HTTP proxy into the offered networks, once started.
    pub fn offer_http_addr(&self) -> Option<SocketAddr> {
        self.lock().as_ref().and_then(|r| r.offer_proxies.1)
    }

    /// The address the server listens on, once started.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.lock().as_ref().map(|r| r.addr)
    }

    /// The address of the node's own admin listener (`admin_listen`), once started.
    pub fn admin_local_addr(&self) -> Option<SocketAddr> {
        self.lock().as_ref().and_then(|r| r.admin_addr)
    }

    /// What the server is doing now (decision 0010 §4): idle until [`Server::start`], then
    /// listening, and at last stopped.
    pub fn status(&self) -> Status {
        self.status.now()
    }

    /// The server's status changes: the status now first, then each change.
    pub fn status_changes(&self) -> StatusChanges {
        crate::status::changes(&self.status)
    }

    /// The configured sessions, by number, with their counters read now (decision 0010 §4).
    /// A session is listed once its config is accepted, until it ends.
    pub fn sessions(&self) -> Vec<SessionStats> {
        self.sessions.list()
    }

    /// The session list as it changes: the list now first, then after each session that
    /// comes or goes.
    pub fn session_changes(&self) -> SessionChanges {
        self.sessions.subscribe()
    }

    /// Wait until the server stops (Go `Wait`). A shutdown or close is `Ok`. Several tasks
    /// may wait at once.
    pub async fn wait(&self) -> Result<(), Error> {
        match self.lifecycle.wait().await {
            None => Err(Error::NotStarted),
            Some(result) => result.map_err(Error::Serve),
        }
    }

    /// [`Server::start`], then [`Server::wait`] (Go `Run`).
    pub async fn run(&self, host: &str, port: &str) -> Result<(), Error> {
        self.start(host, port).await?;
        self.wait().await
    }

    /// Stop gracefully, like cancelling Go's `StartContext` context: stop accepting and give
    /// plain HTTP requests `CHISEL_SHUTDOWN_GRACE` (5s) to finish.
    ///
    /// Connected clients keep their sessions, as in Go: a WebSocket tunnel is a hijacked
    /// connection, which Go's `http.Server.Shutdown` leaves to its handler
    /// (`share/cnet/http_server.go:46-74`). A session ends when its client or the network ends
    /// it, or when the process exits.
    pub fn shutdown(&self) {
        if let Some(stop) = self.lock().as_mut().and_then(|r| r.stop.take()) {
            let _ = stop.send(());
        }
    }

    /// Stop now, with no grace period (Go `Close`): drop the listener and every connection
    /// that has not become a tunnel yet. Once [`Server::wait`] returns, nothing listens.
    ///
    /// Connected clients keep their sessions, as in Go: `Close` is `http.Server.Close`, which
    /// leaves hijacked connections, every WebSocket tunnel among them, to their handlers
    /// (`server/server.go:189-191`, `share/cnet/http_server.go:76-83`). A session ends when
    /// its client or the network ends it, or when the process exits.
    pub fn close(&self) {
        if let Some(running) = self.lock().as_ref() {
            running.kill.send_replace(true);
        }
    }

    /// Add a user, or replace the one of that name (Go `AddUser`). Each address pattern is a
    /// Go regex source; the first bad one is an error and nothing changes. An authfile reload
    /// drops users added here.
    pub fn add_user(&self, name: &str, pass: &str, addrs: &[&str]) -> Result<(), Error> {
        let user = User::new(name, pass, addrs.iter().copied()).compile()?;
        self.users.upsert(user);
        Ok(())
    }

    /// Remove a user, the `auth` user included (Go `DeleteUser`).
    pub fn delete_user(&self, name: &str) {
        self.users.remove(name);
    }

    /// Replace every user, the `auth` user included; an empty list turns authentication off
    /// (Go `ResetUsers`). On a bad pattern nothing changes. An authfile reload replaces them
    /// with the file's users plus the `auth` user.
    pub fn reset_users(&self, users: Vec<User>) -> Result<(), Error> {
        let users = users
            .into_iter()
            .map(User::compile)
            .collect::<Result<_, _>>()?;
        self.users.replace(users);
        Ok(())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Running>> {
        self.running.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server")
            .field("fingerprint", &self.fingerprint)
            .field("local_addr", &self.local_addr())
            .finish()
    }
}

/// Dropping a server closes it. Drop cannot wait, so the listener is released as soon as the
/// runtime next runs the serving task.
impl Drop for Server {
    fn drop(&mut self) {
        self.close();
    }
}

/// The audit file `config` names by `audit` or its alias `mappings_audit` (0016 Q3), opened
/// once for every writer, so a bad path stops the server. `None` outside extension mode.
fn audit_file(config: &Config) -> Result<Option<Arc<crate::audit::AuditFile>>, Error> {
    let (path, what) = match (non_empty(&config.audit), non_empty(&config.mappings_audit)) {
        _ if !config.extended => return Ok(None),
        (Some(audit), Some(alias)) if audit != alias => {
            return Err(Error::Extension(
                "audit and mappings_audit name different files; set one".into(),
            ));
        }
        (Some(path), _) => (path, "audit file"),
        (None, Some(path)) => (path, "mappings audit file"),
        (None, None) => return Ok(None),
    };
    let file = crate::audit::AuditFile::open(path, what).map_err(Error::Extension)?;
    Ok(Some(Arc::new(file)))
}

/// The mappings hub for `config` (decision 0011): none outside extension mode or with
/// `no_mappings`.
fn mappings_hub(
    config: &Config,
    audit: Option<Arc<crate::audit::AuditFile>>,
) -> Option<Arc<crate::mappings::Hub>> {
    if !config.extended || config.no_mappings {
        return None;
    }
    Some(Arc::new(crate::mappings::Hub::new(
        crate::mappings::Settings {
            max: config.mappings_max,
            allow_privileged: config.mappings_allow_privileged,
            audit,
            resolve: crate::mappings::Resolve::system(),
        },
    )))
}

/// The enrolment side of `config.invites` (decision 0015 §16); it adds to the identities, so
/// it needs them.
fn joins(
    config: &Config,
    identities: Option<&Arc<Identities>>,
    log: &Logger,
) -> Result<Option<Arc<Joins>>, Error> {
    if config.invites.is_empty() {
        return Ok(None);
    }
    let identities =
        identities.ok_or_else(|| Error::Extension("invites requires identities".into()))?;
    info!(log, "Invites enabled: {}", config.invites);
    Ok(Some(Arc::new(Joins::new(
        &config.invites,
        &config.identities,
        identities.clone(),
        &config.extension_domain,
        log.clone(),
    ))))
}

/// The identities index for `config.identities` (decision 0006 §3). `Server::new` has already
/// refused it without extension mode.
fn load_identities(
    config: &Config,
    users: &Arc<Users>,
    log: &Logger,
    vpn_pool: Option<Pool>,
    ext: ExtPolicy,
) -> Result<Option<Arc<Identities>>, Error> {
    let Some(path) = non_empty(&config.identities) else {
        if !config.vpn_policy.is_empty() {
            return Err(Error::Extension("vpn_policy requires identities".into()));
        }
        return Ok(None);
    };
    Identities::load_ext(
        path,
        users.clone(),
        log.clone(),
        vpn_pool,
        non_empty(&config.vpn_policy),
        ext,
        config.admin.then_some(crate::identities::AdminLoad {
            max_days: config.admin_max_grant,
            joined: Some(joined_source(config)),
        }),
    )
    .map(|i| Some(Arc::new(i)))
    .map_err(Error::Identities)
}

/// The node admin API (decision 0015), with `admin`. `Server::new` has already required
/// the identities.
fn admin_hub(
    config: &Config,
    key: &HostKey,
    identities: Option<&Arc<Identities>>,
    log: &Logger,
) -> Result<Option<Arc<crate::admin::Hub>>, Error> {
    let Some(identities) = identities.filter(|_| config.admin) else {
        return Ok(None);
    };
    let audit = admin_audit(config);
    let settings = crate::admin::Settings {
        node: chisel_core::identities::fingerprint(key.ssh_key().public_key()),
        name: config.admin_name.clone(),
        audit,
        domain: config.extension_domain.clone(),
        limits: non_empty(&config.admin_limits).map(str::to_owned),
        store: admin_store(config),
        freeze: non_empty(&config.admin_freeze_file).map(str::to_owned),
        // The fetch mechanism (stores, mirrors, `fleet-fetch@D`) is crs-rdqf.14's.
        fetch: None,
        log: log.clone(),
    };
    crate::admin::Hub::new(settings, identities.clone())
        .map(|hub| Some(Arc::new(hub)))
        .map_err(Error::Extension)
}

/// The admin audit: `admin_audit`, or `<identities>.admin-audit.jsonl`.
pub(crate) fn admin_audit(config: &Config) -> String {
    match non_empty(&config.admin_audit) {
        Some(path) => path.to_owned(),
        None => format!("{}.admin-audit.jsonl", config.identities),
    }
}

/// The admin store: `admin_store`, or `<identities>.fleet.d` beside the identities file.
pub(crate) fn admin_store(config: &Config) -> String {
    match non_empty(&config.admin_store) {
        Some(path) => path.to_owned(),
        None => format!("{}.fleet.d", config.identities),
    }
}

/// Where a node finds its joined grant, and what it must match (decision 0015 §14.4).
pub(crate) fn joined_source(config: &Config) -> crate::identities::JoinedSource {
    crate::identities::JoinedSource {
        file: format!("{}/{}", admin_store(config), JOINED_FILE),
        fleet: non_empty(&config.fleet_join).map(str::to_owned),
        trust: non_empty(&config.fleet_trust).map(str::to_owned),
        krl: non_empty(&config.fleet_krl).map(str::to_owned),
    }
}

/// The auto-join settings of `config` that are set, by field name (decision 0015 §14).
fn fleet_settings(config: &Config) -> Vec<&'static str> {
    let mut set = vec![
        (!config.fleet_join.is_empty(), "fleet_join"),
        (!config.fleet_trust.is_empty(), "fleet_trust"),
        (!config.fleet_join_cert.is_empty(), "fleet_join_cert"),
        (!config.fleet_join_url.is_empty(), "fleet_join_url"),
        (!config.fleet_tokens.is_empty(), "fleet_tokens"),
        (!config.fleet_krl.is_empty(), "fleet_krl"),
    ];
    set.extend(fleet_accept_settings(config));
    set.into_iter()
        .filter_map(|(set, name)| set.then_some(name))
        .collect()
}

/// The accepting side's settings apart from `fleet_tokens`: each needs it.
fn fleet_accept_settings(config: &Config) -> [(bool, &'static str); 7] {
    [
        (config.fleet_accept_auto_join, "fleet_accept_auto_join"),
        (config.fleet_max_nodes != 0, "fleet_max_nodes"),
        (!config.fleet_join_from.is_empty(), "fleet_join_from"),
        (
            !config.fleet_join_credentials.is_empty(),
            "fleet_join_credentials",
        ),
        (config.fleet_join_confirm, "fleet_join_confirm"),
        (!config.fleet_join_ca.is_empty(), "fleet_join_ca"),
        (
            !config.fleet_join_host_cert.is_empty(),
            "fleet_join_host_cert",
        ),
    ]
}

/// What the auto-join settings need of each other (§14): the accepting side's settings need
/// `fleet_tokens`; a node's `fleet_join` needs `admin` and `fleet_trust`, which needs it.
pub(crate) fn check_fleet_settings(config: &Config) -> Result<(), String> {
    if config.fleet_tokens.is_empty()
        && let Some((_, name)) = fleet_accept_settings(config).iter().find(|(set, _)| *set)
    {
        return Err(format!("{name} requires fleet_tokens"));
    }
    if !config.fleet_krl.is_empty()
        && config.fleet_tokens.is_empty()
        && config.fleet_join.is_empty()
    {
        return Err("fleet_krl requires fleet_tokens or fleet_join".into());
    }
    if !config.fleet_join.is_empty() {
        if !config.admin {
            return Err("fleet_join requires admin".into());
        }
        if config.fleet_trust.is_empty() {
            return Err("fleet_join requires fleet_trust".into());
        }
    } else if !config.fleet_trust.is_empty() {
        return Err("fleet_trust requires fleet_join".into());
    }
    match (
        config.fleet_join_cert.is_empty(),
        config.fleet_join_url.is_empty(),
    ) {
        (false, _) if config.fleet_join.is_empty() => {
            return Err("fleet_join_cert requires fleet_join".into());
        }
        (false, true) => return Err("fleet_join_cert requires fleet_join_url".into()),
        (true, false) => return Err("fleet_join_url requires fleet_join_cert".into()),
        _ => {}
    }
    let certs = crate::fleet_join::Credentials::parse(&config.fleet_join_credentials)?.cert;
    if certs && (config.fleet_join_ca.is_empty() || config.fleet_join_host_cert.is_empty()) {
        return Err(
            "fleet_join_credentials cert requires fleet_join_ca and fleet_join_host_cert".into(),
        );
    }
    Ok(())
}

/// The accepting side of auto-join, with `fleet_tokens`; its audit sits beside the store.
fn fleet_accept(
    config: &Config,
    key: &HostKey,
    log: &Logger,
) -> Result<Option<Arc<crate::fleet_join::Accept>>, Error> {
    let Some(tokens) = non_empty(&config.fleet_tokens) else {
        return Ok(None);
    };
    let join_from = config
        .fleet_join_from
        .iter()
        .flat_map(|l| l.split(','))
        .map(|range| {
            range
                .trim()
                .parse::<chisel_core::prefix::Prefix>()
                .map_err(|e| {
                    Error::Extension(format!(
                        "fleet_join_from {:?}: {e}",
                        chisel_core::control::safe_text(range, 64)
                    ))
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let credentials = crate::fleet_join::Credentials::parse(&config.fleet_join_credentials)
        .map_err(Error::Extension)?;
    crate::fleet_join::Accept::new(crate::fleet_join::AcceptSettings {
        accept: config.fleet_accept_auto_join,
        tokens: tokens.to_owned(),
        audit: format!("{tokens}.admin-audit.jsonl"),
        max_nodes: (config.fleet_max_nodes != 0).then_some(config.fleet_max_nodes),
        join_from,
        credentials,
        confirm: config.fleet_join_confirm,
        domain: config.extension_domain.clone(),
        ca: config.fleet_join_ca.clone(),
        host_cert: config.fleet_join_host_cert.clone(),
        krl: config.fleet_krl.clone(),
        host_key: key
            .ssh_key()
            .public_key()
            .to_openssh()
            .map_err(|e| Error::Key(e.to_string()))?,
        log: log.clone(),
    })
    .map(|accept| Some(Arc::new(accept)))
    .map_err(Error::Extension)
}

/// The admin settings of `config` that are set apart from `admin` itself, by field name: they
/// need `admin`.
fn admin_settings(config: &Config) -> Vec<&'static str> {
    [
        (!config.admin_name.is_empty(), "admin_name"),
        (config.admin_max_grant != ADMIN_MAX_GRANT, "admin_max_grant"),
        (!config.admin_audit.is_empty(), "admin_audit"),
        (!config.admin_limits.is_empty(), "admin_limits"),
        (!config.admin_store.is_empty(), "admin_store"),
        (!config.admin_freeze_file.is_empty(), "admin_freeze_file"),
        (!config.admin_listen.is_empty(), "admin_listen"),
    ]
    .into_iter()
    .filter_map(|(set, name)| set.then_some(name))
    .collect()
}

/// Serve the node's own admin listener until `halted` turns true. A failure (its accept
/// failing, say, out of file descriptors) stops this listener only: it is logged and audited,
/// and the main listener goes on.
async fn serve_admin_listener(
    listener: tokio::net::TcpListener,
    key: Arc<HostKey>,
    options: session::Options,
    halted: watch::Receiver<bool>,
) {
    let (admin, log) = (options.admin.clone(), options.log.clone());
    let halt = async move {
        let mut halted = halted;
        let _ = halted.wait_for(|h| *h).await;
    };
    if let Err(e) = session::serve(listener, &key, options, halt).await {
        info!(
            log,
            "The admin listener stopped: {e}; the main listener goes on"
        );
        if let Some(admin) = admin {
            admin.listener_stopped(&e);
        }
    }
}

/// `admin_listen` read strictly (0015 §2): a port alone, which binds loopback, or `HOST:PORT`
/// with an IP literal, IPv6 in brackets; the host and port to bind. A name is refused: what it
/// resolves to, and so what is exposed, could change under the operator.
fn admin_listen_addr(value: &str) -> Result<(String, String), String> {
    let port = |p: &str| -> Result<String, String> {
        let valid = !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit());
        match valid && p.parse::<u32>().is_ok_and(|n| n <= 65535) {
            true => Ok(p.to_owned()),
            false => Err(format!("{value:?} is not a port, or a host and port")),
        }
    };
    if !value.contains(':') {
        return Ok(("127.0.0.1".into(), port(value)?));
    }
    let bad = || format!("{value:?} is not a port, or a host and port");
    if let Some(rest) = value.strip_prefix('[') {
        let (host, p) = rest.split_once("]:").ok_or_else(bad)?;
        host.parse::<std::net::Ipv6Addr>().map_err(|_| bad())?;
        return Ok((format!("[{host}]"), port(p)?));
    }
    let (host, p) = value.split_once(':').ok_or_else(bad)?;
    host.parse::<std::net::Ipv4Addr>().map_err(|_| bad())?;
    Ok((host.to_owned(), port(p)?))
}

/// A setting that is not empty (Go treats an empty flag or env value as unset).
fn non_empty(v: &str) -> Option<&str> {
    Some(v).filter(|v| !v.is_empty())
}

/// Listen like Go's `net.Listen("tcp", host:port)`, with its error text for a port
/// outside 0..=65535.
async fn bind(host: &str, port: &str) -> std::io::Result<tokio::net::TcpListener> {
    if port.parse::<u64>().is_ok_and(|p| p > 65535) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("listen tcp: address {port}: invalid port"),
        ));
    }
    chisel_tunnel::listen::tcp(&format!("{host}:{port}")).await
}

/// What [`bind_serving`]'s UDP side bound: the port it got.
trait UdpBound {
    fn udp_port(&self) -> u16;
}

impl UdpBound for Arc<crate::quic::Quic> {
    fn udp_port(&self) -> u16 {
        self.local_addr().port()
    }
}

#[cfg(test)]
impl UdpBound for std::net::UdpSocket {
    fn udp_port(&self) -> u16 {
        self.local_addr().map_or(0, |a| a.port())
    }
}

/// Listen on `host:port` and bind the UDP side (QUIC) to the same port number with `udp`, which
/// answers `Ok(None)` when there is none; the address it listens on comes with it. A port that
/// was named is tried once, TCP first. With port `0` the **UDP side picks** (it is handed port
/// `0`) and TCP follows: Windows reserves port ranges per protocol, so the UDP twin of a
/// TCP-chosen port can be forbidden (os error 10013) block after block, while a port the OS gave
/// UDP is one UDP may use (crs-xr0u). When that port is taken on TCP another is picked, the busy
/// UDP side held until one binds, so it is never picked twice (crs-ik9j).
async fn bind_serving<Q: UdpBound>(
    host: &str,
    port: &str,
    mut udp: impl FnMut(SocketAddr) -> Result<Option<Q>, String>,
) -> Result<(tokio::net::TcpListener, SocketAddr, Option<Q>), Error> {
    const AUTOMATIC_ATTEMPTS: usize = 16;
    let listener = bind(host, port).await.map_err(Error::Listen)?;
    let addr = listener.local_addr().map_err(Error::Listen)?;
    if port != "0" {
        let quic = udp(addr).map_err(|e| Error::Listen(std::io::Error::other(e)))?;
        return Ok((listener, addr, quic));
    }
    // The automatic listener stands for the host's address, and serves when there is no UDP side.
    let mut busy = Vec::new();
    let mut last = std::io::Error::other("no port");
    for _ in 0..AUTOMATIC_ATTEMPTS {
        let side = match udp(SocketAddr::new(addr.ip(), 0)) {
            Ok(None) => return Ok((listener, addr, None)),
            Ok(Some(side)) => side,
            Err(e) => {
                last = std::io::Error::other(e);
                continue;
            }
        };
        let port = side.udp_port();
        if port == addr.port() {
            return Ok((listener, addr, Some(side)));
        }
        match bind(host, &port.to_string()).await {
            Ok(follows) => {
                let addr = follows.local_addr().map_err(Error::Listen)?;
                return Ok((follows, addr, Some(side)));
            }
            Err(e) => {
                last = e;
                busy.push(side);
            }
        }
    }
    Err(Error::Listen(last))
}

/// Listen for an offer proxy on `[ADDR:]PORT`, by default on `127.0.0.1`. Anyone who can
/// reach the port is `@local` (decision 0013 §5), so an address that is not loopback is warned
/// about.
async fn offer_proxy_listener(
    setting: &str,
    log: &Logger,
) -> std::io::Result<tokio::net::TcpListener> {
    let (host, port) = setting.rsplit_once(':').unwrap_or(("127.0.0.1", setting));
    let loopback = host
        .trim_matches(['[', ']'])
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback());
    if !loopback {
        info!(
            log,
            "VPN offer proxy on {host}:{port}: anyone who can reach the port is @local"
        );
    }
    let listener = bind(host, port).await?;
    info!(
        log,
        "VPN offer proxy listening on {}",
        listener.local_addr()?
    );
    Ok(listener)
}

/// Where a server takes client certificates from (decision 0006 §11.2, §11.6).
pub(crate) enum Trust {
    /// No client certificate is asked for.
    None,
    /// `--tls-ca`: Go's rule, with this path.
    Ca(String),
    /// `--tls-client-roots system`.
    System,
    /// Fingerprint or SPKI pins in the identities file, no CA.
    Pins(Arc<Identities>),
}

/// Decide the trust from the flags and the identities file, or refuse to start: a certificate
/// bound by SAN is only as good as the CA that issued it, so with no CA it never starts.
fn client_trust(
    tls: &TlsConfig,
    identities: Option<&Arc<Identities>>,
    log: &Logger,
) -> Result<Trust, String> {
    let system = match tls.client_roots.as_str() {
        "" => false,
        "system" => true,
        other => return Err(format!("--tls-client-roots must be system, not {other:?}")),
    };
    let binds = identities.is_some_and(|i| i.binds_certs());
    if system {
        if non_empty(&tls.ca).is_some() {
            return Err("--tls-client-roots system cannot be combined with --tls-ca".into());
        }
        if !binds {
            return Err(
                "--tls-client-roots system: no identity in the identities file binds a certificate"
                    .into(),
            );
        }
        info!(
            log,
            "--tls-client-roots system: any certificate chaining to a public CA is verified; \
             only identities with an exact URI or DNS SAN can match"
        );
        return Ok(Trust::System);
    }
    if let Some(ca) = non_empty(&tls.ca) {
        return Ok(Trust::Ca(ca.to_owned()));
    }
    if identities.is_some_and(|i| i.binds_san()) {
        return Err(
            "identities file binds certificates by SAN but no CA is configured (--tls-ca)".into(),
        );
    }
    Ok(match identities.filter(|_| binds) {
        Some(identities) => Trust::Pins(identities.clone()),
        None => Trust::None,
    })
}

/// TLS is on when both the key and the cert are set (`server/server_listen.go:26`).
fn tls_acceptor(
    tls: &TlsConfig,
    require_pq: bool,
    trust: Trust,
    log: &Logger,
) -> Result<Option<Arc<crate::live_tls::LiveTls>>, String> {
    let (Some(key), Some(cert)) = (non_empty(&tls.key), non_empty(&tls.cert)) else {
        return Ok(None);
    };
    crate::live_tls::LiveTls::load(key, cert, trust, require_pq, log)
        .map(|live| Some(Arc::new(live)))
}

/// Adds the ACME manager for `domains` when no key/cert pair is set
/// (`server_listen.go:31-36`), logging its cache directory; the second value is the
/// `Listening on` line's port warning.
fn with_acme(
    domains: &[String],
    tls: Option<session::Tls>,
    port: &str,
    require_pq: bool,
    log: &Logger,
) -> (Option<session::Tls>, &'static str) {
    if tls.is_some() || domains.is_empty() {
        return (tls, "");
    }
    let settings = acme::Settings::from_env(&|k| std::env::var(k).ok(), &acme::os_user_home);
    let manager = acme::Manager::new(domains.to_vec(), settings, require_pq, log.clone());
    (Some(session::Tls::Acme(manager)), acme::port_warning(port))
}

#[cfg(test)]
mod tests {
    use super::{Config, Server, User, bind_serving, capabilities};

    /// crs-ik9j: with port `0` one side picks the port, and the other side's port of that
    /// number can belong to someone else (another test's socket, another process). Starting the
    /// server then failed, flaking `crates/client/tests/quic.rs`. It must take another port
    /// instead. Since crs-xr0u the UDP side picks, so here its first choice is held on TCP.
    #[tokio::test]
    async fn an_automatic_port_is_picked_again_when_its_tcp_twin_is_taken() {
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let taken = held.local_addr().unwrap();
        let mut tried = Vec::new();
        let (listener, _, quic) = bind_serving("127.0.0.1", "0", |addr| {
            tried.push(addr);
            let at = if tried.len() == 1 { taken } else { addr };
            std::net::UdpSocket::bind(at)
                .map(Some)
                .map_err(|e| e.to_string())
        })
        .await
        .unwrap();
        assert_eq!(tried.len(), 2);
        let port = listener.local_addr().unwrap().port();
        assert_ne!(port, taken.port());
        assert_eq!(quic.unwrap().local_addr().unwrap().port(), port);
    }

    /// crs-xr0u: Windows reserves UDP port ranges apart from TCP ones, so the UDP twin of every
    /// port the TCP side picks can be forbidden (os error 10013), block after block, and every
    /// QUIC test failed to start its server. With QUIC on, an automatic port must be one the
    /// UDP side chose, with TCP following it.
    #[tokio::test]
    async fn an_automatic_port_is_one_the_udp_side_chose() {
        let mut asked = Vec::new();
        let (listener, _, quic) = bind_serving("127.0.0.1", "0", |addr| {
            asked.push(addr);
            if addr.port() != 0 {
                return Err("os error 10013: access forbidden".to_owned());
            }
            std::net::UdpSocket::bind(addr)
                .map(Some)
                .map_err(|e| e.to_string())
        })
        .await
        .expect("no port the UDP side may bind");
        let udp = quic.unwrap().local_addr().unwrap();
        assert_eq!(udp.port(), listener.local_addr().unwrap().port());
        assert_eq!(asked[0].port(), 0, "{asked:?}");
    }

    /// A port the operator named is theirs to fix: no other port is served instead.
    #[tokio::test]
    async fn a_named_port_whose_udp_twin_is_taken_is_an_error() {
        let named = super::bind("127.0.0.1", "0").await.unwrap();
        let port = named.local_addr().unwrap().port().to_string();
        drop(named);
        let mut tries = 0;
        let result = bind_serving::<std::net::UdpSocket>("127.0.0.1", &port, |_| {
            tries += 1;
            Err("Address already in use".to_owned())
        })
        .await;
        assert!(result.is_err());
        assert_eq!(tries, 1);
    }

    /// Decision 0006 §6: the server implements `identity` only when it has an identities file.
    #[test]
    fn identity_is_a_capability_only_with_an_identities_file() {
        let plain = Config {
            extended: true,
            ..Config::default()
        };
        assert!(capabilities(&plain).is_empty());
        let keys = Config {
            identities: "ids.json".into(),
            ..plain
        };
        assert!(capabilities(&keys).contains(&chisel_core::identities::CAPABILITY));
    }

    /// Decision 0011 §2: a server with key identities implements `mappings` too, unless
    /// `no_mappings`.
    #[test]
    fn mappings_is_a_capability_with_identities_unless_turned_off() {
        let keys = Config {
            extended: true,
            identities: "ids.json".into(),
            ..Config::default()
        };
        assert_eq!(
            capabilities(&keys),
            [
                chisel_core::identities::CAPABILITY,
                chisel_core::mappings::wire::CAPABILITY
            ]
        );
        let off = Config {
            no_mappings: true,
            ..keys
        };
        assert_eq!(capabilities(&off), [chisel_core::identities::CAPABILITY]);
    }

    /// B-204: the throttle settings are extension settings, with the documented defaults.
    #[test]
    fn throttle_settings_need_extended() {
        let base = || Config {
            key_seed: "throttle".into(),
            ..Config::default()
        };
        assert_eq!((base().login_throttle, base().max_unauthenticated), (5, 32));
        for (config, name) in [
            (
                Config {
                    login_throttle: 0,
                    ..base()
                },
                "login_throttle",
            ),
            (
                Config {
                    max_unauthenticated: 0,
                    ..base()
                },
                "max_unauthenticated",
            ),
        ] {
            match Server::new(config) {
                Err(super::Error::Extension(e)) => {
                    assert_eq!(e, format!("{name} requires extended"))
                }
                Err(e) => panic!("{name}: {e}"),
                Ok(_) => panic!("{name} accepted without extended"),
            }
        }
    }

    /// Decision 0011 §3, §4, §7: the mapping settings are extension settings.
    #[test]
    fn mapping_settings_need_extended() {
        let base = || Config {
            key_seed: "mappings".into(),
            ..Config::default()
        };
        assert_eq!(base().mappings_max, 1024, "0011 §7's default");
        let cases: [(Config, &str); 4] = [
            (
                Config {
                    no_mappings: true,
                    ..base()
                },
                "no_mappings",
            ),
            (
                Config {
                    mappings_max: 5,
                    ..base()
                },
                "mappings_max",
            ),
            (
                Config {
                    mappings_allow_privileged: true,
                    ..base()
                },
                "mappings_allow_privileged",
            ),
            (
                Config {
                    mappings_audit: "audit.jsonl".into(),
                    ..base()
                },
                "mappings_audit",
            ),
        ];
        for (config, setting) in cases {
            match Server::new(config) {
                Err(super::Error::Extension(e)) => {
                    assert_eq!(e, format!("{setting} requires extended"))
                }
                Err(e) => panic!("{setting}: {e}"),
                Ok(_) => panic!("{setting} accepted without extended"),
            }
        }
    }

    /// T-ID-4: a key file open to group or others is warned about, as ssh does, but still
    /// used (Go has no check); an inline key and a private file are quiet.
    #[cfg(unix)]
    #[test]
    fn a_server_key_file_open_to_others_is_warned_about_but_used() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("chisel-keyperm-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("key");
        std::fs::write(
            &path,
            chisel_core::keys::PrivateKey::from_seed(b"x").chisel_key(),
        )
        .unwrap();
        let path = path.to_str().unwrap().to_owned();
        let lines = |key_file: &str, mode: u32| {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
            let sink = seen.clone();
            let config = Config {
                key_file: key_file.into(),
                log: Some(chisel_core::log::LogSink::new(move |r| {
                    sink.lock().unwrap().push(r.line())
                })),
                ..Config::default()
            };
            Server::new(config).expect("the key is used");
            seen.lock().unwrap().clone()
        };
        let warning = format!(
            "server: key file {path} is accessible by group or others (mode 644); anyone who can read it can impersonate this server: chmod 600 {path}"
        );
        assert!(lines(&path, 0o644).contains(&warning));
        assert!(!lines(&path, 0o600).iter().any(|l| l.contains("key file")));
        let inline = chisel_core::keys::PrivateKey::from_seed(b"y").chisel_key();
        assert!(!lines(&inline, 0o644).iter().any(|l| l.contains("key file")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 0013 §10: `vpn_policy` (`--vpn-policy`) is an extension setting, and its lists live
    /// with the key identities, so it needs an identities file.
    #[test]
    fn the_global_policy_needs_extended_and_an_identities_file() {
        let base = || Config {
            key_seed: "policy".into(),
            vpn_policy: "policy.json".into(),
            ..Config::default()
        };
        match Server::new(base()) {
            Err(super::Error::Extension(e)) => assert_eq!(e, "vpn_policy requires extended"),
            Err(e) => panic!("{e}"),
            Ok(_) => panic!("accepted without extended"),
        }
        let extended = Config {
            extended: true,
            ..base()
        };
        match Server::new(extended) {
            Err(super::Error::Extension(e)) => assert_eq!(e, "vpn_policy requires identities"),
            Err(e) => panic!("{e}"),
            Ok(_) => panic!("accepted without identities"),
        }
    }

    /// 0015 §14: the auto-join settings are extension settings; the token store has a wire
    /// name, the accepting side's settings need it, and a node's `fleet_join` needs `admin` and
    /// a trust anchor, which needs `fleet_join`.
    #[test]
    fn fleet_settings_need_their_switches() {
        let refused = |config: Config| match Server::new(config) {
            Err(super::Error::Extension(e)) => e,
            Err(e) => panic!("{e}"),
            Ok(_) => panic!("accepted"),
        };
        let tokens = Config {
            key_seed: "fleet".into(),
            fleet_tokens: "tokens.json".into(),
            ..Config::default()
        };
        assert_eq!(refused(tokens.clone()), "fleet_tokens requires extended");
        let extended = Config {
            extended: true,
            ..tokens
        };
        assert_eq!(
            refused(extended.clone()),
            "fleet_tokens requires extension_domain"
        );
        let domain = Config {
            extension_domain: "example.org".into(),
            fleet_tokens: String::new(),
            ..extended
        };
        for (name, config) in [
            (
                "fleet_accept_auto_join",
                Config {
                    fleet_accept_auto_join: true,
                    ..domain.clone()
                },
            ),
            (
                "fleet_max_nodes",
                Config {
                    fleet_max_nodes: 3,
                    ..domain.clone()
                },
            ),
            (
                "fleet_join_from",
                Config {
                    fleet_join_from: vec!["10.0.0.0/8".into()],
                    ..domain.clone()
                },
            ),
            (
                "fleet_join_credentials",
                Config {
                    fleet_join_credentials: vec!["token".into()],
                    ..domain.clone()
                },
            ),
            (
                "fleet_join_confirm",
                Config {
                    fleet_join_confirm: true,
                    ..domain.clone()
                },
            ),
        ] {
            assert_eq!(refused(config), format!("{name} requires fleet_tokens"));
        }
        let accepting = Config {
            fleet_tokens: "tokens.json".into(),
            fleet_accept_auto_join: true,
            ..domain.clone()
        };
        let bad_from = Config {
            fleet_join_from: vec!["not-a-network".into()],
            ..accepting.clone()
        };
        assert!(refused(bad_from).contains("fleet_join_from"));
        let bad_kind = Config {
            fleet_join_credentials: vec!["password".into()],
            ..accepting
        };
        assert!(refused(bad_kind).contains("credentials"));

        let joining = Config {
            fleet_join: "home".into(),
            ..domain.clone()
        };
        assert_eq!(refused(joining.clone()), "fleet_join requires admin");
        let ids = crate::identities::tests::File::new("fleet-join-config", &serde_json::json!({}));
        let admin = Config {
            admin: true,
            identities: ids.path().to_owned(),
            ..joining
        };
        assert_eq!(refused(admin.clone()), "fleet_join requires fleet_trust");
        let trust_only = Config {
            fleet_join: String::new(),
            fleet_trust: "anchor.pub".into(),
            ..admin
        };
        assert_eq!(refused(trust_only), "fleet_trust requires fleet_join");
    }

    /// 0015 §14.3, credential 2: a node's certificate needs the accepting node's URL and the
    /// consent to join, and the URL needs the certificate; taking certificates needs the fleet
    /// CA and the accepting node's own host certificate, and the CA settings need the store.
    #[test]
    fn fleet_certificate_settings_need_their_partners() {
        let refused = |config: Config| match Server::new(config) {
            Err(super::Error::Extension(e)) => e,
            Err(e) => panic!("{e}"),
            Ok(_) => panic!("accepted"),
        };
        let ids = crate::identities::tests::File::new("fleet-cert-config", &serde_json::json!({}));
        let domain = Config {
            key_seed: "fleet".into(),
            extended: true,
            extension_domain: "example.org".into(),
            ..Config::default()
        };
        let joining = Config {
            admin: true,
            identities: ids.path().to_owned(),
            fleet_join: "home".into(),
            fleet_trust: "ca.pub".into(),
            ..domain.clone()
        };
        let cert = Config {
            fleet_join_cert: "node-cert.pub".into(),
            ..joining.clone()
        };
        assert_eq!(
            refused(cert.clone()),
            "fleet_join_cert requires fleet_join_url"
        );
        assert_eq!(
            refused(Config {
                fleet_join_url: "https://hub.example.org".into(),
                ..joining
            }),
            "fleet_join_url requires fleet_join_cert"
        );
        assert_eq!(
            refused(Config {
                admin: false,
                identities: String::new(),
                fleet_join: String::new(),
                fleet_trust: String::new(),
                fleet_join_url: "https://hub.example.org".into(),
                ..cert
            }),
            "fleet_join_cert requires fleet_join"
        );
        for (name, config) in [
            (
                "fleet_join_ca",
                Config {
                    fleet_join_ca: "fleet-ca.pub".into(),
                    ..domain.clone()
                },
            ),
            (
                "fleet_join_host_cert",
                Config {
                    fleet_join_host_cert: "host-cert.pub".into(),
                    ..domain.clone()
                },
            ),
        ] {
            assert_eq!(refused(config), format!("{name} requires fleet_tokens"));
        }
        let taking = Config {
            fleet_tokens: "tokens.json".into(),
            fleet_join_credentials: vec!["cert".into()],
            fleet_join_ca: "fleet-ca.pub".into(),
            ..domain
        };
        assert_eq!(
            refused(taking),
            "fleet_join_credentials cert requires fleet_join_ca and fleet_join_host_cert"
        );
    }

    /// 0015 §14.6, §17: a joining node may have its own `fleet_krl`, consulted at every admin
    /// certificate login, so it needs `fleet_join` (or `fleet_tokens`) and reaches the
    /// joined grant's source.
    #[test]
    fn a_joining_node_takes_its_own_krl() {
        let joining = Config {
            key_seed: "fleet".into(),
            extended: true,
            extension_domain: "example.org".into(),
            admin: true,
            identities: "identities.json".into(),
            fleet_join: "home".into(),
            fleet_trust: "ca.pub".into(),
            fleet_krl: "fleet.krl".into(),
            ..Config::default()
        };
        assert_eq!(super::check_fleet_settings(&joining), Ok(()));
        assert_eq!(
            super::joined_source(&joining).krl.as_deref(),
            Some("fleet.krl")
        );
        let alone = Config {
            fleet_join: String::new(),
            fleet_trust: String::new(),
            ..joining
        };
        assert_eq!(
            super::check_fleet_settings(&alone),
            Err("fleet_krl requires fleet_tokens or fleet_join".into())
        );
    }

    /// 0015 §2: `--admin` is an extension setting with wire names, for key identities only,
    /// and its own settings need it.
    #[test]
    fn admin_settings_need_extended_a_domain_identities_and_admin() {
        let refused = |config: Config| match Server::new(config) {
            Err(super::Error::Extension(e)) => e,
            Err(e) => panic!("{e}"),
            Ok(_) => panic!("accepted"),
        };
        let base = Config {
            key_seed: "admin".into(),
            admin: true,
            ..Config::default()
        };
        assert_eq!(refused(base.clone()), "admin requires extended");
        let extended = Config {
            extended: true,
            ..base
        };
        assert_eq!(refused(extended.clone()), "admin requires extension_domain");
        assert_eq!(
            refused(Config {
                extension_domain: "example.org".into(),
                ..extended.clone()
            }),
            "admin requires identities"
        );
        for (name, config) in [
            (
                "admin_name",
                Config {
                    admin: false,
                    admin_name: "gw".into(),
                    ..extended.clone()
                },
            ),
            (
                "admin_max_grant",
                Config {
                    admin: false,
                    admin_max_grant: 3,
                    ..extended.clone()
                },
            ),
            (
                "admin_audit",
                Config {
                    admin: false,
                    admin_audit: "a.jsonl".into(),
                    ..extended.clone()
                },
            ),
            (
                "admin_limits",
                Config {
                    admin: false,
                    admin_limits: "limits.json".into(),
                    ..extended.clone()
                },
            ),
            (
                "admin_store",
                Config {
                    admin: false,
                    admin_store: "fleet.d".into(),
                    ..extended.clone()
                },
            ),
            (
                "admin_freeze_file",
                Config {
                    admin: false,
                    admin_freeze_file: "freeze".into(),
                    ..extended.clone()
                },
            ),
            (
                "admin_listen",
                Config {
                    admin: false,
                    admin_listen: "127.0.0.1:0".into(),
                    ..extended.clone()
                },
            ),
        ] {
            assert_eq!(refused(config), format!("{name} requires admin"));
        }
    }

    /// 0015 §3: once started, the admin API knows where the server listens.
    #[tokio::test]
    async fn a_started_server_tells_the_admin_api_where_it_listens() {
        let key = crate::identities::test_keys::alice();
        let file = crate::identities::tests::File::new(
            "admin-listen",
            &serde_json::json!({"alice": {"keys": [key.line], "admin": {"role": "reader"}}}),
        );
        let audit = format!("{}.admin-audit.jsonl", file.path());
        let server = Server::new(Config {
            key_seed: "admin".into(),
            extended: true,
            extension_domain: "example.org".into(),
            identities: file.path().into(),
            admin: true,
            ..Config::default()
        })
        .unwrap();
        server.start("127.0.0.1", "0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let hub = server.admin.as_ref().expect("admin is on");
        assert_eq!(hub.listening(), [addr.to_string()]);
        server.close();
        let _ = std::fs::remove_file(audit);
    }

    /// 0015 §2, 0017 §3.7 route 3: `admin_listen` without `extended` is refused like every
    /// extension setting, so the node's own admin listener is never on in Go's mode.
    #[test]
    fn admin_listen_needs_extended() {
        let refused = match Server::new(Config {
            key_seed: "admin-listen".into(),
            admin_listen: "127.0.0.1:0".into(),
            ..Config::default()
        }) {
            Err(super::Error::Extension(e)) => e,
            Err(e) => panic!("{e}"),
            Ok(_) => panic!("accepted"),
        };
        assert_eq!(refused, "admin_listen requires extended");
    }

    /// An admin node with `admin_listen` set to `listen`, reading `file`.
    fn listening(file: &crate::identities::tests::File, listen: &str) -> Config {
        Config {
            key_seed: "admin-listen".into(),
            extended: true,
            extension_domain: "example.org".into(),
            identities: file.path().into(),
            admin: true,
            admin_listen: listen.into(),
            ..Config::default()
        }
    }

    /// The admin listener's address is read strictly at load: a port alone, or a host and a
    /// port, and nothing else, so a typo never binds somewhere the operator did not mean.
    #[test]
    fn admin_listen_takes_a_port_or_a_host_and_port_and_nothing_else() {
        let key = crate::identities::test_keys::alice();
        let file = crate::identities::tests::File::new(
            "admin-listen-addr",
            &serde_json::json!({"alice": {"keys": [key.line], "admin": {"role": "reader"}}}),
        );
        for bad in [
            "host:",
            ":",
            "port",
            "127.0.0.1",
            "127.0.0.1:65536",
            "127.0.0.1:-1",
            "[::1",
            "::1:0",
            "127.0.0.1:0 ",
            "a b:1",
            "localhost:0",
            "admin.example.org:9443",
            "[localhost]:0",
        ] {
            match Server::new(listening(&file, bad)) {
                Err(super::Error::Extension(e)) => {
                    assert!(e.starts_with("admin_listen: "), "{bad:?}: {e}")
                }
                Err(e) => panic!("{bad:?}: {e}"),
                Ok(_) => panic!("{bad:?} accepted"),
            }
        }
        for good in ["0", "9443", "127.0.0.1:0", "[::1]:0", "0.0.0.0:0", "[::]:0"] {
            if let Err(e) = Server::new(listening(&file, good)) {
                panic!("{good:?}: {e}");
            }
        }
        let _ = std::fs::remove_file(format!("{}.admin-audit.jsonl", file.path()));
    }

    /// 0015 §2: a port alone binds loopback, so the listener is reachable from the network
    /// only when the operator names a host; the admin API lists it beside the main listener.
    #[tokio::test]
    async fn an_admin_listener_on_a_port_alone_binds_loopback_and_is_listed() {
        let key = crate::identities::test_keys::alice();
        let file = crate::identities::tests::File::new(
            "admin-listen-loopback",
            &serde_json::json!({"alice": {"keys": [key.line], "admin": {"role": "reader"}}}),
        );
        let server = Server::new(listening(&file, "0")).unwrap();
        server.start("127.0.0.1", "0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let own = server.admin_local_addr().expect("the admin listener is up");
        assert!(own.ip().is_loopback(), "{own}");
        assert_ne!(own, addr);
        let hub = server.admin.as_ref().expect("admin is on");
        assert_eq!(hub.listening(), [addr.to_string(), own.to_string()]);
        server.close();
        let _ = std::fs::remove_file(format!("{}.admin-audit.jsonl", file.path()));
    }

    /// Every address, `0.0.0.0` or `[::]`, is an operator's choice the node takes, and says
    /// loudly at start that it took.
    #[tokio::test]
    async fn an_admin_listener_on_every_address_is_warned_about() {
        let key = crate::identities::test_keys::alice();
        let file = crate::identities::tests::File::new(
            "admin-listen-any",
            &serde_json::json!({"alice": {"keys": [key.line], "admin": {"role": "reader"}}}),
        );
        let lines = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let to = lines.clone();
        let server = Server::new(Config {
            log: Some(chisel_core::log::LogSink::new(move |r| {
                to.lock().unwrap().push(r.line())
            })),
            ..listening(&file, "0.0.0.0:0")
        })
        .unwrap();
        server.start("127.0.0.1", "0").await.unwrap();
        let warned = lines.lock().unwrap().iter().any(|l| {
            l.contains("Warning: the admin listener is on every address")
                && l.contains("reachable from the network")
        });
        assert!(warned, "{:?}", lines.lock().unwrap());
        server.close();
        let _ = std::fs::remove_file(format!("{}.admin-audit.jsonl", file.path()));
    }

    /// The admin listener's port is taken: the start fails and nothing is left listening.
    #[tokio::test]
    async fn an_admin_listener_that_cannot_bind_fails_the_start() {
        let key = crate::identities::test_keys::alice();
        let file = crate::identities::tests::File::new(
            "admin-listen-taken",
            &serde_json::json!({"alice": {"keys": [key.line], "admin": {"role": "reader"}}}),
        );
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = taken.local_addr().unwrap().port();
        let server = Server::new(listening(&file, &format!("127.0.0.1:{port}"))).unwrap();
        assert!(server.start("127.0.0.1", "0").await.is_err());
        assert_eq!(server.local_addr(), None);
        assert_eq!(server.admin_local_addr(), None);
        let _ = std::fs::remove_file(format!("{}.admin-audit.jsonl", file.path()));
    }

    /// §4: an audit file that cannot be opened stops the server from starting.
    #[test]
    fn an_audit_file_that_cannot_be_opened_is_fatal() {
        let dir = std::env::temp_dir();
        let config = Config {
            key_seed: "mappings".into(),
            extended: true,
            extension_domain: "example.org".into(),
            mappings_audit: dir.to_string_lossy().into_owned(),
            ..Config::default()
        };
        match Server::new(config) {
            Err(super::Error::Extension(e)) => assert!(
                e.starts_with("Failed to open the mappings audit file "),
                "{e}"
            ),
            Err(e) => panic!("{e}"),
            Ok(_) => panic!("a directory was opened as the audit file"),
        }
    }

    /// Decision 0007 §2.4: `vpn` is a capability only of a server started with it.
    #[test]
    fn vpn_is_a_capability_only_with_vpn_set() {
        let vpn = Config {
            extended: true,
            vpn: true,
            ..Config::default()
        };
        assert_eq!(capabilities(&vpn), [chisel_core::vpn::CAPABILITY]);
    }

    /// Decision 0019 §8: `vpn-l3` is a capability only of a server started with `vpn` and
    /// `vpn_l3`, and the setting needs `vpn`; a server without it never offers it.
    #[test]
    fn vpn_l3_is_a_capability_only_with_vpn_and_vpn_l3_set() {
        let config = |vpn: bool, vpn_l3: bool| Config {
            vpn,
            vpn_l3,
            ..vpn_config(&[], &[])
        };
        assert_eq!(
            capabilities(&config(true, true)),
            [
                chisel_core::vpn::CAPABILITY,
                chisel_core::vpn::l3::CAPABILITY
            ]
        );
        assert_eq!(
            capabilities(&config(true, false)),
            [chisel_core::vpn::CAPABILITY]
        );
        assert_eq!(extension_error(config(false, true)), "vpn_l3 requires vpn");
        // Slice L3: the device L3 packets leave through is the L3 mode's alone.
        let (device, _end) = chisel_tunnel::packet_device::packet_device(1);
        let stray = Config {
            vpn_device: Some(device),
            ..config(true, false)
        };
        assert_eq!(extension_error(stray), "vpn_device requires vpn_l3");
        assert!(super::extension_settings(&config(true, true)).contains(&"vpn_l3"));
        assert!(!super::extension_settings(&config(true, false)).contains(&"vpn_l3"));
    }

    /// Decision 0013 §2: `vpn-offer` is a capability only of a server started with `vpn` and
    /// `vpn_offer`, and the setting needs both `vpn` and the extension domain.
    #[test]
    fn vpn_offer_is_a_capability_only_with_vpn_and_vpn_offer_set() {
        let config = |vpn: bool, vpn_offer: bool| Config {
            vpn,
            vpn_offer,
            ..vpn_config(&[], &[])
        };
        assert_eq!(
            capabilities(&config(true, true)),
            [
                chisel_core::vpn::CAPABILITY,
                chisel_core::vpn::OFFER_CAPABILITY
            ]
        );
        assert_eq!(
            capabilities(&config(true, false)),
            [chisel_core::vpn::CAPABILITY]
        );
        assert_eq!(
            extension_error(config(false, true)),
            "vpn_offer requires vpn"
        );
        assert!(super::domain_settings(&config(true, true)).contains(&"vpn_offer"));
        assert!(
            super::extension_settings(&config(true, true)).contains(&"vpn_offer"),
            "an extension setting needs `extended`"
        );
    }

    /// Decision 0013 §5: the proxies' settings need `vpn_offer`, and a bad `@local` rule is an
    /// extension error naming it.
    #[test]
    fn the_offer_proxy_settings_need_vpn_offer_and_a_good_local_rule() {
        let with = |vpn_offer: bool, edit: fn(&mut Config)| {
            let mut config = Config {
                vpn: true,
                vpn_offer,
                ..vpn_config(&[], &[])
            };
            edit(&mut config);
            config
        };
        let socks: fn(&mut Config) = |c| c.vpn_offer_socks = "1080".into();
        assert_eq!(
            extension_error(with(false, socks)),
            "vpn_offer_socks requires vpn_offer"
        );
        let hold: fn(&mut Config) = |c| c.vpn_offer_hold = std::time::Duration::from_secs(60);
        assert_eq!(
            extension_error(with(false, hold)),
            "vpn_offer_hold requires vpn_offer"
        );
        assert!(Server::new(with(true, socks)).is_ok());
        let bad: fn(&mut Config) = |c| c.vpn_offer_local = vec!["not a rule".into()];
        assert!(
            extension_error(with(true, bad)).starts_with("vpn_offer_local \"not a rule\""),
            "{}",
            extension_error(with(true, bad))
        );
        let from: fn(&mut Config) = |c| c.vpn_offer_local = vec!["ops -> 10.0.0.0/8".into()];
        assert!(extension_error(with(true, from)).starts_with("vpn_offer_local"));
    }

    /// crs-wwxa.19: `vpn_offer_consumers` needs `vpn_offer`, excludes `vpn_offer_local`, and
    /// its file is checked at start: missing, not JSON, a bad rule or an empty password each
    /// name the setting.
    #[test]
    fn the_consumers_file_is_checked_at_start() {
        let file =
            |tag: &str, json: serde_json::Value| crate::identities::tests::File::new(tag, &json);
        let with = |path: &str, edit: fn(&mut Config)| {
            let mut config = Config {
                vpn: true,
                vpn_offer: true,
                vpn_offer_consumers: path.into(),
                ..vpn_config(&[], &[])
            };
            edit(&mut config);
            config
        };
        let nothing: fn(&mut Config) = |_| {};
        let good = file(
            "consumers-good",
            serde_json::json!({"ann": {"password": "pw", "allow": ["10.8.0.0/16:22/tcp"]}}),
        );
        assert!(Server::new(with(good.path(), nothing)).is_ok());
        let off: fn(&mut Config) = |c| c.vpn_offer = false;
        assert_eq!(
            extension_error(with(good.path(), off)),
            "vpn_offer_consumers requires vpn_offer"
        );
        let local: fn(&mut Config) = |c| c.vpn_offer_local = vec!["10.0.0.0/8".into()];
        assert_eq!(
            extension_error(with(good.path(), local)),
            "vpn_offer_consumers replaces vpn_offer_local: give one"
        );
        assert!(
            extension_error(with("/nonexistent/consumers.json", nothing))
                .starts_with("vpn_offer_consumers: ")
        );
        let bad = |tag: &str, json: serde_json::Value| {
            let f = file(tag, json);
            (extension_error(with(f.path(), nothing)), f)
        };
        assert!(
            bad(
                "consumers-rule",
                serde_json::json!({"ann": {"password": "pw", "allow": ["10.0.0.0/99"]}})
            )
            .0
            .starts_with("vpn_offer_consumers: ann: ")
        );
        assert_eq!(
            bad(
                "consumers-empty",
                serde_json::json!({"ann": {"password": "", "allow": []}})
            )
            .0,
            "vpn_offer_consumers: ann: the password is empty"
        );
        assert!(
            bad("consumers-shape", serde_json::json!(["ann"]))
                .0
                .starts_with("vpn_offer_consumers: ")
        );
    }

    /// Slice L4: the pool addresses come from, which `--vpn-helper` routes into the L3 device;
    /// none without `vpn`.
    #[test]
    fn vpn_pool_is_the_pool_addresses_come_from() {
        let server = Server::new(vpn_config(&["100.70.0.0/16", "fd00:70::/48"], &[])).unwrap();
        let pool = server.vpn_pool().expect("a pool");
        assert_eq!(pool.v4.to_string(), "100.70.0.0/16");
        assert_eq!(pool.v6.to_string(), "fd00:70::/48");
        assert!(Server::new(Config::default()).unwrap().vpn_pool().is_none());
    }

    fn vpn_config(pool: &[&str], dns: &[&str]) -> Config {
        Config {
            key_seed: "vpn-pool".into(),
            extended: true,
            extension_domain: "chisel.example".into(),
            vpn: true,
            vpn_pool: pool.iter().map(|p| (*p).to_owned()).collect(),
            vpn_dns: dns.iter().map(|d| (*d).to_owned()).collect(),
            ..Config::default()
        }
    }

    fn extension_error(config: Config) -> String {
        match Server::new(config) {
            Err(super::Error::Extension(e)) => e,
            Err(e) => panic!("not an extension error: {e}"),
            Ok(_) => panic!("accepted"),
        }
    }

    /// Decision 0007 §3, review answer 2: the default pool follows the host key, and
    /// `vpn_pool` replaces a family of it.
    #[test]
    fn the_vpn_pool_follows_the_host_key_unless_set() {
        let server = Server::new(vpn_config(&[], &[])).unwrap();
        let pool = server.vpn.as_ref().expect("a vpn server has a pool").pool;
        assert_eq!(
            pool,
            chisel_core::vpn::pool::Pool::derived(server.fingerprint()),
            "drawn from the fingerprint, so the same on every start"
        );
        let set = Server::new(vpn_config(&["10.99.0.0/16"], &[])).unwrap();
        let set = set.vpn.as_ref().unwrap().pool;
        assert_eq!(set.v4.to_string(), "10.99.0.0/16");
        assert_eq!(set.v6, pool.v6);
        let plain = Server::new(Config::default()).unwrap();
        assert!(plain.vpn.is_none());
    }

    #[test]
    fn vpn_pool_and_dns_need_vpn_and_valid_values() {
        let without_vpn = |config: Config| Config {
            vpn: false,
            ..config
        };
        assert_eq!(
            extension_error(without_vpn(vpn_config(&["10.99.0.0/16"], &[]))),
            "vpn_pool requires vpn"
        );
        assert_eq!(
            extension_error(without_vpn(vpn_config(&[], &["10.0.0.53"]))),
            "vpn_dns requires vpn"
        );
        assert_eq!(
            extension_error(Config {
                extended: false,
                extension_domain: String::new(),
                ..vpn_config(&["10.99.0.0/16"], &[])
            }),
            "vpn requires extended"
        );
        assert_eq!(
            extension_error(vpn_config(&["10.99.0.0/31"], &[])),
            "--vpn-pool: 10.99.0.0/31 is too small; an IPv4 pool is /8 to /30"
        );
        assert_eq!(
            extension_error(vpn_config(&[], &["10.0.0.53:53"])),
            "--vpn-dns: invalid resolver \"10.0.0.53:53\": not an IP address"
        );
        assert!(
            Server::new(vpn_config(
                &["10.99.0.0/16", "fd00:99::/48"],
                &["10.0.0.53"]
            ))
            .is_ok()
        );
    }

    /// `Server.AddUser`/`DeleteUser`/`ResetUsers` (`server/server.go:220-246`) act on the
    /// index the SSH handshake authenticates against.
    #[test]
    fn runtime_user_management_reaches_the_live_index() {
        let config = Config {
            key_seed: "users".into(),
            auth: "pinned:pw".into(),
            ..Config::default()
        };
        let server = Server::new(config).unwrap();
        server
            .add_user("alice", "a", &["^10\\.0\\.0\\.1:80$"])
            .unwrap();
        let alice = server.users.authenticate("alice", "a").unwrap();
        assert!(alice.has_access("10.0.0.1:80"));
        assert!(!alice.has_access("10.0.0.2:80"));
        server.delete_user("alice");
        assert!(server.users.get("alice").is_none());
        server
            .reset_users(vec![User::new("bob", "b", [""])])
            .unwrap();
        assert!(server.users.get("pinned").is_none());
        assert!(
            server
                .users
                .authenticate("bob", "b")
                .unwrap()
                .has_access("any:1")
        );
        server.reset_users(Vec::new()).unwrap();
        assert!(server.users.is_empty());
    }
}

#[cfg(test)]
mod debug_tests {
    use super::*;

    /// A `{:?}` of a config in an embedder's log must not print a credential (crs-wwxa.12).
    #[test]
    fn a_configs_debug_text_holds_no_secret() {
        let config = Config {
            key_seed: "MARK-seed".into(),
            key_file: "ck-MARK-inline-key".into(),
            auth: "user:MARK-auth-pw".into(),
            auth_file: "/etc/chisel/users.json".into(),
            tls: TlsConfig {
                key: "MARK-tls-key".into(),
                ..TlsConfig::default()
            },
            ..Config::default()
        };
        let text = format!("{config:?}");
        for (n, marker) in [
            "MARK-seed",
            "MARK-inline-key",
            "MARK-auth-pw",
            "MARK-tls-key",
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                !text.contains(marker),
                "marker number {n} leaked into a Debug output"
            );
        }
        assert!(text.contains("/etc/chisel/users.json"), "{text}");
        let user = User::new("alice", "MARK-user-pw", ["^10\\."]);
        let text = format!("{user:?}");
        assert!(
            !text.contains("MARK-user-pw") && text.contains("alice"),
            "a user's Debug output leaked its password or lost its name"
        );
    }
}
