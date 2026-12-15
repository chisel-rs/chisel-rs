//! The embedding API's client handle (decision 0004), a port of Go's `client.Client`
//! (`client/client.go:74-330`).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use chisel_core::duration::{env_duration, parse_duration};
use chisel_core::extensions::{Capability, Extensions, Negotiation, require_extended};
use chisel_core::lifecycle::Lifecycle;
use chisel_core::log::{LogSink, Logger};
use chisel_core::redact::{self, HeaderNames, Secret};
use chisel_core::remote::{Remote, decode_remote};
use chisel_core::users::parse_auth;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

use crate::connect::{self, Agreed, Failure, Live};
use crate::mappings::{Mapping, MappingError, MappingLimits, MappingStats};
use crate::proxy::Proxy;
use crate::retry::Retry;
use crate::server_url::{ServerUrl, parse_server_url};
use crate::status::{Publisher, Status, StatusChanges};
use crate::tls;

/// A client's settings: Go's `client.Config`. `""` means unset, as an empty flag does.
///
/// Unlike the `chisel` binary, the library does not read `$AUTH`; it does read the
/// `CHISEL_*` tuning variables, as Go's library does.
#[derive(Clone)]
#[non_exhaustive]
pub struct Config {
    /// The chisel server: a URL, or `host:port` (http is assumed).
    pub server: String,
    /// Remotes such as `3000`, `3000:google.com:80`, `R:2222:localhost:22`, `socks`.
    pub remotes: Vec<String>,
    /// The server's expected SHA256 fingerprint. Empty: accept any host key.
    pub fingerprint: String,
    /// `<user>:<pass>` credentials.
    pub auth: String,
    /// SSH keepalive interval; zero disables it.
    pub keepalive: Duration,
    /// Retries before giving up; `None` retries forever.
    pub max_retry_count: Option<u32>,
    /// The first wait before reconnecting; doubles per attempt.
    pub min_retry_interval: Duration,
    /// The longest wait before reconnecting.
    pub max_retry_interval: Duration,
    /// An HTTP CONNECT or SOCKS5 proxy URL to reach the server through.
    pub proxy: String,
    /// Headers sent with the WebSocket upgrade, in order (Go `Headers`). A `Host` header
    /// replaces the server URL's host.
    pub headers: Vec<(String, String)>,
    /// TLS settings for `https://` and `wss://` servers.
    pub tls: TlsConfig,
    /// Debug lines, for this client only (Go `c.Debug`).
    pub verbose: bool,
    /// Where this client's log lines go. `None`: Go's stamped `client: …` lines on stderr.
    pub log: Option<LogSink>,
    /// chisel-rs extension mode (decision 0005): offer or accept extensions beyond Go chisel,
    /// negotiated with the peer. `false` (the default) is plain Go chisel, byte for byte.
    pub extended: bool,
    /// A pinned domain for extensions' wire names, `<name>@<domain>` (decision 0005 §4).
    /// Needs `extended`. Empty: use the server's.
    pub extension_domain: String,
    /// One-command chain (decision 0012): the jump hops, from this machine outwards, each
    /// reached through the one before it; `server` is the last hop. Empty: no chain. A
    /// chisel-rs extension, so it needs `extended`; on the wire every hop is a plain client.
    pub chain: Vec<Hop>,
    /// The client key for public-key authentication (decision 0006): the path of an
    /// unencrypted OpenSSH ed25519 private key, or the key itself when it starts with
    /// `-----BEGIN OPENSSH PRIVATE KEY-----`. Needs `extended`. Empty: password only.
    pub identity: String,
    /// VPN mode (decision 0007): reach the networks behind the server through a packet
    /// device; see [`vpn`](crate::vpn). Needs `extended`. `None`: no VPN.
    pub vpn: Option<crate::vpn::VpnConfig>,
    /// How often, while dynamic mappings exist, the client lists the server's to find ones
    /// the server removed, for instance after a policy change (decision 0011 §5); they then
    /// show as [`MappingState::Failed`](crate::MappingState::Failed). Default 30 s.
    pub mappings_list_interval: Duration,
    /// Offer only hybrid post-quantum key exchange, in SSH (`mlkem768x25519-sha256`) and in
    /// TLS (`X25519MLKEM768`, `secp256r1MLKEM768`), on every hop: a server that cannot do it
    /// fails the handshake instead of the connection falling back to a classical exchange.
    /// Off by default, because it refuses older peers. A local restriction of what the client
    /// offers, so it is not an extension and works with or without `extended`.
    pub require_pq: bool,
    /// Ask the server for a QUIC data path (decision 0008, amendment 1), attached to the
    /// session by a token and a pinned certificate, with the websocket path as the fallback.
    /// An extension setting: needs `extended`. Off by default.
    pub quic: bool,
    /// The extensions this binary registers (decision 0016 §3), the same ones a server takes.
    /// Registered ones are checked; only those named in `enabled_extensions` run. Needs the
    /// `ext` feature.
    #[cfg(feature = "ext")]
    pub extensions: Vec<Arc<dyn chisel_core::ext::Extension>>,
    /// The registered extensions to run, by name; needs `extended`. Fixed at `Client::new`:
    /// there is no way to enable one later (0016 §8).
    #[cfg(feature = "ext")]
    pub enabled_extensions: Vec<String>,
    /// Each extension's settings object, by name; `{}` when absent.
    #[cfg(feature = "ext")]
    pub extension_settings: std::collections::BTreeMap<String, serde_json::Value>,
    /// How long an extension's request handler, and a request or channel open it sends, may
    /// take. Default 30 s.
    #[cfg(feature = "ext")]
    pub extension_request_timeout: Duration,
    /// The most channels extensions may hold open (0016 §5). Default 1024.
    #[cfg(feature = "ext")]
    pub extension_max_channels: usize,
    /// How long an extension's handler may run on once its session ended or it was disabled.
    /// Default 5 s.
    #[cfg(feature = "ext")]
    pub extension_grace_period: Duration,
}

/// A jump hop of a chain (decision 0012 §4): its server and the per-connection settings of
/// [`Config`] for it. `proxy` stays [`Config`]'s, and reaches the first hop.
#[derive(Clone)]
#[non_exhaustive]
pub struct Hop {
    /// The hop's chisel server: a URL, or `host:port` (http is assumed).
    pub server: String,
    /// The hop server's expected SHA256 fingerprint. Empty: accept any host key.
    pub fingerprint: String,
    /// `<user>:<pass>` credentials for the hop's server.
    pub auth: String,
    /// SSH keepalive interval for the hop; zero disables it.
    pub keepalive: Duration,
    /// Headers sent with the hop's WebSocket upgrade, in order.
    pub headers: Vec<(String, String)>,
    /// TLS settings for an `https://` hop.
    pub tls: TlsConfig,
}

impl std::fmt::Debug for Hop {
    /// Without the credentials: `auth` and the header values.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hop")
            .field("server", &redact::url(&self.server))
            .field("fingerprint", &self.fingerprint)
            .field("auth", &Secret(&self.auth))
            .field("keepalive", &self.keepalive)
            .field("headers", &HeaderNames(&self.headers))
            .field("tls", &self.tls)
            .finish()
    }
}

impl Default for Hop {
    fn default() -> Self {
        Hop {
            server: String::new(),
            fingerprint: String::new(),
            auth: String::new(),
            keepalive: Duration::from_secs(25),
            headers: Vec::new(),
            tls: TlsConfig::default(),
        }
    }
}

impl std::fmt::Debug for Config {
    /// Without the credentials: `auth`, the proxy's password, the header values, an inline
    /// identity key and the TLS key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut f = f.debug_struct("Config");
        f.field("server", &redact::url(&self.server))
            .field("remotes", &self.remotes)
            .field("fingerprint", &self.fingerprint)
            .field("auth", &Secret(&self.auth))
            .field("keepalive", &self.keepalive)
            .field("max_retry_count", &self.max_retry_count)
            .field("min_retry_interval", &self.min_retry_interval)
            .field("max_retry_interval", &self.max_retry_interval)
            .field("proxy", &redact::url(&self.proxy))
            .field("headers", &HeaderNames(&self.headers))
            .field("tls", &self.tls)
            .field("verbose", &self.verbose)
            .field("log", &self.log)
            .field("extended", &self.extended)
            .field("extension_domain", &self.extension_domain)
            .field("chain", &self.chain)
            .field("identity", &Secret(&self.identity))
            .field("vpn", &self.vpn)
            .field("mappings_list_interval", &self.mappings_list_interval)
            .field("require_pq", &self.require_pq)
            .field("quic", &self.quic);
        #[cfg(feature = "ext")]
        f.field(
            "extensions",
            &self
                .extensions
                .iter()
                .map(|e| e.capability().name().to_owned())
                .collect::<Vec<_>>(),
        )
        .field("enabled_extensions", &self.enabled_extensions);
        f.finish_non_exhaustive()
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            server: String::new(),
            remotes: Vec::new(),
            fingerprint: String::new(),
            auth: String::new(),
            keepalive: Duration::from_secs(25),
            max_retry_count: None,
            min_retry_interval: Duration::from_secs(1),
            max_retry_interval: Duration::from_secs(300),
            proxy: String::new(),
            headers: Vec::new(),
            tls: TlsConfig::default(),
            verbose: false,
            log: None,
            extended: false,
            extension_domain: String::new(),
            chain: Vec::new(),
            identity: String::new(),
            vpn: None,
            mappings_list_interval: crate::mappings::LIST_EVERY,
            require_pq: false,
            quic: false,
            #[cfg(feature = "ext")]
            extensions: Vec::new(),
            #[cfg(feature = "ext")]
            enabled_extensions: Vec::new(),
            #[cfg(feature = "ext")]
            extension_settings: std::collections::BTreeMap::new(),
            #[cfg(feature = "ext")]
            extension_request_timeout: Duration::from_secs(30),
            #[cfg(feature = "ext")]
            extension_max_channels: 1024,
            #[cfg(feature = "ext")]
            extension_grace_period: Duration::from_secs(5),
        }
    }
}

/// A client's TLS settings (Go `client.TLSConfig`).
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct TlsConfig {
    /// Accept any server certificate.
    pub skip_verify: bool,
    /// PEM CA bundle to verify the server with, instead of the system roots.
    pub ca: String,
    /// PEM client certificate (mutual TLS); needs `key`.
    pub cert: String,
    /// PEM client private key (mutual TLS); needs `cert`.
    pub key: String,
    /// The TLS server name (SNI). Empty: the server URL's host.
    pub server_name: String,
}

impl std::fmt::Debug for TlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsConfig")
            .field("skip_verify", &self.skip_verify)
            .field("ca", &self.ca)
            .field("cert", &self.cert)
            .field("key", &Secret(&self.key))
            .field("server_name", &self.server_name)
            .finish()
    }
}

/// Why a client could not be built, started or kept running. `Display` is the line the
/// `chisel` binary prints.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A remote is invalid, or its local port cannot be bound.
    Remote(String),
    /// The server URL is invalid.
    ServerUrl(String),
    /// The proxy URL is invalid.
    Proxy(String),
    /// `auth` is not `<user>:<pass>`.
    Auth(String),
    /// The TLS settings are invalid or their files unreadable.
    Tls(String),
    /// The `identity` key cannot be read or used.
    Identity(String),
    /// A local listener could not be bound when starting.
    Listen(std::io::Error),
    /// The connection attempts ran out.
    Connection(String),
    /// [`Client::start`] was called on a client that is already started.
    AlreadyStarted,
    /// [`Client::wait`] was called before [`Client::start`].
    NotStarted,
    /// An extension setting is invalid, or set without `extended` (decision 0005).
    Extension(String),
    /// A dynamic mapping operation failed (decision 0011 §8).
    Mapping(crate::MappingError),
    /// Jump hop `hop` (1-based) of [`Config::chain`] is invalid, for the reason in `source`.
    Chain {
        /// The hop's position in the chain, from 1.
        hop: usize,
        /// What is wrong with it, as it would be for the top-level settings.
        source: Box<Error>,
    },
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Remote(m)
            | Error::ServerUrl(m)
            | Error::Proxy(m)
            | Error::Auth(m)
            | Error::Tls(m)
            | Error::Connection(m)
            | Error::Extension(m)
            | Error::Identity(m) => f.write_str(m),
            Error::Chain { hop, source } => write!(f, "chain hop {hop}: {source}"),
            Error::Mapping(e) => e.fmt(f),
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
            Error::Chain { source, .. } => Some(source.as_ref()),
            _ => None,
        }
    }
}

impl From<Failure> for Error {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Listen(m) => Error::Listen(std::io::Error::other(m)),
            Failure::GaveUp => Error::Connection(Failure::GaveUp.to_string()),
        }
    }
}

/// The extensions this client implements (decision 0005 §4). Each extension adds its
/// [`Capability`] here, subject to its own settings: `identity` with a key, which a server
/// requires of a session it authenticated by key (decision 0006 §4, §6), and `mappings`,
/// which a server only grants an identity (decision 0011 §2).
fn capabilities(config: &Config) -> Vec<Capability> {
    let mut offered = Vec::new();
    if !config.identity.is_empty() || !config.tls.cert.is_empty() {
        offered.push(chisel_core::identities::CAPABILITY);
        offered.push(chisel_core::mappings::wire::CAPABILITY);
    }
    // Decision 0007 §2.4: the VPN is asked for, and set up only once agreed.
    if let Some(vpn) = &config.vpn {
        offered.push(chisel_core::vpn::CAPABILITY);
        // Decision 0013 §2: offers ride on the VPN's identity and addressing.
        if !vpn.offers.is_empty() {
            offered.push(chisel_core::vpn::OFFER_CAPABILITY);
        }
        // Decision 0019 §8: the L3 mode is asked for only with `--vpn-l3 auto|strict`.
        if vpn.l3 != chisel_core::vpn::l3::Preference::Off {
            offered.push(chisel_core::vpn::l3::CAPABILITY);
        }
    }
    // Decision 0008, amendment 1: the QUIC data path is asked for, and used once attached.
    if config.quic {
        offered.push(chisel_core::quic::CAPABILITY);
    }
    offered
}

/// The extension settings of `config` that are set, by field name: each needs `extended`
/// (decision 0005 §7). Each extension adds its own, as the binary's `extension_flags` does.
fn extension_settings(config: &Config) -> Vec<&'static str> {
    let mut set = Vec::new();
    if !config.extension_domain.is_empty() {
        set.push("extension_domain");
    }
    if !config.chain.is_empty() {
        set.push("chain");
    }
    if !config.identity.is_empty() {
        set.push("identity");
    }
    if config.vpn.is_some() {
        set.push("vpn");
    }
    if config.quic {
        set.push("quic");
    }
    #[cfg(feature = "ext")]
    if !config.enabled_extensions.is_empty() {
        set.push("enabled_extensions");
    }
    set
}

/// One server the client connects to (a jump hop or the last hop), as `new` resolved it.
struct Endpoint {
    server: ServerUrl,
    /// The client's logger; a jump hop's is forked to `hop#k(host:port)`.
    log: Logger,
    auth: String,
    /// The client key (decision 0006), for the last hop only: `Config.identity` names the
    /// key for `Config.server`.
    identity: Option<crate::reload::Reloaded<russh::keys::PrivateKey>>,
    /// A TLS client certificate is configured for this server: sign in by it when it is bound.
    cert_login: bool,
    fingerprint: String,
    tls: Option<crate::reload::Reloaded<rustls::ClientConfig>>,
    headers: Vec<(String, String)>,
    server_name: String,
    keepalive: Duration,
}

/// The settings `Config` and `Hop` share for reaching one server, besides its URL and TLS.
struct Link {
    auth: String,
    fingerprint: String,
    headers: Vec<(String, String)>,
    keepalive: Duration,
}

/// The TLS config of `tls`, built again by every connection attempt after one of its files
/// (`ca`, `cert`, `key`) changed (crs-3j2z).
fn client_tls(
    tls: &TlsConfig,
    require_pq: bool,
    log: &Logger,
) -> Result<crate::reload::Reloaded<rustls::ClientConfig>, String> {
    let files = [&tls.ca, &tls.cert, &tls.key]
        .into_iter()
        .filter_map(|f| non_empty(f).map(str::to_owned))
        .collect();
    let (skip_verify, ca, cert, key) = (
        tls.skip_verify,
        tls.ca.clone(),
        tls.cert.clone(),
        tls.key.clone(),
    );
    let load_log = log.clone();
    crate::reload::Reloaded::new("TLS files", files, log.clone(), move || {
        tls::client_config(
            tls::TlsOptions {
                skip_verify,
                ca: non_empty(&ca),
                cert: non_empty(&cert),
                key: non_empty(&key),
                require_pq,
            },
            &load_log,
        )
    })
}

impl Endpoint {
    /// Checks the credentials, then loads the TLS files for an `https` server (Go's order).
    fn new(
        server: ServerUrl,
        link: Link,
        tls: &TlsConfig,
        require_pq: bool,
        log: Logger,
    ) -> Result<Endpoint, Error> {
        let Link {
            auth,
            fingerprint,
            headers,
            keepalive,
        } = link;
        if non_empty(&auth).is_some_and(|a| parse_auth(a).0.is_empty()) {
            return Err(Error::Auth(
                "invalid auth string, expected <user>:<pass>".into(),
            ));
        }
        let client_tls = server
            .tls
            .then(|| client_tls(tls, require_pq, &log))
            .transpose()
            .map_err(Error::Tls)?;
        Ok(Endpoint {
            server,
            log,
            auth,
            identity: None,
            cert_login: client_tls.is_some() && non_empty(&tls.cert).is_some(),
            fingerprint,
            tls: client_tls,
            headers,
            server_name: tls.server_name.clone(),
            keepalive,
        })
    }

    /// The per-connection part of `base` for this endpoint.
    fn options<'a>(&'a self, base: connect::Options<'a>) -> connect::Options<'a> {
        connect::Options {
            log: &self.log,
            auth: non_empty(&self.auth),
            identity: self.identity.as_ref(),
            cert_login: self.cert_login,
            fingerprint: &self.fingerprint,
            tls: self.tls.as_ref(),
            headers: &self.headers,
            server_name: non_empty(&self.server_name),
            keepalive: self.keepalive,
            ..base
        }
    }
}

/// What `new` resolves and every session reuses.
struct Prepared {
    /// The last hop: `Config.server` and its settings.
    last: Endpoint,
    /// The jump hops of `Config.chain`, in order.
    chain: Vec<Endpoint>,
    remotes: Vec<Remote>,
    proxy: Option<Proxy>,
    retry: Retry,
    log: Logger,
    /// The live SSH connection, watched by [`Client::ready`].
    live: Live,
    /// What this client offers; `None` without `extended`.
    extensions: Option<Negotiation>,
    /// The current connection's agreed extensions, for [`Client::extensions`].
    agreed: Agreed,
    /// [`Config::require_pq`], for the SSH settings of every connection.
    require_pq: bool,
    /// The enabled extensions of the extension API; `None` when none are.
    #[cfg(feature = "ext")]
    ext: Option<Arc<chisel_core::ext::Host>>,
    /// Every registered one, for [`Client::registered_extensions`].
    #[cfg(feature = "ext")]
    registered: Vec<Arc<dyn chisel_core::ext::Extension>>,
    /// [`Config::quic`]: ask for the QUIC data path on every connection.
    quic: bool,
    /// The attached QUIC connection of the last hop, for new tunnels.
    quic_link: crate::quic::Link,
    /// The current connection's key exchanges, for [`Client::negotiated`].
    negotiated: connect::Agreement,
    /// VPN mode (decision 0007): `Some` with [`Config::vpn`].
    vpn: Option<Arc<crate::vpn::Vpn>>,
    /// The dynamic mappings (decision 0011 §8, §9).
    mappings: Arc<crate::mappings::Mappings>,
    /// `$CHISEL_SSH_WAIT`: how long a local connection waits for the tunnel.
    ssh_wait: Duration,
    /// What the client is doing, for [`Client::status`].
    status: Publisher,
    /// The last host key the server presented, for [`Client::host_key`].
    host_key: crate::status::HostKeySlot,
}

/// The enabled extensions of `config`, checked and initialised as a server's are (0016 §8),
/// with `log` as their audit. A client's wire names use the server's domain, so none is asked
/// of it (0016 amendment A1 is the acceptor's rule).
#[cfg(feature = "ext")]
fn extension_host(
    config: &Config,
    log: &Logger,
) -> Result<Option<Arc<chisel_core::ext::Host>>, Error> {
    let built_ins: Vec<_> = capabilities(config).iter().map(|c| c.name).collect();
    let enabled = chisel_core::ext::plan_registration(
        &config.extensions,
        &config.enabled_extensions,
        &config.extension_settings,
        &built_ins,
        true,
    )
    .map_err(|e| Error::Extension(e.to_string()))?;
    if enabled.is_empty() {
        return Ok(None);
    }
    let audit = chisel_core::ext::ExtAudit::new(log.clone(), None, "the server");
    let host = chisel_core::ext::Host::new(
        &enabled,
        config.extension_request_timeout,
        config.extension_max_channels,
        config.extension_grace_period,
        log.clone(),
    )
    .with_audit(Arc::new(audit));
    Ok(Some(Arc::new(host)))
}

/// A chisel client (Go `client.Client`). Needs a tokio runtime from [`Client::start`] on.
/// Dropping it stops it at once.
pub struct Client {
    prepared: Arc<Prepared>,
    lifecycle: Lifecycle<Failure>,
    running: Mutex<Option<Running>>,
}

struct Running {
    task: JoinHandle<()>,
    stop: Option<oneshot::Sender<()>>,
}

impl Client {
    /// Check the settings and load the TLS files (Go `NewClient`), in Go's order. Binds no
    /// port, though it checks that each local port is free.
    pub fn new(config: Config) -> Result<Client, Error> {
        let remotes = validate_remotes(&config.remotes).map_err(Error::Remote)?;
        let server = parse_server_url(&config.server).map_err(Error::ServerUrl)?;
        let proxy = non_empty(&config.proxy)
            .map(Proxy::parse)
            .transpose()
            .map_err(Error::Proxy)?;
        require_extended(config.extended, &extension_settings(&config), "extended")
            .map_err(Error::Extension)?;
        let extensions = Negotiation::from_config(
            config.extended,
            &config.extension_domain,
            capabilities(&config),
        )
        .map_err(Error::Extension)?;
        if let Some(vpn) = &config.vpn {
            let offers: Vec<_> = vpn.offers.iter().map(|o| o.0.clone()).collect();
            chisel_core::offers::check_translations(&offers).map_err(Error::Extension)?;
        }
        let log = Logger::new("client", config.verbose, config.log.clone());
        #[cfg(feature = "ext")]
        let ext = extension_host(&config, &log)?;
        let identity = non_empty(&config.identity)
            .map(|value| crate::identity::reloaded(value, log.clone()))
            .transpose()
            .map_err(Error::Identity)?;
        let vpn = config
            .vpn
            .as_ref()
            .map(|v| Arc::new(crate::vpn::Vpn::new(v, log.clone())));
        let mut last = Endpoint::new(
            server,
            Link {
                auth: config.auth,
                fingerprint: config.fingerprint,
                headers: config.headers,
                keepalive: config.keepalive,
            },
            &config.tls,
            config.require_pq,
            log.clone(),
        )?;
        last.identity = identity;
        let chain = config
            .chain
            .into_iter()
            .enumerate()
            .map(|(i, hop)| {
                let server = parse_server_url(&hop.server).map_err(Error::ServerUrl);
                server
                    .and_then(|server| {
                        let hop_log = log.fork(format_args!("hop#{}({})", i + 1, server.host_port));
                        Endpoint::new(
                            server,
                            Link {
                                auth: hop.auth,
                                fingerprint: hop.fingerprint,
                                headers: hop.headers,
                                keepalive: hop.keepalive,
                            },
                            &hop.tls,
                            config.require_pq,
                            hop_log,
                        )
                    })
                    .map_err(|e| Error::Chain {
                        hop: i + 1,
                        source: Box::new(e),
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let live: Live = watch::Sender::new(None);
        let static_remotes = config
            .remotes
            .iter()
            .cloned()
            .zip(remotes.clone())
            .collect();
        let env = |k: &str| std::env::var(k).ok();
        let ssh_wait = env_duration(&env, "SSH_WAIT", Duration::from_secs(35));
        let max_count = config.max_retry_count.map_or(-1, i64::from);
        let retry = Retry::new(
            max_count,
            config.min_retry_interval,
            config.max_retry_interval,
            &log,
        );
        Ok(Client {
            prepared: Arc::new(Prepared {
                last,
                chain,
                remotes,
                proxy,
                retry,
                extensions,
                agreed: Agreed::default(),
                require_pq: config.require_pq,
                #[cfg(feature = "ext")]
                ext,
                #[cfg(feature = "ext")]
                registered: config.extensions,
                quic: config.quic,
                quic_link: tokio::sync::watch::channel(crate::quic::State::Down).0,
                negotiated: connect::Agreement::default(),
                vpn,
                mappings: Arc::new(crate::mappings::Mappings::new(
                    log.clone(),
                    live.subscribe(),
                    ssh_wait,
                    config.mappings_list_interval,
                    static_remotes,
                )),
                live,
                ssh_wait,
                log,
                status: crate::status::idle(),
                host_key: Default::default(),
            }),
            lifecycle: Lifecycle::default(),
            running: Mutex::new(None),
        })
    }

    /// Bind the local listeners and keep a connection to the server in the background,
    /// reconnecting per the retry settings (Go `Start`).
    pub async fn start(&self) -> Result<(), Error> {
        if !self.lifecycle.begin() {
            return Err(Error::AlreadyStarted);
        }
        // Userspace mode's proxies are bound before connecting, like the remotes' listeners.
        let proxies = match &self.prepared.vpn {
            Some(vpn) => match vpn.bind_proxies().await {
                Ok(proxies) => proxies,
                Err(e) => {
                    let error = Error::Listen(e);
                    publish_stopped(&self.prepared.status, Some(&error));
                    self.lifecycle.abandon();
                    return Err(error);
                }
            },
            None => None,
        };
        let (stop, stopped) = oneshot::channel();
        let prepared = self.prepared.clone();
        let finisher = self.lifecycle.finisher();
        let task = tokio::spawn(async move {
            let p = &*prepared;
            let env = |k: &str| std::env::var(k).ok();
            let base = connect::Options {
                log: &p.log,
                ssh_wait: p.ssh_wait,
                dial_timeout: env_duration(&env, "DIAL_TIMEOUT", Duration::from_secs(30)),
                ping_timeout: env("CHISEL_PING_TIMEOUT").and_then(|v| parse_duration(&v).ok()),
                ws_buff_size: env("CHISEL_WS_BUFF_SIZE")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0),
                ws_timeout: Some(env_duration(&env, "WS_TIMEOUT", Duration::from_secs(45))),
                extensions: p.extensions.as_ref(),
                agreed: Some(&p.agreed),
                negotiated: Some(&p.negotiated),
                require_pq: p.require_pq,
                quic: p.quic,
                vpn: p.vpn.as_ref(),
                mappings: Some(&p.mappings),
                #[cfg(feature = "ext")]
                ext: p.ext.as_ref(),
                ..connect::Options::default()
            };
            // `--proxy` reaches the first server this machine connects to.
            let mut chain: Vec<connect::Jump<'_>> = p
                .chain
                .iter()
                .map(|hop| connect::Jump {
                    server: hop.server.clone(),
                    // Each hop offers extensions; `Client::extensions` reports the last hop's.
                    opts: connect::Options {
                        agreed: None,
                        negotiated: None,
                        quic: false,
                        vpn: None,
                        mappings: None,
                        #[cfg(feature = "ext")]
                        ext: None,
                        ..hop.options(base)
                    },
                })
                .collect();
            let mut opts = p.last.options(connect::Options {
                quic_link: Some(&p.quic_link),
                status: Some(&p.status),
                host_key: Some(&p.host_key),
                ..base
            });
            match chain.first_mut() {
                Some(first) => first.opts.proxy = p.proxy.as_ref(),
                None => opts.proxy = p.proxy.as_ref(),
            }
            let shutdown = async {
                let _ = stopped.await;
            };
            let run = connect::run(
                &chain,
                p.last.server.clone(),
                p.remotes.clone(),
                opts,
                p.retry,
                &p.live,
                shutdown,
            );
            // The proxies serve for as long as the client runs.
            let result = match proxies {
                Some(proxies) => tokio::select! {
                    result = run => result,
                    () = proxies => unreachable!("the proxies serve until dropped"),
                },
                None => run.await,
            };
            let error = result.as_ref().err().map(|f| Error::from(f.clone()));
            publish_stopped(&p.status, error.as_ref());
            finisher.finish(result);
        });
        *self.lock() = Some(Running {
            task,
            stop: Some(stop),
        });
        Ok(())
    }

    /// A chisel-rs extension: enrols `public_key` (one OpenSSH public key line) with a server
    /// that invites (decision 0015 §16), and returns its reply, the JSON `chisel join` reads.
    ///
    /// The client signs in with [`Config::auth`], which here is `chisel-join:<secret>` from a
    /// join token, and asks for nothing else: it is not started and opens no tunnel. It needs
    /// [`Config::extended`] and [`Config::extension_domain`], and should pin
    /// [`Config::fingerprint`].
    pub async fn enrol(&self, public_key: &str) -> Result<String, Error> {
        let payload = serde_json::to_vec(&chisel_core::join::Request {
            key: public_key.to_owned(),
        })
        .expect("plain data");
        let reply = self.join_fleet(&payload).await?;
        String::from_utf8(reply).map_err(|e| Error::Connection(e.to_string()))
    }

    /// A chisel-rs extension: sends `payload` as the one `fleet-join@D` request of an
    /// enrolment session and returns the reply (decision 0015 §14, §16). [`Client::enrol`]
    /// sends an invite's; a node auto-joining a fleet sends its own (`chisel_server::NodeJoin`).
    /// It signs in and pins as [`Client::enrol`] does, and opens no tunnel.
    pub async fn join_fleet(&self, payload: &[u8]) -> Result<Vec<u8>, Error> {
        self.join_session(payload, |opts| opts).await
    }

    /// [`Client::join_fleet`] for a node enrolling by its certificate from the fleet CA
    /// (decision 0015 §14.3, credential 2): it signs in as `chisel-join` by `key` and the
    /// OpenSSH `certificate` for it, pins nothing, and returns the reply with the `SHA256:`
    /// fingerprint of the host key it reached, which the node checks against the accepting
    /// node's host certificate before it trusts the reply.
    pub async fn join_fleet_certified(
        &self,
        payload: &[u8],
        key: russh::keys::PrivateKey,
        certificate: &str,
    ) -> Result<(Vec<u8>, String), Error> {
        let certificate =
            chisel_core::fleet::cert::parse_certificate(certificate).map_err(Error::Identity)?;
        let key = Arc::new(key);
        let reached = connect::Reached::default();
        let auth = format!("{}:", chisel_core::join::JOIN_USER);
        let reply = self
            .join_session(payload, |opts| connect::Options {
                auth: Some(&auth),
                certified: Some((&key, &certificate)),
                reached: Some(&reached),
                fingerprint: "",
                ..opts
            })
            .await?;
        let host = reached.lock().unwrap().take();
        let host = host.ok_or_else(|| Error::Connection("no host key was reached".into()))?;
        Ok((reply, host))
    }

    /// The one `fleet-join@D` request of an enrolment session, with the connection options
    /// `adjust` makes of the client's own.
    async fn join_session<'a>(
        &'a self,
        payload: &[u8],
        adjust: impl FnOnce(connect::Options<'a>) -> connect::Options<'a>,
    ) -> Result<Vec<u8>, Error> {
        let p = &*self.prepared;
        let domain = p
            .extensions
            .as_ref()
            .and_then(|n| n.domain.as_deref())
            .ok_or_else(|| Error::Extension("enrol requires extension_domain".into()))?;
        let request = chisel_core::vpn::wire_name(chisel_core::join::REQUEST, domain);
        let env = |k: &str| std::env::var(k).ok();
        let mut opts = p.last.options(connect::Options {
            ws_timeout: Some(env_duration(&env, "WS_TIMEOUT", Duration::from_secs(45))),
            extensions: p.extensions.as_ref(),
            require_pq: p.require_pq,
            ..connect::Options::default()
        });
        opts.proxy = p.proxy.as_ref();
        connect::once(&p.last.server, adjust(opts), &request, payload)
            .await
            .map_err(Error::Connection)
    }

    /// Wait for a live connection to the server (Go `Ready`): `true` once connected, `false`
    /// if the client stops first. Wrap it in `tokio::time::timeout` for a deadline.
    pub async fn ready(&self) -> bool {
        let mut live = self.prepared.live.subscribe();
        tokio::select! {
            biased;
            () = self.lifecycle.ended() => false,
            up = live.wait_for(Option::is_some) => up.is_ok(),
        }
    }

    /// What the client is doing now (decision 0010 §4): idle until [`Client::start`], then
    /// connecting, connected, retrying, and at last stopped.
    pub fn status(&self) -> Status {
        self.prepared.status.now()
    }

    /// The client's status changes: the status now first, then each change.
    pub fn status_changes(&self) -> StatusChanges {
        crate::status::changes(&self.prepared.status)
    }

    /// The host key the server presented at the last handshake, and whether the client took
    /// it (decision 0010 §5.7): `None` before the first. Recorded before the status moves on,
    /// so after a `Retrying` it tells a refused key from any other failure. Jump hops record
    /// nothing.
    pub fn host_key(&self) -> Option<crate::HostKey> {
        self.prepared.host_key.lock().unwrap().clone()
    }

    /// The extensions agreed with the server for the current connection (decision 0005 §7):
    /// `None` while not connected; empty in compatible mode, which is always the case
    /// without [`Config::extended`].
    pub fn extensions(&self) -> Option<Extensions> {
        self.prepared
            .agreed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Stop offering the extension `name` and cancel its part in the session (decision 0016
    /// §8): `cancelled()` completes, handlers still running after the grace period are
    /// dropped, `session_closed` is called, and the session reconnects without it unless the
    /// extension keeps it. There is no way to enable it again short of a new `Client`.
    /// Disabling it twice is fine; naming one that this client does not run is an error.
    #[cfg(feature = "ext")]
    pub fn disable_extension(&self, name: &str) -> Result<(), Error> {
        let host = self.prepared.ext.as_ref();
        if host.is_some_and(|host| host.disable(name, "disabled by the embedder")) {
            Ok(())
        } else {
            Err(Error::Extension(format!(
                "extension \"{name}\": this client does not run it"
            )))
        }
    }

    /// Every registered extension, in registration order, with its state (0016 §8). What
    /// the current connection agreed is [`Client::extensions`].
    #[cfg(feature = "ext")]
    pub fn registered_extensions(&self) -> Vec<chisel_core::ext::ExtensionInfo> {
        let host = self.prepared.ext.as_ref();
        self.prepared
            .registered
            .iter()
            .map(|ext| {
                let cap = ext.capability();
                match host {
                    Some(host) => host.info(&cap),
                    None => chisel_core::ext::ExtensionInfo::new(
                        cap.name(),
                        cap.versions(),
                        false,
                        None,
                        0,
                    ),
                }
            })
            .collect()
    }

    /// The key exchanges the current connection agreed (crs-nuc5): the SSH exchange, and the
    /// TLS group of a `wss://` connection. `None` while not connected. A chain reports its last
    /// hop's. See [`crate::Negotiated::post_quantum`] and [`Config::require_pq`].
    pub fn negotiated(&self) -> Option<crate::Negotiated> {
        self.prepared
            .negotiated
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The VPN on the current connection (decision 0007 §2.1): what the server granted, or
    /// why there is no VPN. `None` without [`Config::vpn`], and while (re)connecting.
    pub fn vpn(&self) -> Option<Result<crate::vpn::VpnSetup, crate::vpn::VpnError>> {
        self.prepared.vpn.as_ref()?.state()
    }

    /// What the server decided on this client's offers on the current connection (decision
    /// 0013 §2): which were accepted, and which refused and why, or why none stands. `None`
    /// without [`VpnConfig::offers`](crate::vpn::VpnConfig::offers), and while (re)connecting.
    pub fn offers(&self) -> Option<Result<crate::vpn::OfferStatus, crate::vpn::OfferError>> {
        self.prepared.vpn.as_ref()?.offered()
    }

    /// A TCP connection to `dst` through the VPN, as [`std::net::TcpStream::connect`] would
    /// make one on the server's network. Fails with
    /// [`NotConnected`](std::io::ErrorKind::NotConnected) without a VPN on the current
    /// connection, [`NetworkUnreachable`](std::io::ErrorKind::NetworkUnreachable) outside the
    /// granted routes, [`PermissionDenied`](std::io::ErrorKind::PermissionDenied) when the
    /// server's policy refuses `dst`, and with the server's dial error otherwise
    /// ([`ConnectionRefused`](std::io::ErrorKind::ConnectionRefused) for a closed port).
    pub async fn vpn_connect(
        &self,
        dst: std::net::SocketAddr,
    ) -> std::io::Result<crate::vpn::VpnStream> {
        match &self.prepared.vpn {
            Some(vpn) => vpn.connect(dst).await,
            None => Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "no VPN configured",
            )),
        }
    }

    /// The VPN's outcome on each connection, as it comes: what a device adapter applies after
    /// every (re)connect. `None` without [`Config::vpn`].
    pub fn vpn_updates(&self) -> Option<crate::vpn::VpnUpdates> {
        Some(self.prepared.vpn.as_ref()?.updates())
    }

    /// Resolves once the QUIC path's peer changes from what it is now: a path attaches, goes,
    /// or is replaced. Then [`Client::transport_addrs`] has changed. Never resolves without
    /// [`Config::quic`].
    pub fn transport_changed(&self) -> impl std::future::Future<Output = ()> + use<> {
        let mut link = self.prepared.quic_link.subscribe();
        let peer = |state: &crate::quic::State| state.path().map(|p| p.conn.remote_address());
        let now = peer(&link.borrow());
        async move {
            loop {
                if link.changed().await.is_err() {
                    return std::future::pending().await;
                }
                if peer(&link.borrow_and_update()) != now {
                    return;
                }
            }
        }
    }

    /// The addresses this client's own transports use: each hop's server and the proxy, as
    /// they resolve now, and the QUIC path's peer while one is attached. A TUN of the client's
    /// VPN routes none of them (crs-javd), so the session's packets never enter the TUN they
    /// carry. A name that does not resolve within a few seconds adds nothing.
    pub async fn transport_addrs(&self) -> Vec<std::net::IpAddr> {
        /// How long one name may take to resolve.
        const RESOLVE: Duration = Duration::from_secs(5);
        let p = &self.prepared;
        let mut targets: Vec<&str> = p
            .chain
            .iter()
            .chain(std::iter::once(&p.last))
            .map(|hop| hop.server.host_port.as_str())
            .collect();
        targets.extend(p.proxy.as_ref().map(|proxy| proxy.host_port()));
        let mut addrs = Vec::new();
        for target in targets {
            if let Ok(Ok(found)) =
                tokio::time::timeout(RESOLVE, tokio::net::lookup_host(target)).await
            {
                addrs.extend(found.map(|a| a.ip().to_canonical()));
            }
        }
        if let Some(path) = p.quic_link.borrow().path() {
            addrs.push(path.conn.remote_address().ip().to_canonical());
        }
        addrs.sort();
        addrs.dedup();
        addrs
    }

    /// The limits of dynamic mappings on the current connection (decision 0011 §8); `None`
    /// when `mappings` is not agreed (not connected, a server without it, or an identity
    /// without a mappings permission), when a mapping change needs a reconnect instead.
    pub fn mappings_negotiated(&self) -> Option<MappingLimits> {
        self.extensions().as_ref().and_then(crate::mappings::limits)
    }

    /// The dynamic mappings, in the order they were added.
    pub fn mappings(&self) -> Vec<MappingStats> {
        self.prepared.mappings.list()
    }

    /// Ask the server for a dynamic mapping (decision 0011 §4, §8). It is kept, and re-added
    /// on every reconnect, until [`Client::remove_mapping`].
    pub async fn add_mapping(&self, mapping: Mapping) -> Result<MappingStats, Error> {
        let (session, domain) = self.mapping_link()?;
        let link = crate::mappings::Link {
            session: &session,
            domain: &domain,
        };
        self.prepared
            .mappings
            .add(&link, mapping)
            .await
            .map_err(Error::Mapping)
    }

    /// Change dynamic mapping `mapping.id` to `mapping.remote` atomically (decision 0011
    /// §4): the new one is checked and bound first, and if it fails the old one stays.
    pub async fn replace_mapping(&self, mapping: Mapping) -> Result<MappingStats, Error> {
        let (session, domain) = self.mapping_link()?;
        let link = crate::mappings::Link {
            session: &session,
            domain: &domain,
        };
        self.prepared
            .mappings
            .replace(&link, mapping)
            .await
            .map_err(Error::Mapping)
    }

    /// Remove dynamic mapping `id`, letting its live connections drain for up to `drain`
    /// (at most 60 s) before closing the rest. The listener closes and the id is free at
    /// once. A forward mapping's call returns when its connections are closed; a reverse
    /// mapping's returns once the server has stopped listening, and the server closes the
    /// connections by the deadline. The number is the connections that were live.
    pub async fn remove_mapping(&self, id: &str, drain: Duration) -> Result<usize, Error> {
        let (session, domain) = self.mapping_link()?;
        let link = crate::mappings::Link {
            session: &session,
            domain: &domain,
        };
        self.prepared
            .mappings
            .remove(&link, id, drain)
            .await
            .map_err(Error::Mapping)
    }

    /// The current connection and its wire-name domain, when it agreed `mappings`.
    fn mapping_link(&self) -> Result<(Arc<connect::Session>, String), Error> {
        let not = |why: &str| Error::Mapping(MappingError::NotNegotiated(why.into()));
        let session = self
            .prepared
            .live
            .borrow()
            .clone()
            .ok_or_else(|| not("not connected"))?;
        let domain = self.prepared.mappings.domain().ok_or_else(|| {
            not(
                "the server did not agree to mappings (Go chisel, chisel-rs without \
                 --extended, or an identity without a mappings permission)",
            )
        })?;
        Ok((session, domain))
    }

    /// Wait until the client stops (Go `Wait`). [`Client::close`] is `Ok`; running out of
    /// retries is [`Error::Connection`]. Several tasks may wait at once.
    pub async fn wait(&self) -> Result<(), Error> {
        match self.lifecycle.wait().await {
            None => Err(Error::NotStarted),
            Some(result) => result.map_err(Error::from),
        }
    }

    /// [`Client::start`], then [`Client::wait`] (Go `Run`).
    pub async fn run(&self) -> Result<(), Error> {
        self.start().await?;
        self.wait().await
    }

    /// Stop the client (Go `Close`): drop the connection and the local listeners, and log
    /// `Cancelled`. [`Client::wait`] then returns `Ok`.
    pub fn close(&self) {
        if let Some(stop) = self.lock().as_mut().and_then(|r| r.stop.take()) {
            let _ = stop.send(());
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Running>> {
        self.running.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("server", &self.prepared.last.server.to_url())
            .finish_non_exhaustive()
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        if let Some(running) = self.lock().as_ref() {
            running.task.abort();
        }
    }
}

/// Publish that the client stopped, with `error` if it failed.
fn publish_stopped(status: &Publisher, error: Option<&Error>) {
    status.set(Status::Stopped {
        error: error.map(Error::to_string),
    });
}

/// A setting that is not empty (Go treats an empty flag value as unset).
fn non_empty(v: &str) -> Option<&str> {
    Some(v).filter(|v| !v.is_empty())
}

/// Go `NewClient`'s remote validation (client/client.go:154-174), in Go's order.
fn validate_remotes(specs: &[String]) -> Result<Vec<Remote>, String> {
    let remotes = specs
        .iter()
        .map(|s| decode_remote(s).map_err(|e| format!("Failed to decode remote '{s}': {e}")))
        .collect::<Result<Vec<_>, _>>()?;
    if remotes.iter().filter(|r| r.stdio).count() > 1 {
        return Err("Only one stdio is allowed".into());
    }
    // Confirm every non-reverse TCP listener can bind before connecting.
    if let Some(r) = remotes.iter().find(|r| {
        !r.reverse && !r.stdio && r.local_proto == "tcp" && !chisel_tunnel::listen::can_listen(r)
    }) {
        return Err(format!("Client cannot listen on {r}"));
    }
    Ok(remotes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Decision 0006 §4, §6: a client with a key offers `identity`, which a server requires
    /// of every session it authenticated by key; without a key it offers nothing. Decision
    /// 0011 §2: `mappings` is only granted to an identity, so it comes with the key too.
    #[test]
    fn identity_and_mappings_are_offered_only_with_a_key() {
        let mut config = Config {
            extended: true,
            ..Config::default()
        };
        assert!(capabilities(&config).is_empty());
        config.identity = "key".into();
        assert_eq!(
            capabilities(&config),
            [
                chisel_core::identities::CAPABILITY,
                chisel_core::mappings::wire::CAPABILITY
            ]
        );
    }

    /// Decision 0007 §2.4: a client with a VPN offers `vpn` v1.
    #[test]
    fn vpn_is_offered_only_with_a_vpn() {
        let (device, _end) = crate::vpn::packet_device(1);
        let config = Config {
            extended: true,
            vpn: Some(crate::vpn::VpnConfig::new(device)),
            ..Config::default()
        };
        assert_eq!(capabilities(&config), [chisel_core::vpn::CAPABILITY]);
    }

    /// Decision 0019 §8: a client offers `vpn-l3` v1 only when `--vpn-l3` is `auto` or
    /// `strict`; `off`, the default, offers nothing a Go-compatible peer could notice.
    #[test]
    fn vpn_l3_is_offered_only_when_asked_for() {
        let (device, _end) = crate::vpn::packet_device(1);
        let mut vpn = crate::vpn::VpnConfig::new(device);
        let config = |vpn: &crate::vpn::VpnConfig| Config {
            extended: true,
            vpn: Some(vpn.clone()),
            ..Config::default()
        };
        assert_eq!(vpn.l3, chisel_core::vpn::l3::Preference::Off);
        assert_eq!(capabilities(&config(&vpn)), [chisel_core::vpn::CAPABILITY]);
        for asked in [
            chisel_core::vpn::l3::Preference::Auto,
            chisel_core::vpn::l3::Preference::Strict,
        ] {
            vpn.l3 = asked;
            assert_eq!(
                capabilities(&config(&vpn)),
                [
                    chisel_core::vpn::CAPABILITY,
                    chisel_core::vpn::l3::CAPABILITY
                ]
            );
        }
    }

    /// Decision 0013 §2: a client with offers also offers `vpn-offer` v1; one without never does.
    #[test]
    fn vpn_offer_is_offered_only_with_offers() {
        let (device, _end) = crate::vpn::packet_device(1);
        let mut vpn = crate::vpn::VpnConfig::new(device);
        let config = |vpn: &crate::vpn::VpnConfig| Config {
            extended: true,
            vpn: Some(vpn.clone()),
            ..Config::default()
        };
        assert_eq!(capabilities(&config(&vpn)), [chisel_core::vpn::CAPABILITY]);
        vpn.offers = vec!["192.168.1.0/24:22/tcp".parse().unwrap()];
        assert_eq!(
            capabilities(&config(&vpn)),
            [
                chisel_core::vpn::CAPABILITY,
                chisel_core::vpn::OFFER_CAPABILITY
            ]
        );
    }

    /// 0013 §17.2: a client whose offers give one virtual address two real ones does not
    /// start.
    #[test]
    fn offers_that_translate_one_address_two_ways_are_refused() {
        let (device, _end) = crate::vpn::packet_device(1);
        let mut vpn = crate::vpn::VpnConfig::new(device);
        vpn.offers = [
            "192.168.1.0/24=10.201.1.0/24",
            "172.16.1.0/24=10.201.1.0/24",
        ]
        .map(|o| o.parse().unwrap())
        .to_vec();
        let config = Config {
            server: "http://127.0.0.1:1".into(),
            extended: true,
            extension_domain: "example.test".into(),
            vpn: Some(vpn),
            ..Config::default()
        };
        let Err(err) = Client::new(config) else {
            panic!("the offers are refused");
        };
        let err = err.to_string();
        assert!(err.contains("10.201.1.0"), "{err}");
    }

    /// `udpsocks` is a real remote now (B-096/B-106), no longer "not implemented yet".
    #[test]
    fn udpsocks_remotes_are_accepted() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let spec = format!("127.0.0.1:{port}:udpsocks");
        let remotes = validate_remotes(&[spec]).expect("udpsocks must validate");
        assert!(remotes[0].udpsocks);
    }
}

#[cfg(test)]
mod debug_tests {
    use super::*;

    /// A `{:?}` of a config in an embedder's log must not print a credential (crs-wwxa.12).
    #[test]
    fn a_configs_debug_text_holds_no_secret() {
        let hop = Hop {
            server: "hop.example:1".into(),
            auth: "hopuser:MARK-hop-pw".into(),
            headers: vec![("Authorization".into(), "Bearer MARK-hop-header".into())],
            tls: TlsConfig {
                key: "MARK-hop-tls-key".into(),
                ..TlsConfig::default()
            },
            ..Hop::default()
        };
        let mut config = Config {
            server: "server.example:2".into(),
            auth: "user:MARK-auth-pw".into(),
            proxy: "http://puser:MARK-proxy-pw@proxy.example:3".into(),
            headers: vec![("Authorization".into(), "Bearer MARK-header".into())],
            identity: "-----BEGIN OPENSSH PRIVATE KEY-----\nMARK-identity".into(),
            tls: TlsConfig {
                key: "MARK-tls-key".into(),
                ..TlsConfig::default()
            },
            ..Config::default()
        };
        config.chain = vec![hop];
        let text = format!("{config:?}");
        for (n, marker) in [
            "MARK-hop-pw",
            "MARK-hop-header",
            "MARK-hop-tls-key",
            "MARK-auth-pw",
            "MARK-proxy-pw",
            "MARK-header",
            "MARK-identity",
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
        for shown in [
            "server.example:2",
            "hop.example:1",
            "Authorization",
            "puser",
        ] {
            assert!(text.contains(shown), "{shown} missing from {text}");
        }
    }
}
