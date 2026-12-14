//! One client connection: WebSocket upgrade, SSH server, `config` handshake, `chisel` channels.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chisel_core::BUILD_VERSION;
use chisel_core::admin;
use chisel_core::control::{SHOWN_MAX, safe_text};
use chisel_core::duration::{env_duration, format_duration};
use chisel_core::extensions::{Answer, Capability, Extensions, Negotiation, Offer};
use chisel_core::identities::{self, PeerCert};
use chisel_core::mappings::Proto;
use chisel_core::mappings::wire as mappings_wire;
use chisel_core::remote::{Remote, l4_proto};
use chisel_core::users::User;
use chisel_core::vpn;
use chisel_core::vpn::l3;

use chisel_core::keys::HostKey;
use chisel_core::log::Logger;
use chisel_tunnel::ssh::prohibited;
use russh::server::{self, Auth, GlobalRequestReply, Handler, Msg, Session};
use russh::{Channel, ChannelOpenFailure};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

use crate::acme::Manager;

use crate::env;
use crate::handshake::{channel_allowed, check_config, version_mismatch};
use crate::http::{Backend, Head, RequestLog, Route, not_found, reject, serve_plain};
use crate::identities::{CertLookup, CertPrincipal, Identities, Principal, VpnGrant};
use crate::lanes::Lanes;
use crate::log::{debug, info};
use crate::offer_flows::{Flow as HubFlow, FlowError, Origin as HubOrigin};
use crate::reverse::bind_reverse;
use crate::users::Users;
use crate::vpn::{Egress, LivePolicy, serve_packets, serve_udp_flow};
use chisel_tunnel::Prefixed;
use chisel_tunnel::flow_lanes::{Framing, Laned};
use chisel_tunnel::listen::can_listen;
use chisel_tunnel::quic_flows::Lane;
use chisel_tunnel::stats::{ConnCount, Traffic, counted_pipe};
use chisel_tunnel::udp::Limits;

/// Accept connections on `listener` until `shutdown` resolves, then stop listening, close the
/// tunnels and drain in-flight plain HTTP requests for `options.shutdown_grace`
/// (share/cnet/http_server.go:55-70). Returning aborts every session still running, which
/// closes their sockets.
pub async fn serve(
    listener: TcpListener,
    key: &HostKey,
    options: Options,
    shutdown: impl Future<Output = ()>,
) -> Result<(), String> {
    let config = Arc::new(ssh_config(key, options.require_pq)?);
    let mut sessions = JoinSet::new();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => {
                drop(listener);
                let _ = stop.send(true);
                let drained = async { while sessions.join_next().await.is_some() {} };
                let _ = tokio::time::timeout(options.shutdown_grace, drained).await;
                return Ok(());
            }
            accepted = chisel_tunnel::tcp::accept(&listener) => {
                let tcp = accepted.map_err(|e| e.to_string())?;
                let id = options.session_ids.fetch_add(1, Ordering::Relaxed) + 1;
                sessions.spawn(connection(config.clone(), tcp, options.clone(), id, stopped.clone()));
            }
            Some(_) = sessions.join_next() => {}
        }
    }
}

/// How long a failed login waits before it is refused. Go's server does not wait
/// (x/crypto `ssh/server.go`); the Rust server has always kept this small brake on password
/// guessing, which no client meets on a successful login.
const FAILED_LOGIN_WAIT: Duration = Duration::from_millis(10);

/// How long the client's opening `none` attempt waits before it is refused: not at all, as in
/// Go. Go's client always opens with `none` to learn the methods (x/crypto
/// `ssh/client_auth.go:72`), so any wait here stalls every Go client's connect (crs-el3). russh
/// skips the timer for a zero wait (CHISEL PATCH 16), which would otherwise still cost up to a
/// 1 ms tick (crs-byw4).
const PROBE_REFUSAL_WAIT: Duration = Duration::ZERO;

/// The auth methods the server lists: `password` (Go's only one), and `publickey` too while
/// identity keys are configured (decision 0006 §4). One place, so the first offer after `none`
/// and every refusal agree.
fn advertised_methods(keys: bool) -> russh::MethodSet {
    let mut methods = vec![russh::MethodKind::Password];
    if keys {
        methods.push(russh::MethodKind::PublicKey);
    }
    russh::MethodSet::from(&methods[..])
}

/// The SSH server settings: chisel's banner and the chisel host key.
fn ssh_config(key: &HostKey, require_pq: bool) -> Result<server::Config, String> {
    Ok(server::Config {
        server_id: russh::SshId::Standard(
            format!("SSH-{}-server", chisel_tunnel::PROTOCOL_VERSION).into(),
        ),
        keys: vec![key.ssh_key().clone()],
        // Go's server has only a PasswordCallback (server/server.go:118), so it lists
        // `password` alone; russh's default would also offer publickey and the rest.
        methods: advertised_methods(false),
        auth_rejection_time: FAILED_LOGIN_WAIT,
        auth_rejection_time_initial: Some(PROBE_REFUSAL_WAIT),
        preferred: chisel_tunnel::ssh::preferred_for(require_pq),
        host_key_signer: Some(key.signer()),
        ..Default::default()
    })
}

/// Server-wide switches that shape every session.
#[derive(Clone)]
pub struct Options {
    /// `CHISEL_CONFIG_TIMEOUT`: how long a client may take to send its `config` request.
    pub config_timeout: Duration,
    /// `CHISEL_HEAD_TIMEOUT`: how long a new connection may take to finish its TLS handshake and
    /// send its request head. Go has no such limit; here a connection that sends nothing, or
    /// drips, cannot pin a socket and a task before any login.
    pub head_timeout: Duration,
    /// `CHISEL_DIAL_TIMEOUT`: how long a tunnelled TCP dial may take.
    pub dial_timeout: Duration,
    /// `CHISEL_SHUTDOWN_GRACE`: how long shutdown waits for in-flight plain HTTP requests.
    pub shutdown_grace: Duration,
    /// `--keepalive`: how often to ping a configured session; zero disables pings.
    pub keepalive: Duration,
    /// `CHISEL_PING_TIMEOUT`: how long a ping may stay unanswered; the keepalive interval when unset.
    pub ping_timeout: Option<Duration>,
    /// `CHISEL_WS_BUFF_SIZE`: WebSocket read/write buffer size; 0 keeps the default.
    pub ws_buff_size: usize,
    /// `--reverse`: clients may ask the server to listen (`R:` remotes).
    pub reverse: bool,
    /// `--socks5`: serve the built-in SOCKS5 proxy on `socks` channels.
    pub socks5: bool,
    /// `--require-pq`: offer only the hybrid post-quantum SSH key exchange.
    pub require_pq: bool,
    /// `--extended`: what this server negotiates; `None` answers no offer (decision 0005).
    pub extensions: Option<Negotiation>,
    /// `--admin` (decision 0015): the node admin API. `None`: not offered.
    pub admin: Option<Arc<crate::admin::Hub>>,
    /// The enabled extensions of the extension API (decision 0016); `None`: none.
    #[cfg(feature = "ext")]
    pub ext: Option<Arc<chisel_core::ext::Host>>,
    /// Who may connect; empty means everybody.
    pub users: Arc<Users>,
    /// Key identities (decision 0006): `Some` only in extension mode with `--identities`.
    pub identities: Option<Arc<Identities>>,
    /// Dynamic mappings (decision 0011): `Some` in extension mode unless `--no-mappings`.
    pub mappings: Option<Arc<crate::mappings::Hub>>,
    /// `--invites` (decision 0015 §16): new boxes may join. `None`: off.
    pub(crate) joins: Option<Arc<crate::join::Joins>>,
    /// `--fleet-tokens` (decision 0015 §14): nodes may enrol in a fleet. `None`: off.
    pub(crate) fleet_joins: Option<Arc<crate::fleet_join::Accept>>,
    /// `--vpn` (decision 0007): where packets that pass policy go. `None`: no VPN.
    pub vpn: Option<Egress>,
    /// `--vpn-dns` (decision 0007 §3): resolvers for identities that name none.
    pub vpn_dns: Vec<std::net::IpAddr>,
    /// `--vpn-offer` (decision 0013): the networks clients offer. `None`: no offers.
    pub vpn_offers: Option<Arc<crate::vpn::Offers>>,
    /// `--vpn-l3` (decision 0019 §8): the L3 mode may be granted.
    pub vpn_l3: bool,
    /// The L3 mode's device and its sessions. `None`: the mode is granted to nobody.
    pub vpn_l3_hub: Option<Arc<crate::l3::Hub>>,
    /// `--quic` (decision 0008, amendment 1): the QUIC listener. `None`: no QUIC path.
    pub quic: Option<Arc<crate::quic::Quic>>,
    /// `CHISEL_UDP_MAX_SIZE`, `_MAX_CONNS` and `_DEADLINE`: the limits of UDP forwarding on
    /// `chisel` channels, reverse UDP listeners and VPN UDP flows, read once at start.
    pub udp: Limits,
    /// `--tls-key`/`--tls-cert` or `--tls-domain`: terminate TLS before the WebSocket upgrade.
    pub tls: Option<Tls>,
    /// `--backend`/`--proxy`: where non-chisel HTTP requests go.
    pub backend: Option<Backend>,
    /// Failed-login backoff and the cap on unauthenticated connections (B-204): `Some` only in
    /// extension mode, `None` is Go's behaviour.
    pub throttle: Option<Arc<crate::throttle::Throttle>>,
    /// The handle's logger; with `-v` it also logs every HTTP request, like Go's requestlog
    /// wrapper (`server/server.go:175-179`).
    pub log: Logger,
    /// The configured sessions, as the embedding API lists them (decision 0010 §4).
    pub sessions: Arc<crate::sessions::Registry>,
    /// The node's own admin listener (`admin_listen`, 0015 §2): its sessions log in by key and
    /// may hold the admin API and nothing else. See [`Options::admin_only`].
    pub admin_only: bool,
    /// The last session number given, shared by every listener of a node (its clones), so
    /// `session#N` names one session in the log, the registry and the audit.
    pub session_ids: Arc<AtomicU32>,
    /// What a client certificate's `notAfter` is read against: the system clock.
    pub(crate) clock: Clock,
}

/// How a connection's TLS is terminated.
#[derive(Clone)]
pub enum Tls {
    /// `--tls-key`/`--tls-cert`: one certificate, reloaded when its files change (crs-3j2z).
    Static(Arc<crate::live_tls::LiveTls>),
    /// `--tls-domain`: certificates ordered on demand from an ACME CA.
    Acme(Arc<Manager>),
}

impl Options {
    /// These options as the node's own admin listener serves them (0015 §2, 0017 §3.7 route
    /// 3): the same host key, TLS, identities, admin hub, throttle, timeouts and log, so a
    /// session there meets exactly the auth, grant check, limits and audit of the main
    /// listener; but no tunnels, VPN, offers, mappings, invites, QUIC, extensions of the
    /// extension API or decoy site, and `admin_only` refuses passwords, remotes, every
    /// channel but `admin@D` and plain HTTP.
    ///
    /// The rest is copied (`..self.clone()`): a field added to [`Options`] must be checked
    /// here for the admin listener, and switched off unless the admin API needs it.
    pub(crate) fn admin_only(&self) -> Options {
        Options {
            admin_only: true,
            reverse: false,
            socks5: false,
            mappings: None,
            joins: None,
            vpn: None,
            vpn_offers: None,
            vpn_l3: false,
            vpn_l3_hub: None,
            quic: None,
            backend: None,
            #[cfg(feature = "ext")]
            ext: None,
            ..self.clone()
        }
    }

    /// The environment-driven settings (`CHISEL_CONFIG_TIMEOUT`, `CHISEL_DIAL_TIMEOUT`,
    /// `CHISEL_WS_BUFF_SIZE`, `CHISEL_SHUTDOWN_GRACE`, `CHISEL_UDP_*`) read through `get`; the
    /// rest keep their defaults.
    pub fn from_env(get: &dyn Fn(&str) -> Option<String>) -> Self {
        let defaults = Options::default();
        Options {
            config_timeout: env_duration(get, "CONFIG_TIMEOUT", defaults.config_timeout),
            head_timeout: env_duration(get, "HEAD_TIMEOUT", defaults.head_timeout),
            dial_timeout: env_duration(get, "DIAL_TIMEOUT", defaults.dial_timeout),
            ws_buff_size: env::int(get, "WS_BUFF_SIZE", defaults.ws_buff_size),
            shutdown_grace: env_duration(get, "SHUTDOWN_GRACE", defaults.shutdown_grace),
            udp: Limits::from_env(get),
            ping_timeout: get("CHISEL_PING_TIMEOUT")
                .and_then(|v| chisel_core::duration::parse_duration(&v).ok()),
            ..defaults
        }
    }
}

impl Default for Options {
    fn default() -> Self {
        Options {
            config_timeout: Duration::from_secs(10),
            head_timeout: Duration::from_secs(30),
            dial_timeout: Duration::from_secs(30),
            shutdown_grace: Duration::from_secs(5),
            keepalive: Duration::ZERO,
            ping_timeout: None,
            ws_buff_size: 0,
            reverse: false,
            socks5: false,
            require_pq: false,
            extensions: None,
            admin: None,
            #[cfg(feature = "ext")]
            ext: None,
            users: Arc::default(),
            identities: None,
            mappings: None,
            joins: None,
            fleet_joins: None,
            vpn: None,
            vpn_dns: Vec::new(),
            vpn_offers: None,
            vpn_l3: false,
            vpn_l3_hub: None,
            quic: None,
            udp: Limits::default(),
            tls: None,
            backend: None,
            throttle: None,
            log: crate::log::stderr(),
            sessions: Arc::default(),
            admin_only: false,
            session_ids: Arc::default(),
            clock: Clock::default(),
        }
    }
}

/// The wall clock a client certificate's `notAfter` is read against (decision 0006 §11.3.2):
/// the system's, which a test may step forward by a number of seconds.
#[derive(Clone, Default)]
pub(crate) struct Clock(Option<Arc<AtomicI64>>);

impl Clock {
    pub(crate) fn now(&self) -> jiff::Timestamp {
        let now = jiff::Timestamp::now();
        match &self.0 {
            Some(step) => now + jiff::SignedDuration::from_secs(step.load(Ordering::Relaxed)),
            None => now,
        }
    }
}

/// What a connection knows about itself: its number, the client's address and the shutdown flag.
struct Origin {
    id: u32,
    peer: String,
    ip: Option<std::net::IpAddr>,
    /// The address's slot among its unauthenticated connections (B-204), until it logs in.
    pending: Option<crate::throttle::Pending>,
    stop: Stop,
    /// The TLS key-exchange group the connection negotiated; `None` without TLS.
    tls_group: Option<String>,
    /// The leaf of the client certificate the TLS layer verified; `None` without one.
    peer_cert: Option<PeerCert>,
}

/// The client certificate `conn` verified, if the client presented one (decision 0006 §11.2).
fn peer_cert(conn: &tokio_rustls::rustls::ServerConnection) -> Option<PeerCert> {
    PeerCert::from_der(conn.peer_certificates()?.first()?).ok()
}

/// The name of the TLS key-exchange group `conn` negotiated, as `X25519MLKEM768`.
fn tls_group(conn: &tokio_rustls::rustls::ServerConnection) -> Option<String> {
    conn.negotiated_key_exchange_group()
        .map(|g| chisel_core::tls::group_label(g.name()).to_owned())
}

async fn connection(
    config: Arc<server::Config>,
    tcp: TcpStream,
    options: Options,
    id: u32,
    stop: Stop,
) -> Result<(), String> {
    // Canonical: a dual-stack listener reports IPv4 peers as ::ffff:a.b.c.d (B-111).
    let peer_addr = tcp
        .peer_addr()
        .ok()
        .map(|a| std::net::SocketAddr::new(a.ip().to_canonical(), a.port()));
    let peer = peer_addr.map(|a| a.to_string()).unwrap_or_default();
    let ip = peer_addr.map(|a| a.ip());
    let pending = match options.throttle.as_ref().zip(ip) {
        Some((throttle, ip)) => match throttle.admit(ip) {
            Some(pending) => Some(pending),
            None => {
                info!(
                    options.log,
                    "Too many unauthenticated connections from {ip}: refusing {peer}"
                );
                return Ok(());
            }
        },
        None => None,
    };
    let origin = Origin {
        id,
        peer: peer.clone(),
        ip,
        pending,
        stop,
        tls_group: None,
        peer_cert: None,
    };
    match options.tls.clone() {
        Some(Tls::Static(live)) => {
            let tls = within(
                options.head_timeout,
                "the TLS handshake",
                live.acceptor().accept(tcp),
            )
            .await?
            .map_err(|e| e.to_string())?;
            let origin = Origin {
                tls_group: tls_group(tls.get_ref().1),
                peer_cert: peer_cert(tls.get_ref().1),
                ..origin
            };
            session(config, tls, options, origin).await
        }
        Some(Tls::Acme(manager)) => match manager.accept(tcp).await.inspect_err(|e| {
            // Go's net/http logs a failed handshake (autocert's errors included) like this.
            options
                .log
                .unprefixed(format_args!("http: TLS handshake error from {peer}: {e}"));
        })? {
            Some(tls) => {
                let origin = Origin {
                    tls_group: tls_group(tls.get_ref().1),
                    peer_cert: peer_cert(tls.get_ref().1),
                    ..origin
                };
                session(config, tls, options, origin).await
            }
            None => Ok(()),
        },
        None => session(config, tcp, options, origin).await,
    }
}

/// `what` within `limit`, else the error that says it took too long: a peer that stalls
/// before login cannot keep its socket and task (`CHISEL_HEAD_TIMEOUT`).
async fn within<T>(
    limit: Duration,
    what: &str,
    step: impl Future<Output = T>,
) -> Result<T, String> {
    tokio::time::timeout(limit, step)
        .await
        .map_err(|_| format!("timed out waiting for {what}"))
}

async fn session<S>(
    config: Arc<server::Config>,
    stream: S,
    options: Options,
    origin: Origin,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Origin {
        id,
        peer,
        ip,
        pending,
        mut stop,
        tls_group,
        peer_cert,
    } = origin;
    let mut stream = Prefixed::new(stream);
    let head = tokio::select! {
        head = within(options.head_timeout, "the request head", Head::read(&mut stream)) => head??,
        () = stopped(&mut stop) => return Ok(()),
    };
    let request = options
        .log
        .verbose()
        .then(|| RequestLog::start(&head, ip, options.log.clone()));
    let key = match head.route(&options.log) {
        Route::Chisel(key) => key,
        Route::Rejected(rejection) => {
            drop(pending);
            return reject(&mut stream, rejection, request.as_ref()).await;
        }
        Route::Plain if options.admin_only => {
            drop(pending);
            return not_found(stream, &head, request.as_ref()).await;
        }
        Route::Plain => {
            drop(pending);
            return serve_plain(
                stream,
                head,
                options.backend.as_ref(),
                ip,
                request.as_ref(),
                &options.log,
            )
            .await;
        }
    };
    // Tunnels are hijacked connections in Go: shutdown stops waiting for them at once, and
    // only plain requests are drained. The SSH session runs in a task of its own, so it lives
    // on, as Go's does, until its client or the network ends it.
    // Go logs a hijacked request once its handler returns, i.e. when the session ends, and
    // as a 200 with no body: the upgrade never went through `WriteHeader` or `Write`. The
    // guard goes with the session, so a session that outlives the server logs it then.
    let hijacked = Hijacked(request);
    tokio::select! {
        ended = tunnel_session(config, stream, &key, options, id, Source { peer, ip, pending, tls_group, peer_cert }, hijacked) => ended,
        () = stopped(&mut stop) => Ok(()),
    }
}

/// A hijacked request's log line, written when the guard is dropped: with the handler's end.
struct Hijacked(Option<RequestLog>);

impl Drop for Hijacked {
    fn drop(&mut self) {
        if let Some(request) = &self.0 {
            request.finish(200, 0);
        }
    }
}

/// Receives shutdown: the flag turns true when `serve` stops.
type Stop = tokio::sync::watch::Receiver<bool>;

async fn stopped(stop: &mut Stop) {
    let _ = stop.wait_for(|stopping| *stopping).await;
}

/// Who a tunnel session's client is: its address for log lines, its IP for the login throttle,
/// and the slot it holds among its address's unauthenticated connections until it logs in.
struct Source {
    peer: String,
    ip: Option<std::net::IpAddr>,
    pending: Option<crate::throttle::Pending>,
    tls_group: Option<String>,
    peer_cert: Option<PeerCert>,
}

/// One chisel WebSocket session, from the upgrade to the SSH connection closing.
async fn tunnel_session<S>(
    config: Arc<server::Config>,
    stream: S,
    key: &str,
    options: Options,
    id: u32,
    Source {
        peer,
        ip,
        pending,
        tls_group,
        peer_cert,
    }: Source,
    hijacked: Hijacked,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let ws = chisel_tunnel::ws_accept(stream, key, options.ws_buff_size)
        .await
        .map_err(|e| e.to_string())?;
    let log = options.log.clone();
    if let Some(group) = tls_group {
        // Extension mode may say more than Go's server; plain mode keeps its output.
        if options.extensions.is_some() {
            info!(log, "session#{id}: TLS key exchange group: {group}");
        } else {
            debug!(log, "session#{id}: TLS key exchange group: {group}");
        }
    }
    debug!(log, "session#{id}: Handshaking with {peer}...");
    let config_timeout = options.config_timeout;
    let first_request = Arc::new(AtomicBool::new(false));
    let authenticated = Arc::new(tokio::sync::Notify::new());
    let opened = Arc::new(Mutex::new(None));
    let running = server::run_stream(
        config,
        ws,
        ChiselHandler {
            options,
            id,
            peer,
            ip,
            pending,
            user: None,
            joining: None,
            identity: None,
            identity_until: None,
            conn_cert: peer_cert,
            cert_login: None,
            proxy_noted: false,
            phase: Phase::AwaitingConfig,
            agreed: Extensions::default(),
            vpn_mtu: None,
            l3: Default::default(),
            packets_open: false,
            lanes: Lanes::default(),
            udp_flows: Arc::default(),
            live_flows: Default::default(),
            offering: None,
            quic: None,
            quic_path: tokio::sync::watch::channel(None).0,
            first_request: first_request.clone(),
            authenticated: authenticated.clone(),
            opened: opened.clone(),
            conns: Arc::default(),
            traffic: Arc::default(),
            tasks: JoinSet::new(),
            mappings: None,
            admin: None,
            admin_presence: None,
            post_quantum_kex: false,
            #[cfg(feature = "ext")]
            ext: None,
            kex_logged: false,
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    // The SSH task outlives a server that stops (Go's hijacked connections do), and so must
    // the code that logs its end: it runs in a task of its own, which a dropped
    // `tunnel_session` leaves running.
    let finish = tokio::spawn(async move {
        let _hijacked = hijacked;
        tokio::pin!(running);
        let ended = tokio::select! {
            ended = &mut running => ended.map_err(|e| e.to_string()),
            () = config_deadline(config_timeout, &authenticated, &first_request) => {
                debug!(log, "session#{id}: Timeout waiting for configuration");
                // The SSH task runs on its own; dropping `running` would leave it open.
                hang_up(&running.handle()).await;
                Ok(())
            }
        };
        if let Some(opened) = opened.lock().unwrap().take() {
            opened.log_end(&log, id, ended.as_ref().err());
        }
        ended
    });
    finish.await.unwrap_or_else(|e| Err(e.to_string()))
}

/// Resolves `timeout` after the client authenticated, unless its first request has arrived by
/// then (`server_handler.go:86-95`). Like Go's, the clock starts once `ssh.NewServerConn` has
/// returned, so the key exchange and authentication do not count; the deadline covers that
/// first request only.
async fn config_deadline(
    timeout: Duration,
    authenticated: &tokio::sync::Notify,
    first_request: &AtomicBool,
) {
    authenticated.notified().await;
    tokio::time::sleep(timeout).await;
    if first_request.load(Ordering::Acquire) {
        std::future::pending::<()>().await;
    }
}

/// Go's `Open (user=... addr=... remotes=...)` line, logged once a config is accepted. A key
/// session adds `key=<fingerprint>` after the user (decision 0006 §5); a certificate session
/// `cert=<fingerprint>`, then the `uri=` or `dns=` that bound it, made safe (T-MTLS-7).
fn open_line(
    user: Option<&User>,
    key: Option<&str>,
    cert: Option<&CertPrincipal>,
    addr: &str,
    remotes: &[Remote],
) -> String {
    let user = user.map_or("-", |u| u.name.as_str());
    let key = key.map_or(String::new(), |k| format!(" key={k}"));
    let bound = cert.map_or(String::new(), |c| {
        let san = c.binding.san().map_or(String::new(), |(kind, name)| {
            format!(" {kind}={}", safe_text(name, SHOWN_MAX))
        });
        format!(" cert={}{san}", c.fingerprint)
    });
    let remotes: Vec<_> = remotes.iter().map(Remote::encode).collect();
    format!(
        "Open (user={user}{key}{bound} addr={addr} remotes={})",
        remotes.join(",")
    )
}

/// What the `Close` line repeats from the `Open` line.
struct Opened {
    at: Instant,
    user: Option<String>,
    addr: String,
    /// Reverse listeners were bound, so closing logs `Unbound proxies`.
    bound: bool,
    /// The session in the server's list, which it leaves as this drops (decision 0010 §4).
    _listed: Option<crate::sessions::Registered>,
}

impl Opened {
    fn new(user: Option<&User>, addr: &str, bound: bool) -> Self {
        Opened {
            bound,
            at: Instant::now(),
            user: user.map(|u| u.name.clone()),
            addr: addr.to_string(),
            _listed: None,
        }
    }

    /// What Go logs as a configured session ends: the tunnel's disconnect and, if it bound
    /// reverse listeners, their unbinding (debug), then the `Close` line.
    fn log_end(&self, log: &Logger, id: u32, error: Option<&String>) {
        debug!(log, "session#{id}: tun: SSH disconnected");
        if self.bound {
            debug!(log, "session#{id}: tun: Unbound proxies");
        }
        info!(log, "session#{id}: {}", self.close_line(error));
    }

    /// Go's `Close (user=... addr=... duration=...)[ (error ...)]` line (`server_handler.go:197`);
    /// an error ending in `EOF` is a normal disconnect and is not shown.
    fn close_line(&self, error: Option<&String>) -> String {
        let user = self.user.as_deref().unwrap_or("-");
        let duration = format_duration(self.at.elapsed());
        let error = error
            .filter(|e| !e.ends_with("EOF"))
            .map_or(String::new(), |e| format!(" (error {e})"));
        format!(
            "Close (user={user} addr={} duration={duration}){error}",
            self.addr
        )
    }
}

/// The secret of an enrolment session, and whose check accepted it.
#[derive(Clone)]
enum Joining {
    /// An invite of `--invites` (decision 0015 §16).
    Invite(String),
    /// A fleet token of `--fleet-tokens` (decision 0015 §14).
    Fleet(String),
    /// A node's certificate from the fleet CA (decision 0015 §14.3, credential 2).
    Certificate(Box<crate::fleet_join::CertJoin>),
}

/// Where a session is in Go's config-first handshake (`server_handler.go:96-148`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The first request has not arrived: only `config` is acceptable.
    AwaitingConfig,
    /// `config` was accepted: requests and channels are served.
    Configured,
    /// The first request was refused; Go serves nothing further on the connection.
    Refused,
}

struct ChiselHandler {
    /// Whether the session's key exchange has been logged (the initial one only).
    kex_logged: bool,
    options: Options,
    /// Go's `session#N` counter, for log lines.
    id: u32,
    /// The client's address, for log lines.
    peer: String,
    /// The client's IP, for the login throttle (B-204).
    ip: Option<std::net::IpAddr>,
    /// The slot held until the client authenticates (B-204).
    pending: Option<crate::throttle::Pending>,
    /// The authenticated password user; `None` when authentication is off or by key.
    user: Option<User>,
    /// The secret of an enrolment session (decision 0015 §14, §16), which may only join.
    joining: Option<Joining>,
    /// The key identity, for a session authenticated by key (decision 0006 §4).
    identity: Option<Principal>,
    /// The end of the OpenSSH certificate the identity signed in by (decision 0015 §14.4): its
    /// admin grant ends there too.
    identity_until: Option<jiff::Timestamp>,
    /// The client certificate the TLS layer verified on this connection (decision 0006 §11.2).
    conn_cert: Option<PeerCert>,
    /// What the certificate bound this session to, once it signed in by it.
    cert_login: Option<CertPrincipal>,
    /// Whether the missing-certificate line (decision 0006 §11.4) was logged for this connection.
    proxy_noted: bool,
    phase: Phase,
    /// The extensions agreed in `config` (decision 0005); empty in compatible mode.
    agreed: Extensions,
    /// The packet-channel MTU once `vpn-setup@D` has succeeded (decision 0007 §2.1).
    vpn_mtu: Option<usize>,
    /// The session's L3 mode: its address once `vpn-setup@D` has granted it, until its lane
    /// takes it (decision 0019 §2).
    l3: crate::l3::Owned,
    /// Whether this session's one packet channel was opened (§2.2).
    packets_open: bool,
    /// Where that channel and the session's datagram flows take their QUIC datagram lanes
    /// (0018 §7).
    lanes: Lanes,
    /// This session's open `vpn-udp@D` flows, capped by `CHISEL_UDP_MAX_CONNS` (§4).
    udp_flows: Arc<AtomicUsize>,
    /// The established VPN flows, closed when a reload stops allowing them.
    live_flows: crate::vpn::LiveFlows,
    /// Set once this session has offered (0013 §2): the registry learns when it ends.
    offering: Option<OfferingSession>,
    /// Set once this session asked for the QUIC endpoint (0008): the path ends with it.
    quic: Option<crate::quic::QuicSession>,
    /// The attached QUIC path, for the streams the server opens (reverse remotes).
    quic_path: crate::quic::Paths,
    /// Set once the first request has arrived, to stop the config deadline.
    first_request: Arc<AtomicBool>,
    /// Notified once the client has authenticated: the config deadline starts then.
    authenticated: Arc<tokio::sync::Notify>,
    /// Set when the config is accepted; `session` logs the `Close` line from it.
    opened: Arc<Mutex<Option<Opened>>>,
    /// Go's `connStats`: the numbering and open count of this session's tunnelled connections.
    conns: Arc<ConnCount>,
    /// What this session's tunnelled connections carry, for the embedding API (0010 §4).
    traffic: Arc<Traffic>,
    /// Everything this session spawned (reverse listeners, tunnelled
    /// connections). Dropping the handler drops the set, which aborts them all.
    tasks: JoinSet<()>,
    /// Dynamic mappings, once agreed (decision 0011); dropped with the session.
    mappings: Option<crate::mappings::SessionMappings>,
    /// The admin API, once agreed (decision 0015); dropped with the session.
    admin: Option<crate::admin::Session>,
    /// This configured session, as admin watchers see it.
    admin_presence: Option<crate::admin::Presence>,
    /// The key exchange was post-quantum hybrid.
    post_quantum_kex: bool,
    /// The extensions this session agreed, once `config` is answered (decision 0016).
    #[cfg(feature = "ext")]
    ext: Option<chisel_core::ext::Session>,
}

impl ChiselHandler {
    /// Run `task` for the lifetime of this session, reaping finished ones.
    fn spawn(&mut self, task: impl Future<Output = ()> + Send + 'static) {
        while self.tasks.try_join_next().is_some() {}
        self.tasks.spawn(task);
    }

    /// Go's `failed` (`server_handler.go:101-104`): log `Failed: <msg>` at debug and reply
    /// with the same text, so the log line and the reply cannot drift apart.
    fn refuse_config(&self, msg: String) -> GlobalRequestReply {
        debug!(self.options.log, "session#{}: Failed: {msg}", self.id);
        GlobalRequestReply::Failure(msg.into_bytes())
    }

    /// The one request of an enrolment session: `fleet-join@D` (decision 0015 §14, §16).
    fn join(&self, joining: &Joining, name: &str, data: &[u8]) -> GlobalRequestReply {
        let reply = match (joining, &self.options.joins, &self.options.fleet_joins) {
            (Joining::Invite(secret), Some(joins), _) if joins.request_name() == name => {
                joins.redeem(secret, data, &self.peer)
            }
            (Joining::Fleet(secret), _, Some(fleet)) if fleet.request_name() == name => {
                fleet.redeem(secret, data, &self.peer)
            }
            (Joining::Certificate(join), _, Some(fleet)) if fleet.request_name() == name => {
                fleet.redeem_certificate(join, data, &self.peer)
            }
            _ => Err("an enrolment session only joins".to_string()),
        };
        match reply {
            Ok(answer) => GlobalRequestReply::Success(answer),
            Err(text) => GlobalRequestReply::Failure(text.into_bytes()),
        }
    }

    /// The `config` request: validate it, start the reverse listeners, reply.
    async fn handle_config(
        &mut self,
        payload: &[u8],
        handle: server::Handle,
    ) -> GlobalRequestReply {
        let id = self.id;
        if self.identity.is_some() && !negotiates_identity(payload, self.identity_capability()) {
            // Decision 0006 §4: a key session must agree on `identity`; close it.
            let handle = handle.clone();
            self.spawn(async move { hang_up(&handle).await });
            return self.refuse_config("identity extension not negotiated".into());
        }
        let acl = self.acl();
        let cfg = match check_config(payload, acl.as_ref(), self.options.reverse, &can_listen) {
            Ok(cfg) => cfg,
            Err(msg) => return self.refuse_config(msg),
        };
        if self.options.admin_only && !cfg.remotes.is_empty() {
            return self.refuse_config("the admin listener carries no tunnels".into());
        }
        if let Some((cv, sv)) = version_mismatch(&cfg.version, BUILD_VERSION) {
            info!(
                self.options.log,
                "session#{id}: Client version ({cv}) differs from server version ({sv})"
            );
        }
        info!(
            self.options.log,
            "session#{id}: {}",
            open_line(
                acl.as_ref(),
                self.identity
                    .as_ref()
                    .map(|p| p.fingerprint.as_str())
                    .filter(|k| !k.is_empty()),
                self.cert_login.as_ref(),
                &self.peer,
                &cfg.remotes
            )
        );
        let bound = cfg.remotes.iter().any(|r| r.reverse);
        let listed = self.options.sessions.register(crate::sessions::Entry {
            id: id.into(),
            user: acl.as_ref().map(|u| u.name.clone()),
            addr: self.peer.clone(),
            since: std::time::SystemTime::now(),
            remotes: cfg.remotes.iter().map(Remote::encode).collect(),
            traffic: self.traffic.clone(),
        });
        *self.opened.lock().unwrap() = Some(Opened {
            _listed: Some(listed),
            ..Opened::new(acl.as_ref(), &self.peer, bound)
        });
        debug!(self.options.log, "session#{id}: tun: Created");
        for remote in cfg.remotes.into_iter().filter(|r| r.reverse) {
            self.spawn(bind_reverse(
                self.options.log.clone(),
                self.to_client(handle.clone()),
                remote,
                self.options.udp,
                format!("session#{id}: tun"),
                self.quic_path.subscribe(),
                self.traffic.clone(),
            ));
        }
        if bound {
            debug!(self.options.log, "session#{id}: tun: Bound proxies");
        }
        debug!(self.options.log, "session#{id}: tun: SSH connected");
        if !self.options.keepalive.is_zero() {
            self.spawn(keep_alive(
                self.options.log.clone(),
                handle.clone(),
                self.id,
                self.options.keepalive,
                self.options.ping_timeout.unwrap_or(self.options.keepalive),
            ));
        }
        let (reply, agreed) = self.answer(payload, &handle).await;
        self.agreed = agreed.clone();
        #[cfg(feature = "ext")]
        if let Some(ext) = &self.ext {
            for job in ext.supervise() {
                self.spawn(job);
            }
        }
        if agreed.version(mappings_wire::CAPABILITY.name).is_some() {
            self.start_mappings(handle);
        }
        self.start_admin();
        GlobalRequestReply::Success(reply)
    }

    /// Decision 0011: `mappings` was agreed, so this session serves mapping requests.
    fn start_mappings(&mut self, handle: server::Handle) {
        let (Some(hub), Some(ids), Some(principal), Some(domain)) = (
            self.options.mappings.clone(),
            self.options.identities.clone(),
            self.identity.clone(),
            self.options
                .extensions
                .as_ref()
                .and_then(|e| e.domain.clone()),
        ) else {
            return;
        };
        self.mappings = Some(crate::mappings::SessionMappings::new(
            hub,
            ids,
            principal,
            crate::mappings::Link {
                session: self.id,
                log: self.options.log.clone(),
                handle: self.to_client(handle),
                domain,
                dial_timeout: self.options.dial_timeout,
                traffic: self.traffic.clone(),
            },
        ));
    }

    /// Decision 0005 §2-§3: an extended server answers an offer, and only an offer, so a Go
    /// client never sees a payload.
    async fn answer(&mut self, payload: &[u8], handle: &server::Handle) -> (Vec<u8>, Extensions) {
        let (id, log) = (self.id, self.options.log.clone());
        let Some(ours) = self.options.extensions.clone() else {
            return (Vec::new(), Extensions::default());
        };
        let Some(offer) = Offer::from_config(payload) else {
            debug!(
                log,
                "session#{id}: compatible mode (client did not offer extensions)"
            );
            return (Vec::new(), Extensions::default());
        };
        let mut answer = Answer::select(&offer, &self.capabilities(&ours), ours.domain.as_deref());
        self.add_identity_data(&mut answer);
        self.add_mappings_data(&mut answer);
        self.add_admin_data(&offer, &mut answer);
        #[cfg(feature = "ext")]
        self.negotiate_extensions(&offer, ours.domain.as_deref(), &mut answer, handle)
            .await;
        #[cfg(not(feature = "ext"))]
        let _ = handle;
        let agreed = answer.agreed();
        if agreed.is_empty() {
            debug!(log, "session#{id}: compatible mode (no extensions agreed)");
        } else {
            info!(log, "session#{id}: extensions {agreed}");
        }
        (answer.encode(), agreed)
    }
}

impl ChiselHandler {
    /// The server's capabilities as this session may agree them: `identity` only for a key
    /// session (decision 0006 §6).
    fn capabilities(&self, ours: &Negotiation) -> Vec<Capability> {
        ours.capabilities
            .iter()
            .filter(|c| c.name != identities::CAPABILITY.name || self.identity.is_some())
            .map(|c| match c.name == identities::CAPABILITY.name {
                true => self.identity_capability(),
                false => *c,
            })
            .filter(|c| c.name != mappings_wire::CAPABILITY.name || self.mapping_policy().is_some())
            .filter(|c| c.name != vpn::OFFER_CAPABILITY.name || self.options.vpn_offers.is_some())
            .filter(|c| c.name != chisel_core::quic::CAPABILITY.name || self.options.quic.is_some())
            .filter(|c| c.name != admin::CAPABILITY.name || self.admin_grant().is_ok())
            .filter(|c| {
                !self.options.admin_only
                    || [identities::CAPABILITY.name, admin::CAPABILITY.name].contains(&c.name)
            })
            // An extension of the extension API agrees through its own `accept`.
            .filter(|c| !self.is_extension(c.name))
            .collect()
    }

    /// Whether `name` is an enabled extension of the extension API.
    #[cfg(feature = "ext")]
    fn is_extension(&self, name: &str) -> bool {
        self.options
            .ext
            .as_ref()
            .is_some_and(|host| host.owns(name))
    }

    #[cfg(not(feature = "ext"))]
    fn is_extension(&self, _name: &str) -> bool {
        false
    }

    /// Decision 0016 §3: ask the enabled extensions that were offered to `accept`, and keep
    /// what they agreed for the session.
    #[cfg(feature = "ext")]
    async fn negotiate_extensions(
        &mut self,
        offer: &Offer,
        domain: Option<&str>,
        answer: &mut Answer,
        handle: &server::Handle,
    ) {
        let Some(host) = self.options.ext.clone() else {
            return;
        };
        let who = chisel_core::ext::Who {
            role: chisel_core::ext::Role::Acceptor,
            id: self.id,
            principal: self.ext_principal(),
            peer: self.peer.parse().ok(),
            post_quantum: self.options.require_pq,
        };
        self.ext = Some(
            host.negotiate(
                &who,
                offer,
                domain,
                answer,
                crate::ext::link(self.to_client(handle.clone())),
                &self.options.log,
            )
            .await,
        );
    }

    /// Decision 0016 §4: who signed in, as an extension sees it: by key, by certificate alone,
    /// or by a key whose certificate bound the identity too; `None` for password and open
    /// sessions.
    #[cfg(feature = "ext")]
    fn ext_principal(&self) -> Option<chisel_core::ext::Principal> {
        use chisel_core::ext::{AuthMethod, Principal};
        let p = self.identity.as_ref()?;
        let cert = self.cert_login.as_ref().map(|c| c.fingerprint.as_str());
        let principal = match (p.key(), cert) {
            (None, Some(cert)) => Principal::certificate(&p.name, cert),
            (key, cert) => {
                let key = Principal::new(
                    &p.name,
                    key.unwrap_or_default(),
                    "ssh-ed25519",
                    AuthMethod::Key,
                );
                match cert {
                    Some(cert) => key.with_certificate(cert),
                    None => key,
                }
            }
        };
        Some(principal.with_grants(
            self.acl().is_some_and(|u| !u.addrs.is_empty()),
            self.vpn_grant().is_some(),
            self.mapping_policy().is_some(),
        ))
    }

    /// The version of `identity` this session may agree: 2 once a client certificate bound it
    /// (a change of meaning), else 1, so a key session behaves as it always did (§11.2).
    fn identity_capability(&self) -> Capability {
        let versions: &'static [u32] = if self.cert_login.is_some() {
            &[2]
        } else {
            &[1]
        };
        Capability {
            versions,
            ..identities::CAPABILITY
        }
    }

    /// The session's mapping permission: a key identity's `mappings`, on a server with
    /// mappings on (decision 0011 §2, §6).
    fn mapping_policy(&self) -> Option<chisel_core::mappings::MappingPolicy> {
        self.options.mappings.as_ref()?;
        let principal = self.identity.as_ref()?;
        crate::mappings::policy(self.options.identities.as_ref()?, &principal.name)
    }

    /// 0011 §2: when `mappings` was agreed, the answer carries the identity's limits.
    fn add_mappings_data(&self, answer: &mut Answer) {
        let name = mappings_wire::CAPABILITY.name;
        if let Some(policy) = self.mapping_policy()
            && answer.accept.contains_key(name)
        {
            let limits = mappings_wire::Limits::of(&policy);
            answer.data.insert(
                name.to_owned(),
                serde_json::to_value(limits).expect("serialises"),
            );
        }
    }

    /// §6: when `identity` was agreed, the answer names the identity and key it bound.
    fn add_identity_data(&self, answer: &mut Answer) {
        let name = identities::CAPABILITY.name;
        if let Some(principal) = &self.identity
            && answer.accept.contains_key(name)
        {
            let data = identities::IdentityData {
                name: principal.name.clone(),
                key: principal.fingerprint.clone(),
            };
            let bound = self.cert_login.as_ref().map(|c| c.fingerprint.as_str());
            answer
                .data
                .insert(name.to_owned(), data.to_value_bound(bound));
        }
    }
}

impl ChiselHandler {
    /// Decision 0015 §4: the session's live admin grant, or why it may not have `admin`.
    fn admin_grant(&self) -> Result<admin::AdminGrant, &'static str> {
        self.admin_grant_of(self.identity.as_ref())
    }

    /// `principal`'s live admin grant over this session, or why it has none: admin off, a
    /// classical key exchange under `--require-pq`, no key login or no live grant.
    fn admin_grant_of(
        &self,
        principal: Option<&Principal>,
    ) -> Result<admin::AdminGrant, &'static str> {
        let hub = self.options.admin.as_ref().ok_or("admin is not enabled")?;
        if self.options.require_pq && !self.post_quantum_kex {
            return Err("the key exchange was not post-quantum");
        }
        hub.grant(principal)
    }

    /// 0015 §4: when `admin` was agreed, the answer carries the role and scopes; a refusal
    /// of an offered `admin` is logged.
    fn add_admin_data(&self, offer: &Offer, answer: &mut Answer) {
        let name = admin::CAPABILITY.name;
        if self.options.admin.is_none() || !offer.offer.contains_key(name) {
            return;
        }
        match self.admin_grant() {
            Ok(grant) if answer.accept.contains_key(name) => {
                answer
                    .data
                    .insert(name.to_owned(), admin::grant_data(&grant));
            }
            Ok(_) => {}
            Err(why) => {
                let (id, who) = (self.id, self.who());
                info!(
                    self.options.log,
                    "session#{id}: admin not agreed for {who}: {why}"
                );
            }
        }
    }

    /// The configured session is shown to admin watchers, and serves `admin` if it agreed it.
    fn start_admin(&mut self) {
        let Some(hub) = self.options.admin.clone() else {
            return;
        };
        let name = self.identity.as_ref().map(|p| p.name.as_str());
        let name = name.or(self.user.as_ref().map(|u| u.name.as_str()));
        self.admin_presence = Some(hub.presence(
            self.id,
            name,
            self.agreed.version(vpn::CAPABILITY.name).is_some(),
        ));
        if self.agreed.version(admin::CAPABILITY.name).is_none() {
            return;
        }
        let (Ok(grant), Some(principal)) = (self.admin_grant(), self.identity.clone()) else {
            return;
        };
        let offered = self.options.extensions.as_ref();
        let peer = crate::admin::Peer {
            session: self.id,
            principal,
            address: self.peer.clone(),
            until: self.identity_until,
            pq: self.post_quantum_kex,
            extensions: offered
                .map(|e| e.capabilities.iter().map(|c| c.name).collect())
                .unwrap_or_default(),
            listener: crate::admin::Listener::of(self.options.admin_only),
            log: self.options.log.clone(),
        };
        self.admin = Some(crate::admin::Session::new(hub, peer, &grant));
    }

    /// `admin@<domain>` for this session, when it agreed `admin`.
    fn admin_wire_name(&self) -> Option<String> {
        self.admin.as_ref()?;
        Some(vpn::wire_name(admin::CHANNEL, self.agreed.domain()?))
    }

    async fn open_admin(&mut self, channel: Channel<Msg>, reply: server::ChannelOpenHandle) {
        let Some(admitted) = self.admin.as_ref().map(|a| a.admit()) else {
            return;
        };
        match admitted {
            Ok(admitted) => {
                reply.accept().await;
                self.spawn(admitted.serve(channel.into_stream()));
            }
            Err(why) => reply.reject(prohibited(why)).await,
        }
    }
}

/// A session that has offered networks (0013 §2): the registry learns when it ends.
struct OfferingSession {
    offers: Arc<crate::vpn::Offers>,
    identity: String,
    /// This session serves the proxies' new flows into its offers, until it ends.
    _attached: crate::offer_flows::Attachment,
}

impl Drop for OfferingSession {
    fn drop(&mut self) {
        self.offers.disconnect(&self.identity);
    }
}

impl ChiselHandler {
    /// `vpn-offer@D` (0013 §2): this identity's offers, each judged on its own, or the reason
    /// the request fails.
    fn vpn_offer(&mut self, payload: &[u8], handle: server::Handle) -> GlobalRequestReply {
        let (id, who) = (self.id, self.who());
        let (Some(offers), Some(principal)) =
            (self.options.vpn_offers.clone(), self.identity.clone())
        else {
            return GlobalRequestReply::Failure(b"vpn-offer not allowed for this user".to_vec());
        };
        if self.offering.is_none() {
            offers.connect(&principal.name);
            let opener = crate::offer_flows::HandleOpener {
                handle: self.to_client(handle),
                domain: self.agreed.domain().unwrap_or_default().to_owned(),
            };
            self.offering = Some(OfferingSession {
                _attached: offers.attach(&principal.name, id, Arc::new(opener)),
                offers: offers.clone(),
                identity: principal.name.clone(),
            });
        }
        match offers.declare(
            &principal.name,
            self.vpn_grant().map(|g| g.policy).as_ref(),
            payload,
        ) {
            Ok(judged) => {
                for offer in &judged.accepted {
                    info!(
                        self.options.log,
                        "session#{id}: vpn: accepted offer {offer} from {who}"
                    );
                }
                for (offer, code, owner) in &judged.refused {
                    let owner = owner
                        .as_ref()
                        .map_or(String::new(), |o| format!(" (owned by {o})"));
                    info!(
                        self.options.log,
                        "session#{id}: vpn: refused offer {offer} from {who}: {code}{owner}"
                    );
                }
                GlobalRequestReply::Success(serde_json::to_vec(&judged.reply).expect("serialises"))
            }
            Err(e) => {
                info!(self.options.log, "session#{id}: vpn: refused {who}: {e}");
                GlobalRequestReply::Failure(e.into_bytes())
            }
        }
    }

    /// `<name>@<domain>` for this session, when it agreed `vpn-offer` and `vpn` with a server
    /// that accepts offers: otherwise `vpn-offer@D` is unknown to it.
    fn vpn_offer_wire_name(&self) -> Option<String> {
        self.options.vpn_offers.as_ref()?;
        self.agreed.version(vpn::OFFER_CAPABILITY.name)?;
        self.vpn_wire_name(vpn::OFFER)
    }
}

impl ChiselHandler {
    /// `quic-endpoint@<domain>` for this session, when it agreed `quic` with a server that
    /// listens for it: otherwise the request is unknown to it.
    fn quic_wire_name(&self) -> Option<String> {
        self.options.quic.as_ref()?;
        self.agreed.version(chisel_core::quic::CAPABILITY.name)?;
        Some(vpn::wire_name(
            chisel_core::quic::ENDPOINT,
            self.agreed.domain()?,
        ))
    }

    /// `quic-endpoint@D` (0008 §3): the endpoint, the certificate hash and a single-use token
    /// bound to this session. One QUIC connection per session: a second request is refused.
    fn quic_endpoint(&mut self, serves_streams: bool) -> GlobalRequestReply {
        let Some(quic) = self.options.quic.clone() else {
            return GlobalRequestReply::Failure(Vec::new());
        };
        if self.quic.is_some() {
            return GlobalRequestReply::Failure(b"quic: busy".to_vec());
        }
        let exit = QuicExit {
            options: self.options.clone(),
            id: self.id,
            deadline: self.deadline(),
            identity: self.identity.clone(),
            user: self.user.clone(),
            conns: self.conns.clone(),
            l3: self.l3.0.clone(),
            lanes: self.lanes.clone(),
        };
        let serve: crate::quic::Serve = Arc::new(move |incoming| {
            tokio::spawn(serve_quic_stream(exit.clone(), incoming));
        });
        let paths = serves_streams.then(|| self.quic_path.clone());
        let reply = quic.endpoint(self.id, serve, paths).encode();
        self.quic = Some(crate::quic::QuicSession::new(quic, self.id));
        GlobalRequestReply::Success(reply)
    }
}

impl ChiselHandler {
    /// `<name>@<domain>` for this session, when it agreed `vpn` with a VPN server (decision
    /// 0007 §2): otherwise the VPN's requests and channels are unknown to it.
    fn vpn_wire_name(&self, name: &str) -> Option<String> {
        self.options.vpn.as_ref()?;
        self.agreed.version(vpn::CAPABILITY.name)?;
        Some(vpn::wire_name(name, self.agreed.domain()?))
    }

    /// Who this session is, for audit lines (decision 0006 §8).
    fn who(&self) -> String {
        match (&self.identity, &self.user) {
            (Some(p), _) if p.key().is_none() => format!("{} (certificate)", p.name),
            (Some(p), _) => format!("{} (key {})", p.name, p.fingerprint),
            (None, Some(u)) => format!("user {}", u.name),
            (None, None) => "anonymous".into(),
        }
    }

    /// The live `vpn` policy of this session's identity and its addresses (decisions 0006
    /// §8, 0007 §3), from one snapshot; password sessions have none.
    fn vpn_grant(&self) -> Option<VpnGrant> {
        let name = &self.identity.as_ref()?.name;
        self.options.identities.as_ref()?.vpn_grant(name)
    }

    /// The shared evaluator's answer for this session's `proto` flow to `dst`, against
    /// `grant`, the identity's live `vpn` entry and the global lists (0013 §10); the reason if
    /// refused.
    fn vpn_decide(
        &self,
        grant: Option<&VpnGrant>,
        dst: SocketAddr,
        proto: Proto,
    ) -> Result<(), String> {
        let (Some(principal), Some(grant)) = (&self.identity, grant) else {
            return Err("no allow rule".into());
        };
        grant
            .policy
            .decide(&grant.consumer(&principal.name), &grant.global, dst, proto)
            .map_err(|d| d.to_string())
    }

    /// `vpn-setup@D` (0007 §2.1): grant routes within the identity's policy, or refuse.
    async fn vpn_setup(&mut self, payload: &[u8]) -> GlobalRequestReply {
        let (id, who) = (self.id, self.who());
        let grant = self.vpn_grant();
        let name = self.identity.as_ref().map_or("", |p| p.name.as_str());
        let screen = |ip| {
            grant
                .as_ref()
                .is_some_and(|g| g.policy.screen_host(&g.consumer(name), &g.global, ip))
        };
        // Built from the file, like the routes: a hostile offerer's own say changes nothing.
        let split = |g: &VpnGrant| {
            let offerers = self
                .options
                .identities
                .as_ref()
                .map(|ids| ids.offerers())
                .unwrap_or_default();
            let offerers: Vec<(&str, &vpn::VpnPolicy)> =
                offerers.iter().map(|(n, p)| (n.as_str(), p)).collect();
            g.policy.split_dns(&g.consumer(name), &offerers, &g.global)
        };
        let requested = serde_json::from_slice::<vpn::SetupRequest>(payload)
            .ok()
            .and_then(|r| r.mode);
        // An L3 session opens no packet channel and no flow (0019 §8), which a second setup
        // after its lane would allow.
        if !self.l3.0.renew() {
            let why = "L3 already served on this session";
            info!(self.options.log, "session#{id}: vpn: refused {who}: {why}");
            self.vpn_mtu = None;
            return GlobalRequestReply::Failure(why.into());
        }
        match crate::vpn::setup(
            grant.as_ref().map(|g| &g.policy),
            grant.as_ref().and_then(|g| g.addresses),
            &self.options.vpn_dns,
            screen,
            payload,
        )
        .map(|mut reply| {
            reply.split = grant.as_ref().map(split).unwrap_or_default();
            reply
        }) {
            Ok(mut reply) => {
                let policy_l3 = grant.as_ref().is_some_and(|g| g.policy.l3);
                let served =
                    requested == Some(l3::Mode::L3) && policy_l3 && self.grant_l3(&mut reply).await;
                reply.mode = l3::grant(requested, served);
                info!(
                    self.options.log,
                    "session#{id}: vpn: granted routes {} (mtu {}){} to {who}",
                    vpn::list(&reply.routes),
                    reply.mtu,
                    crate::vpn::addresses_note(&reply)
                );
                // An L3 session opens no packet channel and no flow (0019 §8).
                self.vpn_mtu = (!served).then_some(reply.mtu);
                GlobalRequestReply::Success(serde_json::to_vec(&reply).expect("serialises"))
            }
            Err(e) => {
                info!(self.options.log, "session#{id}: vpn: refused {who}: {e}");
                self.vpn_mtu = None;
                GlobalRequestReply::Failure(e.into_bytes())
            }
        }
    }

    /// Grant the L3 mode to the session asking for it (decision 0019 §2, §4, §8), when the
    /// server has its flag and its device, the client's QUIC connection is attached and can
    /// carry IPv6's minimum MTU, the identity has an address and a route of its family, and the
    /// server's own addresses of each such family are known (§6.4, fail closed): `reply` then
    /// keeps the families it has an address for, with the lane's MTU.
    async fn grant_l3(&self, reply: &mut vpn::SetupReply) -> bool {
        /// How long a QUIC attach, and then path-MTU discovery, are waited for.
        const WAIT: Duration = Duration::from_secs(1);
        let (Some(hub), true) = (&self.options.vpn_l3_hub, self.options.vpn_l3) else {
            return false;
        };
        if self.agreed.version(l3::CAPABILITY.name).is_none() || self.quic.is_none() {
            return false;
        }
        let refused = |why: &str| {
            info!(
                self.options.log,
                "session#{}: vpn: L3 unavailable: {why}", self.id
            );
            false
        };
        let addresses: Vec<IpAddr> = [reply.address4, reply.address6]
            .into_iter()
            .flatten()
            .map(|a| a.addr())
            .collect();
        let routes: Vec<_> = reply
            .routes
            .iter()
            .filter(|r| addresses.iter().any(|a| a.is_ipv4() == r.addr().is_ipv4()))
            .copied()
            .collect();
        if addresses.is_empty() {
            return refused("no address");
        }
        if routes.is_empty() {
            return refused("no route of an address's family");
        }
        if let Some(family) = hub.unreadable_family(&addresses) {
            return refused(&format!(
                "the server's own {family} addresses cannot be read"
            ));
        }
        let mut paths = self.quic_path.subscribe();
        let attached = tokio::time::timeout(WAIT, paths.wait_for(Option::is_some)).await;
        let Some(path) = attached.ok().and_then(|p| p.ok()?.clone()) else {
            return refused("no QUIC connection is attached");
        };
        let budget = path.settle_budget(WAIT).await.unwrap_or(0);
        if budget < chisel_tunnel::l3::MIN_MTU {
            return refused("the path's datagrams are too small for IPv6");
        }
        let Some(claim) = hub.claim(&addresses) else {
            return refused("another session has this identity's address");
        };
        reply.mtu = hub.mtu().map_or(budget, |mtu| mtu.min(budget));
        reply.routes = routes;
        self.l3.0.hold(claim);
        true
    }

    /// `vpn-disc@D` (0013 §16.8): an offering client's relay (`offer`) sends the answers it let
    /// through and takes the queries; a consumer (`consume`) takes the answers it may see and
    /// sends its queries. The hub re-checks every frame against the live offers and policy.
    async fn open_discovery(
        &mut self,
        channel: Channel<Msg>,
        data: &[u8],
        reply: server::ChannelOpenHandle,
    ) {
        let (Some(offers), Some(principal), Some(ids)) = (
            self.options.vpn_offers.clone(),
            self.identity.clone(),
            self.options.identities.clone(),
        ) else {
            reply.reject(prohibited("discovery not available")).await;
            return;
        };
        let owner = data == vpn::DISC_OFFER;
        if !owner && data != vpn::DISC_CONSUME {
            reply.reject(prohibited("unknown discovery role")).await;
            return;
        }
        let name = principal.name;
        let (frames, mut inbox) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
        let attached = if owner {
            offers.hub.attach_owner(&name, frames)
        } else {
            let (ids, who) = (ids.clone(), name.clone());
            offers
                .hub
                .attach_consumer(&name, Arc::new(move || ids.vpn_grant(&who)), frames)
        };
        reply.accept().await;
        let (log, id) = (self.options.log.clone(), self.id);
        self.spawn(async move {
            let _attached = attached;
            let hub = offers.hub.clone();
            let held = |who: &str| offers.registry.lock().unwrap().offers_of(who);
            let deliver = |body: Vec<u8>| {
                let sent = if owner {
                    hub.relay_answer(&name, &held(&name), &body)
                } else {
                    hub.relay_query(&name, &held, &body)
                };
                if let Some(why) = sent.dropped {
                    debug!(log, "session#{id}: vpn: discovery frame dropped: {why:?}");
                }
                sent.to > 0
            };
            let _ = chisel_tunnel::packets::pump(channel.into_stream(), 1500, &mut inbox, deliver)
                .await;
        });
    }

    /// `vpn-packets@D` (0007 §2.2): one per session, after a successful setup.
    async fn open_packets(&mut self, channel: Channel<Msg>, reply: server::ChannelOpenHandle) {
        let ready = (
            self.vpn_mtu,
            self.identity.clone(),
            self.options.identities.clone(),
            self.options.vpn.clone(),
        );
        let (Some(mtu), Some(principal), Some(ids), Some(egress)) = ready else {
            debug!(
                self.options.log,
                "session#{}: vpn: Denied packet channel before setup", self.id
            );
            reply.reject(prohibited("vpn not set up")).await;
            return;
        };
        if self.packets_open {
            reply
                .reject(prohibited("vpn packet channel already open"))
                .await;
            return;
        }
        self.packets_open = true;
        // The slot opens before the channel is confirmed, so a lane asked for at once is
        // taken (a refusal is final for the client).
        let lanes = self.lanes.open(vpn::PACKETS.into());
        reply.accept().await;
        let pipe = egress(&principal);
        let policy =
            LivePolicy::new(ids, &principal.name).refusing_offers(self.options.vpn_offers.clone());
        let (log, prefix) = (
            self.options.log.clone(),
            format!("session#{}: vpn", self.id),
        );
        self.spawn(async move {
            serve_packets(channel.into_stream(), mtu, pipe, lanes, policy, log, prefix).await;
        });
    }
}

/// Where a VPN flow goes (0013 §6).
enum VpnTarget {
    /// Dialled from the server's own network.
    Egress(SocketAddr),
    /// Into an offer, through its owner's client.
    Hub(SocketAddr, HubFlow),
}

/// What a VPN flow registers with (crs-93d9): the [`vpn::Ticket`] it took before its policy
/// read, and what re-judging it needs should a reload's sweep run before it registers.
struct FlowAdmission {
    flows: crate::vpn::LiveFlows,
    ticket: crate::vpn::Ticket,
    identities: Option<Arc<Identities>>,
    name: String,
    log: Logger,
    id: u32,
    who: String,
}

impl FlowAdmission {
    /// Before an egress flow acts on its decision by dialling `dst` (crs-93d9): if a reload's
    /// sweep ran since its ticket, judge it again against the grant current now, and say why
    /// if that refuses it; either way take a fresh ticket first, so its registration after the
    /// dial looks only for sweeps from here on. A flow a reload has refused is never dialled.
    async fn confirm(
        &mut self,
        proto: Proto,
        dst: SocketAddr,
    ) -> Result<(), Option<chisel_core::policy::Denial>> {
        #[cfg(test)]
        crate::vpn::gate::pass(dst, crate::vpn::gate::Stage::Dial).await;
        let now = self.flows.ticket();
        if now != self.ticket {
            let grant = self.grant();
            crate::vpn::judge(&self.name, grant.as_ref(), None, dst, proto)?;
        }
        self.ticket = now;
        Ok(())
    }

    /// The grant of this flow's identity current now.
    fn grant(&self) -> Option<VpnGrant> {
        self.identities
            .as_ref()
            .and_then(|ids| ids.vpn_grant(&self.name))
    }

    /// Register the flow to `dst` (into `owner`'s offer for a hub flow) that `stream`
    /// carries. If a reload's sweep ran after this flow read its policy, it may have missed
    /// it: judge the flow again, by the same decision, against the grant current now, and
    /// close and log it if refused, so no flow outlives a reload that refuses it. The one
    /// place a flow registers, and so where a test holds it (`vpn::gate`).
    async fn register<S>(
        self,
        proto: Proto,
        dst: SocketAddr,
        owner: Option<&str>,
        stream: S,
    ) -> crate::vpn::Killable<S> {
        #[cfg(test)]
        crate::vpn::gate::pass(dst, crate::vpn::gate::Stage::Register).await;
        let admitted = self.flows.admit(self.ticket, proto, dst, owner, stream);
        if admitted.missed_sweep {
            let grant = self.grant();
            if let Some(closed) = self
                .flows
                .recheck(&admitted.stream, &self.name, grant.as_ref())
            {
                log_closed(&self.log, self.id, &self.who, &closed);
            }
        }
        admitted.stream
    }
}

/// The log line for a VPN flow that a reload closed, with its owner for a hub flow.
fn log_closed(log: &Logger, id: u32, who: &str, closed: &crate::vpn::Closed) {
    let (proto, dst) = (closed.proto, closed.dst);
    match (&closed.owner, &closed.why) {
        (Some(owner), why) => {
            let owner = safe_text(owner, SHOWN_MAX);
            let why = why
                .as_ref()
                .map_or("no vpn policy".into(), |d| d.to_string());
            info!(
                log,
                "session#{id}: vpn: closed {proto} flow to {dst} for {who} via {owner}: no longer allowed by its policy (identities reload): {why}"
            );
        }
        (None, _) => info!(
            log,
            "session#{id}: vpn: closed {proto} flow to {dst} for {who}: no longer allowed by its policy (identities reload)"
        ),
    }
}

impl ChiselHandler {
    /// Where a flow of this session goes (0013 §6): into an owned offer, to its owner, when the
    /// client has a `reach` rule for it, and otherwise by the server's egress under `allow`. An
    /// owned offer wins over egress, and a flow into an offer that nobody serves is refused,
    /// never dialled from the server's own network (§8).
    async fn vpn_flow_target(
        &self,
        proto: Proto,
        data: &[u8],
    ) -> Result<(FlowAdmission, VpnTarget), ChannelOpenFailure> {
        let (id, who) = (self.id, self.who());
        if self.vpn_mtu.is_none() {
            debug!(
                self.options.log,
                "session#{id}: vpn: Denied {proto} flow before setup"
            );
            return Err(prohibited("vpn not set up"));
        }
        let dst = serde_json::from_slice::<vpn::FlowOpen>(data)
            .map_err(|e| prohibited(&format!("invalid vpn flow: {e}")))?
            .dst;
        // Before the policy read, so a sweep between it and the registration is seen.
        let admission = self.flow_admission();
        let grant = self.vpn_grant();
        let denied = |label: &str, why: &str| {
            let why = if why.is_empty() {
                String::new()
            } else {
                format!(": {why}")
            };
            info!(
                self.options.log,
                "session#{id}: vpn: Denied {proto} flow to {dst} for {who} ({label}){why}"
            );
        };
        if let (Some(offers), Some(grant), Some(identity)) =
            (&self.options.vpn_offers, &grant, &self.identity)
        {
            let origin = HubOrigin {
                via: identity.name.clone(),
                address: grant.addresses.map(|a| match dst.ip() {
                    IpAddr::V4(_) => IpAddr::V4(a.v4),
                    IpAddr::V6(_) => IpAddr::V6(a.v6),
                }),
            };
            match offers.open_hub(grant, &origin, dst, proto).await {
                Ok(flow) => return Ok((admission, VpnTarget::Hub(dst, flow))),
                // Not an offered network: an ordinary flow, below.
                Err(FlowError::NotOffered) => {}
                Err(e) => {
                    let (label, why, refusal) = e.hub_refusal(dst);
                    denied(label, &why);
                    return Err(refusal);
                }
            }
        }
        if let Err(why) = self.vpn_decide(grant.as_ref(), dst, proto) {
            denied("policy", &why);
            return Err(prohibited(&format!("vpn flow to {dst} not allowed")));
        }
        Ok((admission, VpnTarget::Egress(dst)))
    }

    /// The admission of a VPN flow of this session, its ticket taken now.
    fn flow_admission(&self) -> FlowAdmission {
        FlowAdmission {
            flows: self.live_flows.clone(),
            ticket: self.live_flows.ticket(),
            identities: self.options.identities.clone(),
            name: self
                .identity
                .as_ref()
                .map_or_else(String::new, |p| p.name.clone()),
            log: self.options.log.clone(),
            id: self.id,
            who: self.who(),
        }
    }

    /// `vpn-tcp@D` (0007 §2.3, §4, §7): after setup, dial a destination the identity's live
    /// policy allows, and pipe the channel to it.
    async fn open_tcp_flow(
        &mut self,
        channel: Channel<Msg>,
        data: &[u8],
        reply: server::ChannelOpenHandle,
    ) {
        let (admission, dst) = match self.vpn_flow_target(Proto::Tcp, data).await {
            Ok((admission, VpnTarget::Egress(dst))) => (admission, dst),
            Ok((admission, VpnTarget::Hub(dst, flow))) => {
                return self
                    .pipe_hub_flow(channel, reply, Proto::Tcp, dst, flow, admission)
                    .await;
            }
            Err(refusal) => return reply.reject(refusal).await,
        };
        if self
            .dial_and_pipe(
                channel,
                reply,
                &dst.to_string(),
                "vpn",
                Some((Proto::Tcp, dst, admission)),
            )
            .await
        {
            debug!(
                self.options.log,
                "session#{}: vpn: tcp flow to {dst} for {}",
                self.id,
                self.who()
            );
        }
    }

    /// Opens the lane slot of a datagram flow the client opened as `channel` (0018 §7): it
    /// opens before the channel is confirmed, so a lane asked for at once is taken.
    fn open_flow_lanes(&self, channel: &Channel<Msg>) -> tokio::sync::mpsc::Receiver<Lane> {
        match channel.peer_id() {
            Some(number) => self
                .lanes
                .open(chisel_tunnel::flow_lanes::lane_name(number)),
            // Not a channel the client opened: no lane can name it.
            None => tokio::sync::mpsc::channel(1).1,
        }
    }

    /// `vpn-udp@D` (0007 §2.3, §4, §5): after setup, a socket connected to a destination
    /// the identity's live policy allows, carrying the channel's datagrams; at most
    /// `CHISEL_UDP_MAX_CONNS` flows per session.
    async fn open_udp_flow(
        &mut self,
        channel: Channel<Msg>,
        data: &[u8],
        reply: server::ChannelOpenHandle,
    ) {
        let (admission, dst) = match self.vpn_flow_target(Proto::Udp, data).await {
            Ok((admission, VpnTarget::Egress(dst))) => (admission, dst),
            Ok((admission, VpnTarget::Hub(dst, flow))) => {
                return self
                    .pipe_hub_flow(channel, reply, Proto::Udp, dst, flow, admission)
                    .await;
            }
            Err(refusal) => return reply.reject(refusal).await,
        };
        let limits = self.options.udp;
        let flows = self.udp_flows.clone();
        if flows.fetch_add(1, Ordering::SeqCst) >= limits.max_conns {
            flows.fetch_sub(1, Ordering::SeqCst);
            let reason = format!(
                "vpn udp flow limit of {} reached (CHISEL_UDP_MAX_CONNS)",
                limits.max_conns
            );
            return reply
                .reject(ChannelOpenFailure::Other { code: 4, reason })
                .await;
        }
        let dest = dst.to_string();
        let socket = chisel_tunnel::udp::connected(dst).await;
        let socket = match socket {
            Ok(socket) => socket,
            Err(e) => {
                flows.fetch_sub(1, Ordering::SeqCst);
                return reply
                    .reject(chisel_tunnel::tcp::connect_failed(&dest, &e))
                    .await;
            }
        };
        let (id, log) = (self.id, self.options.log.clone());
        debug!(
            log,
            "session#{id}: vpn: udp flow to {dst} for {}",
            self.who()
        );
        let lanes = self.open_flow_lanes(&channel);
        reply.accept().await;
        // The lanes are inside the admission's hold, so a reload that closes the flow closes
        // them too.
        let stream = Laned::new(channel.into_stream(), Framing::U16, lanes);
        let stream = admission.register(Proto::Udp, dst, None, stream).await;
        self.spawn(async move {
            let counts = serve_udp_flow(stream, socket, limits).await;
            flows.fetch_sub(1, Ordering::SeqCst);
            debug!(
                log,
                "session#{id}: vpn: udp flow to {dst} closed (sent {}, received {}, dropped {})",
                counts.sent,
                counts.received,
                counts.dropped
            );
        });
    }

    /// Pipe `channel`, a client's flow, to `flow`, the same flow towards the client that
    /// offers `dst` (0013 §6). Both ends carry the same framing, so the bytes pass as they are.
    async fn pipe_hub_flow(
        &mut self,
        channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        proto: Proto,
        dst: SocketAddr,
        flow: HubFlow,
        admission: FlowAdmission,
    ) {
        let (id, log) = (self.id, self.options.log.clone());
        debug!(
            log,
            "session#{id}: vpn: {proto} flow to {dst} for {} via {}",
            self.who(),
            flow.owner
        );
        reply.accept().await;
        let (conns, traffic) = (self.conns.clone(), self.traffic.clone());
        let mut channel = admission
            .register(proto, dst, Some(&flow.owner), channel.into_stream())
            .await;
        self.spawn(async move {
            let mut flow = flow;
            let report = |l: String| debug!(log, "session#{id}: vpn: {l}");
            counted_pipe(
                &conns,
                &mut channel,
                &mut flow.stream,
                Some(&traffic),
                report,
            )
            .await;
        });
    }

    /// Dial `dest` within the dial timeout and pipe `channel` to it, counted with the
    /// session's connections; whether it was dialled. A failed dial is the open failure Go
    /// sends (`ssh.ConnectionFailed` carrying the dial error, `tunnel_out_ssh.go:69-75`).
    /// `what` labels the log lines: `tun` for `chisel` channels, `vpn` for VPN flows.
    async fn dial_and_pipe(
        &mut self,
        channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        dest: &str,
        what: &'static str,
        mut flow: Option<(Proto, SocketAddr, FlowAdmission)>,
    ) -> bool {
        let (id, log) = (self.id, self.options.log.clone());
        if let Some((proto, dst, admission)) = &mut flow
            && let Err(why) = admission.confirm(*proto, *dst).await
        {
            let why = why.map_or("no vpn policy".into(), |d| d.to_string());
            info!(
                log,
                "session#{id}: vpn: Denied {proto} flow to {dst} for {} (identities reload): {why}",
                admission.who
            );
            reply
                .reject(prohibited(&format!("vpn flow to {dst} not allowed")))
                .await;
            return false;
        }
        let conn = match chisel_tunnel::tcp::connect_within(dest, self.options.dial_timeout).await {
            Ok(conn) => conn,
            Err(e) => {
                debug!(log, "session#{id}: {what}: Failed to dial {dest}: {e}");
                reply
                    .reject(chisel_tunnel::tcp::connect_failed(dest, &e))
                    .await;
                return false;
            }
        };
        reply.accept().await;
        let (conns, traffic) = (self.conns.clone(), self.traffic.clone());
        self.spawn(async move {
            let mut conn = conn;
            let report = |l: String| debug!(log, "session#{id}: {what}: {l}");
            match flow {
                Some((proto, dst, admission)) => {
                    let mut channel = admission
                        .register(proto, dst, None, channel.into_stream())
                        .await;
                    counted_pipe(&conns, &mut channel, &mut conn, Some(&traffic), report).await;
                }
                None => {
                    let mut channel = channel.into_stream();
                    counted_pipe(&conns, &mut channel, &mut conn, Some(&traffic), report).await;
                }
            }
        });
        true
    }
}

/// Whether `payload`, a `config` request, agrees on `identity`: by the same selection as the
/// answer, so the two cannot disagree.
fn negotiates_identity(payload: &[u8], capability: Capability) -> bool {
    Offer::from_config(payload).is_some_and(|offer| {
        Answer::select(&offer, &[capability], None)
            .accept
            .contains_key(identities::CAPABILITY.name)
    })
}

/// Go's `keepAliveLoop`: ping the client, and close the connection on the first failed ping.
async fn keep_alive(
    log: Logger,
    handle: server::Handle,
    id: u32,
    interval: Duration,
    timeout: Duration,
) {
    let ping = || async {
        chisel_core::keepalive::check_pong(
            handle
                .global_request("ping", b"")
                .await
                .map(|(GlobalRequestReply::Success(p) | GlobalRequestReply::Failure(p))| p),
        )
    };
    let why = chisel_core::keepalive::run(interval, timeout, ping).await;
    debug!(log, "session#{id}: tun: ping failed: {why}");
    hang_up(&handle).await;
}

/// Close the connection from the server side, with no reason given.
pub(crate) async fn hang_up(handle: &server::Handle) {
    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, String::new(), "en".into())
        .await;
}

impl ChiselHandler {
    /// An authfile reload may remove the user after it authenticated. Go closes such a session
    /// (`server_handler.go:72-80`); returns whether this one was closed.
    fn close_if_user_removed(&self, session: &mut Session) -> Result<bool, russh::Error> {
        if let Some(held) = self.held() {
            let line = self
                .options
                .identities
                .as_ref()
                .map_or(Some("the identities index is gone".to_owned()), |ids| {
                    held.revoked(ids)
                });
            let Some(line) = line else {
                return Ok(false);
            };
            info!(self.options.log, "session#{}: {line}", self.id);
            session.disconnect(russh::Disconnect::ByApplication, "", "en")?;
            return Ok(true);
        }
        let Some(user) = &self.user else {
            return Ok(false);
        };
        if self.options.users.get(&user.name).is_some() {
            return Ok(false);
        }
        info!(
            self.options.log,
            "session#{}: User {} no longer exists", self.id, user.name
        );
        session.disconnect(russh::Disconnect::ByApplication, "", "en")?;
        Ok(true)
    }
}

impl ChiselHandler {
    /// Go's open door: with no password users any password is taken. It exists only when no
    /// identities file is configured; with one, the door stays shut whatever the index holds
    /// now, so revoking the last identity cannot open the server (decision 0006 §4,
    /// crs-wwxa.20).
    fn password_door_is_open(&self) -> bool {
        self.options.identities.is_none()
    }

    /// Key identities are configured: extension mode with a non-empty identities index.
    fn keys_configured(&self) -> bool {
        self.options
            .identities
            .as_ref()
            .is_some_and(|ids| !ids.is_empty())
    }

    /// A copy of the identity named `name` in the current index.
    fn identity_named(&self, name: &str) -> Option<identities::Identity> {
        self.options.identities.as_ref()?.get(name)
    }

    /// What this connection's client certificate binds to; `None` without one, or without
    /// identities.
    fn bound_peer(&self) -> Option<CertLookup> {
        let (cert, ids) = (self.conn_cert.as_ref()?, self.options.identities.as_ref()?);
        Some(ids.find_cert(cert))
    }

    /// Decision 0006 §11.4: `name` is an identity that signs in by certificate, and this
    /// connection has none, as behind a TLS-terminating proxy or over `ws://`. Said once per
    /// connection; a name that is no such identity says nothing.
    fn note_missing_certificate(&mut self, name: &str) {
        if self.proxy_noted {
            return;
        }
        let binds = self
            .identity_named(name)
            .is_some_and(|i| !i.certs.is_empty());
        if binds {
            self.proxy_noted = true;
            info!(
                self.options.log,
                "identity {name:?} needs a client certificate but this connection has none \
                 (a TLS-terminating proxy?)"
            );
        }
    }

    /// The second factor of a key login (decision 0006 §11.2): an identity that lists
    /// certificates needs the connection's certificate to bind it too, unless `require` is
    /// `any`; when it does bind it, the session records that. The refusal otherwise.
    fn cert_factor(&mut self, user: &str, principal: &Principal) -> Result<(), Auth> {
        let identity = self.identity_named(&principal.name);
        let Some(identity) = identity.filter(|i| !i.certs.is_empty()) else {
            return Ok(());
        };
        let bound = match self.bound_peer() {
            Some(CertLookup::Bound(p)) if p.name == principal.name => Some(p),
            _ => None,
        };
        if bound.is_none() && !identity.require_any {
            if self.conn_cert.is_none() {
                self.note_missing_certificate(&principal.name);
            } else {
                info!(
                    self.options.log,
                    "Login failed for key {} as identity {}: its client certificate does not bind it ({})",
                    principal.fingerprint,
                    principal.name,
                    self.peer
                );
            }
            return Err(self.login_refused(user));
        }
        self.cert_login = bound;
        Ok(())
    }

    /// The live ACL this session is checked against: the password user's, or the identity's
    /// `remotes` looked up by name (decision 0006 §5); `None` when authentication is off.
    /// A vanished identity allows nothing.
    fn acl(&self) -> Option<User> {
        acl_for(&self.options, &self.identity, &self.user)
    }

    /// Wait out the backoff of this source and username before judging an attempt (B-204).
    async fn throttle_wait(&self, user: &str) {
        let Some(throttle) = &self.options.throttle else {
            return;
        };
        let wait = throttle.delay(self.ip, user, tokio::time::Instant::now());
        if !wait.is_zero() {
            info!(
                self.options.log,
                "Login throttled for user {user:?} ({}): waiting {:.1}s",
                self.peer,
                wait.as_secs_f64()
            );
            tokio::time::sleep(wait).await;
        }
    }

    /// A refused login counts against its source and username (B-204).
    fn login_refused(&self, user: &str) -> Auth {
        if let Some(throttle) = &self.options.throttle {
            throttle.failed(self.ip, user, tokio::time::Instant::now());
        }
        self.refusal()
    }

    /// On the admin listener (0015 §2), the refusal of a login by `principal` that holds no
    /// live admin grant, logged and audited; `None` elsewhere, or for an admin. Such a login
    /// could do nothing there but hold a session, so it never gets one.
    fn admin_listener_refuses(&self, principal: &Principal, user: &str) -> Option<Auth> {
        if !self.options.admin_only {
            return None;
        }
        let why = self.admin_grant_of(Some(principal)).err()?;
        info!(
            self.options.log,
            "Login refused for identity {:?} ({}): the admin listener takes admins only: {why}",
            principal.name,
            self.peer
        );
        if let Some(hub) = &self.options.admin {
            hub.refused_login(principal, &self.peer, why);
        }
        Some(self.login_refused(user))
    }

    /// A login that succeeded clears its source and username (B-204).
    fn login_accepted(&self, user: &str) -> Auth {
        if let Some(throttle) = &self.options.throttle {
            throttle.succeeded(self.ip, user);
        }
        Auth::Accept
    }

    /// What a refused attempt lists: `password`, as Go's server rebuilds it from its callbacks on
    /// every failure (russh would otherwise drop a refused method from the set); with a
    /// non-empty identities index, `publickey` too (decision 0006 §4).
    fn refusal(&self) -> Auth {
        Auth::Reject {
            proceed_with_methods: Some(advertised_methods(self.keys_configured())),
            partial_success: false,
        }
    }

    /// This session's identity, the identities it is one of, and a receiver that fires on each
    /// reload from now on; `None` for a session with no identity.
    fn identity_changes(
        &self,
    ) -> Option<(Held, Arc<Identities>, tokio::sync::watch::Receiver<u64>)> {
        let (held, ids) = (self.held()?, self.options.identities.clone()?);
        let mut changed = ids.subscribe();
        changed.mark_unchanged();
        Some((held, ids, changed))
    }

    /// Close the session as soon as a reload takes its key away (decision 0006 §5).
    fn watch_revocation(&mut self, session: &Session) {
        let Some((held, ids, mut changed)) = self.identity_changes() else {
            return;
        };
        let (handle, log, id) = (session.handle(), self.options.log.clone(), self.id);
        self.spawn(async move {
            while changed.changed().await.is_ok() {
                if let Some(line) = held.revoked(&ids) {
                    info!(log, "session#{id}: {line}");
                    hang_up(&handle).await;
                    return;
                }
            }
        });
    }
}

impl ChiselHandler {
    /// Close a certificate session at its certificate's `notAfter` (decision 0006 §11.3.2): the
    /// TLS handshake checked validity only once. The deadline is the certificate's own, so a
    /// trust reload does not move it; a reload that unbinds it first closes it as revoked.
    fn watch_expiry(&mut self, session: &Session) {
        let Some(deadline) = self.deadline() else {
            return;
        };
        let (handle, log, id) = (session.handle(), self.options.log.clone(), self.id);
        self.spawn(async move {
            loop {
                match deadline.check() {
                    Ok(wait) => tokio::time::sleep(wait).await,
                    Err(line) => {
                        info!(log, "session#{id}: {line}");
                        hang_up(&handle).await;
                        return;
                    }
                }
            }
        });
    }
}

impl ChiselHandler {
    /// On every identities reload, close the VPN flows the identity's new policy no longer
    /// allows (crs-wwxa.21); a removed identity has none, and is hung up by `watch_revocation`.
    fn watch_flows(&mut self) {
        let Some((held, ids, mut changed)) = self.identity_changes() else {
            return;
        };
        let principal = held.principal;
        let (flows, log, id, who) = (
            self.live_flows.clone(),
            self.options.log.clone(),
            self.id,
            self.who(),
        );
        self.spawn(async move {
            while changed.changed().await.is_ok() {
                let grant = ids.vpn_grant(&principal.name);
                for closed in flows.close_disallowed(&principal.name, grant.as_ref()) {
                    log_closed(&log, id, &who, &closed);
                }
            }
        });
    }
}

/// What a session signed in with: its identity, and the client certificate when that bound it.
/// A reload can take either away (decision 0006 §5, §11.3).
#[derive(Clone)]
struct Held {
    principal: Principal,
    /// The client certificate the session signed in by, if it did.
    peer: Option<PeerCert>,
}

impl Held {
    /// The log line that closes the session if `ids` no longer grants what it signed in with.
    fn revoked(&self, ids: &Identities) -> Option<String> {
        let name = &self.principal.name;
        if let Some(fingerprint) = self.principal.key()
            && ids.owner(fingerprint).as_deref() != Some(name.as_str())
        {
            return Some(format!(
                "key {fingerprint} for identity {name} was revoked; closing"
            ));
        }
        let peer = self.peer.as_ref()?;
        match ids.find_cert(peer) {
            CertLookup::Bound(p) if p.name == *name => None,
            _ => Some(format!(
                "certificate {} for identity {name} was revoked; closing",
                peer.fingerprint
            )),
        }
    }
}

/// The longest the expiry timer sleeps before it reads the wall clock again: a `notAfter`
/// years away arms no timer that long, and a forward clock step is noticed within it. New opens
/// check the deadline themselves, so this bounds only how long what is already open outlives
/// `notAfter` after such a step; a wake every 10 s is one clock read per certificate session.
const EXPIRY_RECHECK: Duration = Duration::from_secs(10);

impl Held {
    /// The log line that closes the session if its certificate's `notAfter` is `now` or past;
    /// `None` for a session that did not sign in by certificate (decision 0006 §11.3.2).
    fn expired(&self, now: jiff::Timestamp) -> Option<String> {
        let peer = self.peer.as_ref().filter(|p| now >= p.not_after)?;
        Some(format!(
            "certificate {} for identity {} expired at {}; closing",
            peer.fingerprint, self.principal.name, peer.not_after
        ))
    }

    /// How long to wait from `now` before checking [`Held::expired`] again: until `notAfter`,
    /// rounded up to the millisecond, and at most [`EXPIRY_RECHECK`].
    fn until_expiry(&self, now: jiff::Timestamp) -> Duration {
        let left = self.peer.as_ref().map_or(jiff::SignedDuration::MAX, |p| {
            p.not_after.duration_since(now)
        });
        Duration::try_from(left)
            .map_or(Duration::ZERO, |d| d.min(EXPIRY_RECHECK))
            .max(Duration::from_millis(1))
    }
}

/// Why anything is refused a session past its certificate's `notAfter`.
pub(crate) const CERT_EXPIRED: &str = "the client certificate has expired";

/// A certificate session's `notAfter`, read against the session's clock (decision 0006 §11.3.2).
#[derive(Clone)]
pub(crate) struct Deadline {
    held: Held,
    clock: Clock,
}

impl Deadline {
    /// The certificate's `notAfter` is now or past.
    pub(crate) fn passed(&self) -> bool {
        self.held.expired(self.clock.now()).is_some()
    }

    /// How long to wait before checking again, or the log line that closes the session once
    /// `notAfter` is now or past.
    fn check(&self) -> Result<Duration, String> {
        let now = self.clock.now();
        match self.held.expired(now) {
            Some(line) => Err(line),
            None => Ok(self.held.until_expiry(now)),
        }
    }
}

impl ChiselHandler {
    /// The deadline of a session that signed in by certificate; `None` for any other.
    fn deadline(&self) -> Option<Deadline> {
        let held = self.held().filter(|h| h.peer.is_some())?;
        Some(Deadline {
            held,
            clock: self.options.clock.clone(),
        })
    }

    /// The session's opens towards its client, refused past its certificate's `notAfter`.
    fn to_client(&self, handle: server::Handle) -> crate::to_client::ToClient {
        crate::to_client::ToClient::new(handle, self.deadline(), self.options.log.clone(), self.id)
    }

    /// What this session signed in with, if it has an identity.
    fn held(&self) -> Option<Held> {
        Some(Held {
            principal: self.identity.clone()?,
            peer: self.cert_login.as_ref().and(self.conn_cert.clone()),
        })
    }

    /// The certificate this session signed in by is past its `notAfter` (decision 0006
    /// §11.3.2): it may open nothing more, though its timer may not have closed it yet.
    fn cert_expired(&self) -> bool {
        self.deadline().is_some_and(|d| d.passed())
    }
}

impl Handler for ChiselHandler {
    type Error = russh::Error;

    /// Logs the SSH key exchange the session agreed (crs-nuc5): an info line in extension
    /// mode, a debug line in plain mode, and for the initial exchange only.
    async fn kex_done(
        &mut self,
        names: &russh::Names,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.post_quantum_kex = names.kex.as_ref().contains("mlkem");
        if !self.kex_logged {
            self.kex_logged = true;
            let (log, id, kex) = (&self.options.log, self.id, names.kex.as_ref());
            if self.options.extensions.is_some() {
                info!(log, "session#{id}: SSH key exchange: {kex}");
            } else {
                debug!(log, "session#{id}: SSH key exchange: {kex}");
            }
        }
        Ok(())
    }

    /// Go checks for a removed user straight after the SSH handshake, before it waits for `config`.
    /// Then, like Go (`server_handler.go:82`), it logs `Verifying configuration` before any request.
    async fn auth_succeeded(&mut self, session: &mut Session) -> Result<(), Self::Error> {
        // A stored permit if the deadline is not waiting yet.
        self.authenticated.notify_one();
        // Logged in: the slot among the address's unauthenticated connections is free.
        self.pending = None;
        self.watch_revocation(session);
        self.watch_expiry(session);
        self.watch_flows();
        if !self.close_if_user_removed(session)? {
            debug!(
                self.options.log,
                "session#{}: Verifying configuration", self.id
            );
        }
        Ok(())
    }

    /// `none` is the SSH way of asking to be authenticated by what the transport proved
    /// (decision 0006 §11.2): accepted only for a verified client certificate that binds an
    /// identity, under that identity's name or the empty one. Everything else is refused as
    /// ever, which is what Go's client expects of its first attempt.
    async fn auth_none(&mut self, user: &str) -> Result<Auth, Self::Error> {
        let Some(found) = self.bound_peer() else {
            if self.conn_cert.is_none() {
                self.note_missing_certificate(user);
            }
            return Ok(self.refusal());
        };
        let bound = match found {
            CertLookup::Bound(p) if user.is_empty() || user == p.name => p,
            CertLookup::Bound(p) => {
                info!(
                    self.options.log,
                    "Login failed for certificate {} as {user:?}: certificate belongs to {:?} ({})",
                    p.fingerprint,
                    p.name,
                    self.peer
                );
                return Ok(self.login_refused(user));
            }
            CertLookup::Ambiguous(names) => {
                info!(
                    self.options.log,
                    "Login failed for certificate: it matches more than one identity ({}) ({})",
                    names.join(", "),
                    self.peer
                );
                return Ok(self.login_refused(user));
            }
            CertLookup::Unbound => return Ok(self.refusal()),
        };
        let identity = self.identity_named(&bound.name);
        let Some(identity) = identity else {
            return Ok(self.refusal());
        };
        if !identity.keys.is_empty() && !identity.require_any {
            // Both factors: the certificate is the first, the key completes it.
            return Ok(Auth::Reject {
                proceed_with_methods: Some(russh::MethodSet::from(
                    &[russh::MethodKind::PublicKey][..],
                )),
                partial_success: true,
            });
        }
        let principal = Principal::certificate_only(&bound.name);
        if let Some(refused) = self.admin_listener_refuses(&principal, user) {
            return Ok(refused);
        }
        self.identity = Some(principal);
        self.cert_login = Some(bound);
        Ok(self.login_accepted(user))
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.throttle_wait(user).await;
        if self.options.admin_only {
            // Passwords are never admins (0015 §2), so the admin listener takes none.
            info!(
                self.options.log,
                "Login refused for user {user:?} ({}): the admin listener takes keys only",
                self.peer
            );
            return Ok(self.login_refused(user));
        }
        // With `--invites` or `--fleet-tokens` the reserved user is the enrolment check's
        // alone (0015 §14, §16): a secret the token store knows is a fleet join's.
        if user == chisel_core::join::JOIN_USER
            && (self.options.joins.is_some() || self.options.fleet_joins.is_some())
        {
            let invite = |joins: &crate::join::Joins| {
                joins
                    .check(password, &self.peer)
                    .then(|| Joining::Invite(password.to_owned()))
            };
            let joining = match (&self.options.fleet_joins, &self.options.joins) {
                (Some(fleet), joins) => {
                    match fleet.sign_in(password, &self.peer, joins.is_some()) {
                        Some(true) => Some(Joining::Fleet(password.to_owned())),
                        Some(false) => None,
                        None => joins.as_deref().and_then(invite),
                    }
                }
                (None, Some(joins)) => invite(joins),
                (None, None) => None,
            };
            let accepted = joining.is_some();
            self.joining = joining;
            return Ok(if accepted {
                self.login_accepted(user)
            } else {
                self.login_refused(user)
            });
        }
        let users = &self.options.users;
        if users.is_empty() && self.password_door_is_open() {
            return Ok(Auth::Accept);
        }
        match users.authenticate(user, password) {
            Some(found) => {
                self.user = Some(found);
                Ok(self.login_accepted(user))
            }
            None => {
                info!(
                    self.options.log,
                    "Login failed for user {user:?} ({})", self.peer
                );
                Ok(self.login_refused(user))
            }
        }
    }

    /// Only a key in the identities index gets the go-ahead, so unknown keys cost no signature
    /// check; outside extension mode every key is refused, as by Go's password-only server.
    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: russh::server::PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        self.throttle_wait(user).await;
        // A certificate is offered as its key: the reserved user may enrol by one (0015 §14.3),
        // and a joined fleet CA's admin may sign in by one. `auth_openssh_certificate` checks it.
        if user == chisel_core::join::JOIN_USER
            && self
                .options
                .fleet_joins
                .as_ref()
                .is_some_and(|f| f.takes_certificates())
        {
            return Ok(Auth::Accept);
        }
        let Some(ids) = &self.options.identities else {
            return Ok(Auth::reject());
        };
        if ids.find(offer.public_key).is_some() || ids.takes_certificates() {
            return Ok(Auth::Accept);
        }
        info!(
            self.options.log,
            "Login failed for key {} ({})",
            chisel_core::identities::fingerprint(offer.public_key),
            self.peer
        );
        Ok(self.login_refused(user))
    }

    /// The signature is verified: bind the identity, if the key is still known, is ed25519
    /// and the username is empty or the identity's name (decision 0006 §4).
    async fn auth_publickey(
        &mut self,
        user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let found = self
            .options
            .identities
            .as_ref()
            .and_then(|ids| ids.find(key.public_key));
        let Some(principal) = found else {
            return Ok(self.login_refused(user));
        };
        if key.public_key.algorithm() != russh::keys::Algorithm::Ed25519 {
            return Ok(self.login_refused(user));
        }
        if self
            .options
            .identities
            .as_ref()
            .is_some_and(|ids| ids.is_ca_grant(&principal))
        {
            info!(
                self.options.log,
                "Login failed for key {}: a fleet CA signs in only by certificate ({})",
                principal.fingerprint,
                self.peer
            );
            return Ok(self.login_refused(user));
        }
        if !user.is_empty() && user != principal.name {
            info!(
                self.options.log,
                "Login failed for key {} as {user:?}: key belongs to {:?} ({})",
                principal.fingerprint,
                principal.name,
                self.peer
            );
            return Ok(self.login_refused(user));
        }
        if let Err(refusal) = self.cert_factor(user, &principal) {
            return Ok(refusal);
        }
        if let Some(refused) = self.admin_listener_refuses(&principal, user) {
            return Ok(refused);
        }
        self.identity = Some(principal);
        Ok(self.login_accepted(user))
    }

    /// The certificate is its key's (russh checked the signature): the reserved user enrols by
    /// a node's certificate from the fleet CA (decision 0015 §14.3, credential 2), and any other
    /// user is the fleet admin signing in to a joined node by the CA's user certificate (§14.4).
    /// Every refusal's reason goes to the log and the audit, never to the peer.
    async fn auth_openssh_certificate(
        &mut self,
        user: &str,
        certificate: &russh::keys::Certificate,
    ) -> Result<Auth, Self::Error> {
        if user == chisel_core::join::JOIN_USER {
            let join = self
                .options
                .fleet_joins
                .as_ref()
                .and_then(|fleet| fleet.certificate_sign_in(certificate, &self.peer));
            let accepted = join.is_some();
            self.joining = join.map(|j| Joining::Certificate(Box::new(j)));
            return Ok(if accepted {
                self.login_accepted(user)
            } else {
                self.login_refused(user)
            });
        }
        let login = self
            .options
            .identities
            .as_ref()
            .ok_or_else(|| "no identities".to_owned())
            .and_then(|ids| ids.certificate_login(certificate));
        let principal = match login {
            Ok(principal) if user.is_empty() || user == principal.name => principal,
            Ok(principal) => {
                info!(
                    self.options.log,
                    "Login failed for certificate as {user:?}: it signs in as {:?} ({})",
                    principal.name,
                    self.peer
                );
                return Ok(self.login_refused(user));
            }
            Err(why) => {
                let id = chisel_core::fleet::cert::credential_id(certificate);
                info!(
                    self.options.log,
                    "Login failed for certificate {id}: {} ({})",
                    chisel_core::control::safe_text(&why, 256),
                    self.peer
                );
                if let Some(hub) = self.options.admin.as_ref() {
                    hub.certificate_refused(&self.peer.to_string(), &id, &why);
                }
                return Ok(self.login_refused(user));
            }
        };
        info!(
            self.options.log,
            "Login by certificate {} as identity {}",
            chisel_core::fleet::cert::credential_id(certificate),
            principal.name
        );
        self.identity = Some(principal);
        self.identity_until = i64::try_from(certificate.valid_before())
            .ok()
            .and_then(|end| jiff::Timestamp::from_second(end).ok());
        Ok(self.login_accepted(user))
    }

    async fn global_request_unknown(
        &mut self,
        name: &str,
        data: &[u8],
        session: &mut Session,
    ) -> Result<GlobalRequestReply, Self::Error> {
        // Past the certificate's `notAfter` only `ping` is answered (decision 0006 §11.3.2).
        if name != "ping" && self.cert_expired() {
            debug!(
                self.options.log,
                "session#{}: Denied {name:?} request: {CERT_EXPIRED}", self.id
            );
            return Ok(GlobalRequestReply::Failure(Vec::new()));
        }
        if self.phase == Phase::AwaitingConfig {
            self.first_request.store(true, Ordering::Release);
            if self.close_if_user_removed(session)? {
                return Ok(GlobalRequestReply::Failure(Vec::new()));
            }
            let reply = if let Some(joining) = self.joining.clone() {
                self.join(&joining, name, data)
            } else if name == "config" {
                self.handle_config(data, session.handle()).await
            } else {
                self.refuse_config("server: expecting config request".into())
            };
            // An enrolment session is never configured, so it opens nothing.
            let accepted =
                matches!(reply, GlobalRequestReply::Success(_)) && self.joining.is_none();
            self.phase = if accepted {
                Phase::Configured
            } else {
                Phase::Refused
            };
            return Ok(reply);
        }
        if self.phase == Phase::Configured
            && let Some(mappings) = &self.mappings
            && let Some(reply) = mappings.request(name, data).await
        {
            return Ok(reply);
        }
        if self.phase == Phase::Configured
            && self.vpn_wire_name(vpn::SETUP).as_deref() == Some(name)
        {
            return Ok(self.vpn_setup(data).await);
        }
        #[cfg(feature = "ext")]
        if self.phase == Phase::Configured
            && let Some(ext) = &self.ext
            && let Some(reply) = ext.request(name, data).await
        {
            return Ok(reply);
        }
        if self.phase == Phase::Configured && self.vpn_offer_wire_name().as_deref() == Some(name) {
            return Ok(self.vpn_offer(data, session.handle()));
        }
        if self.phase == Phase::Configured && self.quic_wire_name().as_deref() == Some(name) {
            let serves_streams = data == chisel_core::quic::SERVES_STREAMS;
            return Ok(self.quic_endpoint(serves_streams));
        }
        Ok(match (self.phase, name) {
            (Phase::Configured, "ping") => GlobalRequestReply::Success(b"pong".to_vec()),
            _ => GlobalRequestReply::Failure(Vec::new()),
        })
    }

    async fn channel_open_unknown(
        &mut self,
        channel: Channel<Msg>,
        typ: &str,
        data: &[u8],
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.phase != Phase::Configured {
            debug!(
                self.options.log,
                "session#{}: Denied channel before config", self.id
            );
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        // No channel from the certificate's `notAfter` on, even before the timer closes the
        // session (decision 0006 §11.3.2).
        if self.cert_expired() {
            debug!(
                self.options.log,
                "session#{}: Denied {typ:?} channel: {CERT_EXPIRED}", self.id
            );
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        if self.options.admin_only && self.admin_wire_name().as_deref() != Some(typ) {
            debug!(
                self.options.log,
                "session#{}: Denied {typ:?} channel on the admin listener", self.id
            );
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        if let Some(mappings) = &self.mappings
            && mappings.is_conn(typ)
        {
            mappings.open_conn(channel, data, reply).await;
            return Ok(());
        }
        if self.admin_wire_name().as_deref() == Some(typ) {
            self.open_admin(channel, reply).await;
            return Ok(());
        }
        if self.vpn_wire_name(vpn::PACKETS).as_deref() == Some(typ) {
            self.open_packets(channel, reply).await;
            return Ok(());
        }
        if self.vpn_wire_name(vpn::TCP).as_deref() == Some(typ) {
            self.open_tcp_flow(channel, data, reply).await;
            return Ok(());
        }
        if self.vpn_wire_name(vpn::UDP).as_deref() == Some(typ) {
            self.open_udp_flow(channel, data, reply).await;
            return Ok(());
        }
        if self.options.vpn_offers.is_some()
            && self.vpn_wire_name(vpn::DISC).as_deref() == Some(typ)
        {
            self.open_discovery(channel, data, reply).await;
            return Ok(());
        }
        #[cfg(feature = "ext")]
        if let Some(ext) = &self.ext
            && ext.owns(typ)
        {
            // Not one of the session's tasks, which end with it at once: an extension's
            // handler gets its grace period to finish (0016 §5), and no longer.
            if let Some(job) = crate::ext::open(ext, channel, typ, data, reply).await {
                tokio::spawn(job);
            }
            return Ok(());
        }
        if typ != "chisel" {
            reply.reject(ChannelOpenFailure::UnknownChannelType).await;
            return Ok(());
        }
        // The channel's extra data is the raw destination "host:port".
        let dest = String::from_utf8_lossy(data).into_owned();
        let exit = match judge(&self.options, self.id, &self.identity, &self.user, &dest) {
            Ok(exit) => exit,
            Err(text) => {
                reply.reject(prohibited(text)).await;
                return Ok(());
            }
        };
        match exit {
            Exit::Socks { udp: true } => {
                // The exit writes the ready marker before any frame (`socks_udp::READY`).
                let ready = chisel_tunnel::socks_udp::READY.len();
                let lanes = self.open_flow_lanes(&channel);
                reply.accept().await;
                let limits = chisel_tunnel::socks_udp_limits();
                self.spawn(async move {
                    let stream = Laned::new(channel.into_stream(), Framing::U32, lanes)
                        .with_preambles(0, ready);
                    let _ = chisel_tunnel::serve_socks_udp(stream, limits).await;
                });
                return Ok(());
            }
            Exit::Socks { udp: false } => {
                reply.accept().await;
                self.spawn(async move {
                    let _ = chisel_tunnel::serve_socks(channel.into_stream()).await;
                });
                return Ok(());
            }
            Exit::Udp(addr) => {
                // No dial: the target is a datagram endpoint, reached per flow.
                let lanes = self.open_flow_lanes(&channel);
                reply.accept().await;
                let limits = self.options.udp;
                self.spawn(async move {
                    let stream = Laned::new(channel.into_stream(), Framing::Gob, lanes);
                    let _ = chisel_tunnel::udp::handle(stream, &addr, limits).await;
                });
                return Ok(());
            }
            Exit::Dial(dest) => {
                self.dial_and_pipe(channel, reply, &dest, "tun", None).await;
            }
        }
        Ok(())
    }
}

/// What an exit-side request for a destination turned out to be (decision 0008 §5 runs the
/// same procedure for a QUIC stream as for a `chisel` channel).
enum Exit {
    /// The built-in SOCKS5 server; `udp` for an association.
    Socks { udp: bool },
    /// A UDP endpoint, reached per flow (no dial).
    Udp(String),
    /// A TCP destination to dial.
    Dial(String),
}

/// The exit side's decision for `dest`: SOCKS enabled, then the live ACL of the session's user
/// or identity (re-resolved on every request, so authfile reloads reach connected clients,
/// `server_handler.go:167-176`). `Err` is the text the entry side is refused with.
fn judge(
    options: &Options,
    id: u32,
    identity: &Option<Principal>,
    user: &Option<User>,
    dest: &str,
) -> Result<Exit, &'static str> {
    let mut dest = dest.to_owned();
    let socks_udp = dest == chisel_tunnel::SOCKS_UDP_DESTINATION;
    if socks_udp {
        // UDP associations use the same capability and ACL token as TCP SOCKS.
        dest = chisel_tunnel::SOCKS_DESTINATION.to_string();
    }
    let (addr, proto) = l4_proto(&dest);
    let socks = addr == chisel_tunnel::SOCKS_DESTINATION;
    if socks && !options.socks5 {
        debug!(
            options.log,
            "session#{id}: tun: Denied socks request, please enable socks"
        );
        return Err("SOCKS5 is not enabled");
    }
    let allowed = if identity.is_some() {
        channel_allowed(acl_for(options, identity, user).as_ref(), &dest)
    } else {
        user.as_ref().is_none_or(|u| {
            let live = options.users.get(&u.name);
            live.is_some_and(|live| channel_allowed(Some(&live), &dest))
        })
    };
    if !allowed {
        info!(options.log, "Denied connection to {addr} (ACL)");
        return Err("access denied");
    }
    Ok(if socks {
        Exit::Socks { udp: socks_udp }
    } else if proto == "udp" {
        Exit::Udp(addr)
    } else {
        Exit::Dial(dest)
    })
}

/// A session's address ACL: `remotes` of its key identity looked up by name (decision 0006
/// §5; a vanished identity allows nothing), or its password user; `None` without authentication.
fn acl_for(options: &Options, identity: &Option<Principal>, user: &Option<User>) -> Option<User> {
    let Some(principal) = identity else {
        return user.clone();
    };
    let remotes = options
        .identities
        .as_ref()
        .and_then(|ids| ids.get(&principal.name))
        .map(|i| i.remotes)
        .unwrap_or_default();
    Some(User {
        name: principal.name.clone(),
        pass: String::new(),
        addrs: remotes,
    })
}

/// The exit side of one QUIC stream (decision 0008 §5): the same decision as a channel, with
/// the answer going back as the stream's status byte. TCP and SOCKS CONNECT travel as streams;
/// UDP flows and SOCKS UDP associations ride datagrams.
async fn serve_quic_stream(exit: QuicExit, incoming: chisel_tunnel::quic::Incoming) {
    let (options, id) = (&exit.options, exit.id);
    let dest = incoming.dest.clone();
    debug!(options.log, "session#{id}: QUIC stream to {dest}");
    // A stream is not a channel, so it checks the certificate's deadline itself (0006 §11.3.2).
    if exit.deadline.as_ref().is_some_and(Deadline::passed) {
        debug!(
            options.log,
            "session#{id}: Denied QUIC stream to {dest}: {CERT_EXPIRED}"
        );
        return incoming.refuse(CERT_EXPIRED).await;
    }
    if let Some(lane) = incoming.lane_name() {
        let lane = lane.to_owned();
        return serve_lane(exit, incoming, &lane).await;
    }
    match judge(options, id, &exit.identity, &exit.user, &dest) {
        Err(text) => incoming.refuse(text).await,
        Ok(Exit::Udp(addr)) => {
            debug!(options.log, "session#{id}: QUIC flow to {dest}");
            if let Ok(flow) = incoming.accept_flow().await {
                let _ = chisel_tunnel::udp::handle(flow, &addr, options.udp).await;
            }
        }
        Ok(Exit::Socks { udp: true }) => {
            debug!(options.log, "session#{id}: QUIC flow to {dest}");
            if let Ok(flow) = incoming.accept_flow().await {
                let limits = chisel_tunnel::socks_udp_limits();
                let _ = chisel_tunnel::relay_socks_udp(flow, limits).await;
            }
        }
        Ok(Exit::Socks { udp: false }) => {
            if let Ok(stream) = incoming.accept().await {
                let _ = chisel_tunnel::serve_socks(stream).await;
            }
        }
        Ok(Exit::Dial(dest)) => {
            match chisel_tunnel::tcp::connect_within(&dest, options.dial_timeout).await {
                Err(e) => {
                    debug!(options.log, "session#{id}: tun: Failed to dial {dest}: {e}");
                    incoming
                        .refuse(&chisel_tunnel::tcp::dial_error_text(&dest, &e))
                        .await;
                }
                Ok(mut conn) => {
                    let Ok(mut stream) = incoming.accept().await else {
                        return;
                    };
                    let report = |l: String| debug!(options.log, "session#{id}: tun: {l}");
                    counted_pipe(&exit.conns, &mut stream, &mut conn, None, report).await;
                }
            }
        }
    }
}

/// A packet lane a session asks for: the L3 lane, once, for a session that was granted the
/// mode (decision 0019 §2), or the packet channel's datagram lane (0018 §7).
async fn serve_lane(exit: QuicExit, incoming: chisel_tunnel::quic::Incoming, lane: &str) {
    if lane == vpn::PACKETS || chisel_tunnel::flow_lanes::channel_of(lane).is_some() {
        return serve_slot_lane(exit, incoming, lane).await;
    }
    let (options, id) = (&exit.options, exit.id);
    let claim = (lane == l3::LANE).then(|| exit.l3.take()).flatten();
    let (Some(claim), Some(hub), Some(principal), Some(ids)) = (
        claim,
        options.vpn_l3_hub.clone(),
        &exit.identity,
        options.identities.clone(),
    ) else {
        return incoming.refuse("no such lane for this session").await;
    };
    let policy = LivePolicy::new(ids, &principal.name).refusing_offers(options.vpn_offers.clone());
    let Ok(lane) = incoming.accept_lane().await else {
        return;
    };
    let prefix = format!("session#{id}: vpn");
    hub.serve(lane, claim, policy, &options.log, &prefix).await;
}

/// A datagram lane of a channel the session has open (0018 §7): the packet channel's, or a
/// datagram flow's. It goes to the channel's slot, whose policy judges what it carries as it
/// does the channel's; without one, the lane is refused.
async fn serve_slot_lane(exit: QuicExit, incoming: chisel_tunnel::quic::Incoming, lane: &str) {
    let Some(room) = exit.lanes.room(lane).await else {
        return incoming.refuse("no such lane for this session").await;
    };
    let Ok(accepted) = incoming.accept_lane().await else {
        return;
    };
    // The slot's receiver may have gone while the lane was accepted; the lane goes with it.
    if !room.send(accepted).is_closed() {
        let id = exit.id;
        if lane == vpn::PACKETS {
            debug!(
                exit.options.log,
                "session#{id}: vpn: packet channel: QUIC datagram lane added"
            );
        } else {
            debug!(
                exit.options.log,
                "session#{id}: QUIC datagram lane added to {lane}"
            );
        }
    }
}

/// What a session's QUIC streams need to be served as its channels are.
#[derive(Clone)]
struct QuicExit {
    options: Options,
    id: u32,
    /// The session's certificate deadline: its `notAfter` ends its streams too.
    deadline: Option<Deadline>,
    identity: Option<Principal>,
    user: Option<User>,
    conns: Arc<ConnCount>,
    l3: crate::l3::SessionL3,
    /// Where the packet channel and the datagram flows take their lanes (0018 §7).
    lanes: Lanes,
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use chisel_core::extensions::Capability;
    use chisel_core::identities::CertBinding;
    use chisel_core::remote::decode_remote;
    use russh::client;
    use russh::keys::PublicKeyOrCertificate;
    use russh::server::GlobalRequestReply;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// `CHISEL_UDP_MAX_SIZE`, `_MAX_CONNS` and `_DEADLINE` reach the VPN's UDP flows.
    #[test]
    fn options_read_the_udp_limits_from_the_environment() {
        let env = |k: &str| match k {
            "CHISEL_UDP_MAX_SIZE" => Some("1200".to_owned()),
            "CHISEL_UDP_MAX_CONNS" => Some("7".to_owned()),
            "CHISEL_UDP_DEADLINE" => Some("2s".to_owned()),
            _ => None,
        };
        assert_eq!(
            Options::from_env(&env).udp,
            Limits {
                max_size: 1200,
                max_conns: 7,
                deadline: Duration::from_secs(2),
            }
        );
        assert_eq!(Options::from_env(&|_| None).udp, Limits::default());
    }

    /// The server uses the shared SSH preferences in full (Go's cipher order, no compression,
    /// the pinned lists of `chisel_tunnel::ssh`), not russh's defaults.
    #[test]
    fn ssh_uses_the_shared_preferences() {
        let key = chisel_core::keys::PrivateKey::from_seed(b"cipher").host_key();
        let config = ssh_config(&key, false).unwrap();
        assert_eq!(
            format!("{:?}", config.preferred),
            format!("{:?}", chisel_tunnel::ssh::preferred())
        );
    }

    #[test]
    fn open_line_names_user_address_and_remotes() {
        let remotes = [
            decode_remote("127.0.0.1:2000:127.0.0.1:3000").unwrap(),
            decode_remote("R:4000:5000").unwrap(),
        ];
        assert_eq!(
            open_line(None, None, None, "10.0.0.1:5555", &remotes),
            "Open (user=- addr=10.0.0.1:5555 remotes=127.0.0.1:2000:127.0.0.1:3000,R:0.0.0.0:4000:127.0.0.1:5000)"
        );
    }

    /// A certificate session's principal, bound by `binding`.
    fn bound_by(binding: CertBinding) -> CertPrincipal {
        CertPrincipal {
            name: "alice".into(),
            binding,
            fingerprint: "SHA256:c".into(),
        }
    }

    /// Decision 0006 §11.5: a certificate session adds `cert=SHA256:…` after `key=`.
    #[test]
    fn open_line_names_the_key_and_the_certificate() {
        let pinned = bound_by(CertBinding::Fingerprint("SHA256:c".into()));
        let line = |key, cert| open_line(None, key, cert, "a:1", &[]);
        assert_eq!(
            line(Some("SHA256:k"), None),
            "Open (user=- key=SHA256:k addr=a:1 remotes=)"
        );
        assert_eq!(
            line(None, Some(&pinned)),
            "Open (user=- cert=SHA256:c addr=a:1 remotes=)"
        );
        assert_eq!(
            line(Some("SHA256:k"), Some(&pinned)),
            "Open (user=- key=SHA256:k cert=SHA256:c addr=a:1 remotes=)"
        );
    }

    /// T-MTLS-7 (decision 0006 §11.5): a certificate bound by a SAN adds the matched `uri=` or
    /// `dns=` after `cert=`; a pin (fingerprint or SPKI) adds nothing past `cert=`.
    #[test]
    fn open_line_names_the_matched_uri_or_dns_name() {
        let line = |binding| open_line(None, None, Some(&bound_by(binding)), "a:1", &[]);
        assert_eq!(
            line(CertBinding::Uri("spiffe://example.org/sa/alice".into())),
            "Open (user=- cert=SHA256:c uri=spiffe://example.org/sa/alice addr=a:1 remotes=)"
        );
        assert_eq!(
            line(CertBinding::Dns("alice.example.org".into())),
            "Open (user=- cert=SHA256:c dns=alice.example.org addr=a:1 remotes=)"
        );
        assert_eq!(
            line(CertBinding::Spki("SHA256:s".into())),
            "Open (user=- cert=SHA256:c addr=a:1 remotes=)"
        );
    }

    /// The SAN is certificate text: what would drive the terminal or hide text (an escape, a
    /// bidi override, a line separator) is shown as `?`, and a long one is cut.
    #[test]
    fn open_line_makes_the_san_safe() {
        let line = |binding| open_line(None, None, Some(&bound_by(binding)), "a:1", &[]);
        assert_eq!(
            line(CertBinding::Uri(
                "spiffe://e/a\u{1b}[2J\u{202e}b\u{2028}".into()
            )),
            "Open (user=- cert=SHA256:c uri=spiffe://e/a?[2J?b? addr=a:1 remotes=)"
        );
        let long = CertBinding::Dns("a".repeat(500));
        assert!(line(long).contains(&format!(" dns={}… addr=", "a".repeat(199))));
    }

    #[test]
    fn close_line_names_user_address_and_duration() {
        let opened = Opened::new(None, "10.0.0.1:5555", false);
        let line = opened.close_line(None);
        assert!(
            line.starts_with("Close (user=- addr=10.0.0.1:5555 duration="),
            "{line}"
        );
        assert!(line.ends_with(')'), "{line}");
    }

    #[test]
    fn close_line_shows_errors_except_eof() {
        let opened = Opened::new(None, "a:1", false);
        assert!(
            opened
                .close_line(Some(&"boom".into()))
                .ends_with(" (error boom)")
        );
        assert!(
            opened
                .close_line(Some(&"unexpected EOF".into()))
                .ends_with(')')
        );
        assert!(
            !opened
                .close_line(Some(&"unexpected EOF".into()))
                .contains("error")
        );
    }

    /// Go cancels its context on SIGTERM: the server stops, `serve` returns `Ok`, and the
    /// connections it still held are closed rather than left to the process exit.
    /// crs-wwxa.9: a connection that sends no request head, or a slow part of one, is closed
    /// after `CHISEL_HEAD_TIMEOUT`, so idle sockets cannot pile up before any login.
    #[tokio::test]
    async fn a_connection_that_never_sends_its_head_is_closed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let key = chisel_core::keys::PrivateKey::from_seed(b"head-timeout").host_key();
        let options = Options::from_env(&|k| (k == "CHISEL_HEAD_TIMEOUT").then(|| "200ms".into()));
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let client = async {
            let silent = TcpStream::connect(addr).await.unwrap();
            let mut dripping = TcpStream::connect(addr).await.unwrap();
            dripping.write_all(b"GET / HTT").await.unwrap();
            let mut buf = [0u8; 1];
            let closed = |mut conn: TcpStream| async move {
                tokio::time::timeout(Duration::from_secs(3), conn.read(&mut buf))
                    .await
                    .map(|read| read.unwrap_or(0))
            };
            let silent = closed(silent).await;
            let dripping = closed(dripping).await;
            stop.send(()).unwrap();
            (silent, dripping)
        };
        let (_, (silent, dripping)) = tokio::join!(
            serve(listener, &key, options, async {
                let _ = stopped.await;
            }),
            client
        );
        assert_eq!(silent, Ok(0), "a silent connection stayed open");
        assert_eq!(dripping, Ok(0), "a half-sent head stayed open");
    }

    #[tokio::test]
    async fn shutdown_returns_ok_and_closes_open_connections() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let key = chisel_core::keys::PrivateKey::from_seed(b"shutdown").host_key();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let client = async {
            let mut conn = TcpStream::connect(addr).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            stop.send(()).unwrap();
            let mut buf = [0u8; 1];
            tokio::time::timeout(Duration::from_secs(5), conn.read(&mut buf))
                .await
                .expect("connection still open after shutdown")
                .unwrap_or(0)
        };
        let (served, read) = tokio::join!(
            serve(listener, &key, Options::default(), async {
                let _ = stopped.await;
            }),
            client
        );
        assert_eq!(served, Ok(()));
        assert_eq!(read, 0, "expected EOF");
    }

    /// Serves with `CHISEL_SHUTDOWN_GRACE=grace`, holds a plain request open (its body is
    /// incomplete, so Go counts it as active) and fires the shutdown. Returns the open
    /// connection, the shutdown instant and the running `serve` task.
    ///
    /// Run it on a paused clock: the sleep before the shutdown then ends only once every task
    /// is idle, that is once the server has read the request head and waits for the body, so
    /// a loaded machine cannot fire the shutdown before the request is in flight.
    async fn shutdown_with_request_in_flight(
        grace: &'static str,
    ) -> (
        TcpStream,
        tokio::time::Instant,
        tokio::task::JoinHandle<Result<(), String>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let key = chisel_core::keys::PrivateKey::from_seed(b"drain").host_key();
        let options = Options::from_env(&|k| (k == "CHISEL_SHUTDOWN_GRACE").then(|| grace.into()));
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            serve(listener, &key, options, async {
                let _ = stopped.await;
            })
            .await
        });
        let mut conn = TcpStream::connect(addr).await.unwrap();
        conn.write_all(b"POST /health HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nab")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        stop.send(()).unwrap();
        (conn, tokio::time::Instant::now(), server)
    }

    /// Go's `HTTPServer.GoServe` drains in-flight requests for `CHISEL_SHUTDOWN_GRACE`
    /// (share/cnet/http_server.go:63-69), then force-closes what is left.
    #[tokio::test(start_paused = true)]
    async fn shutdown_drains_an_in_flight_request_until_the_grace_ends() {
        let (_conn, stopped_at, server) = shutdown_with_request_in_flight("1500ms").await;
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(!server.is_finished(), "serve returned during the grace");
        let served = tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("serve outlived the grace")
            .unwrap();
        assert_eq!(served, Ok(()));
        assert!(stopped_at.elapsed() >= Duration::from_millis(1400));
    }

    /// The drain ends as soon as the request does, without waiting out the grace.
    #[tokio::test(start_paused = true)]
    async fn shutdown_ends_the_drain_when_the_request_completes() {
        let (mut conn, _, server) = shutdown_with_request_in_flight("60s").await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!server.is_finished(), "serve returned during the grace");
        conn.write_all(b"12345678").await.unwrap();
        let served = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("serve kept draining after the request completed")
            .unwrap();
        assert_eq!(served, Ok(()));
    }

    /// A server that accepts nothing: enough to finish a key exchange.
    struct Bare;

    impl server::Handler for Bare {
        type Error = russh::Error;
    }

    /// Every handshake signs the exchange hash once, through the host key's own signer
    /// (a P-256 key pair prepared once), not russh's per-call ssh-key signing.
    #[tokio::test]
    async fn key_exchange_signs_through_the_host_key_signer() {
        let key = chisel_core::keys::PrivateKey::from_seed(b"signer").host_key();
        let mut config = ssh_config(&key, false).unwrap();
        let signer = config.host_key_signer.take().expect("a host key signer");
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = calls.clone();
        config.host_key_signer = Some(Arc::new(move |k: &russh::keys::PrivateKey, data: &[u8]| {
            counted.fetch_add(1, Ordering::SeqCst);
            signer(k, data)
        }));
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            if let Ok(running) = server::run_stream(Arc::new(config), server_io, Bare).await {
                let _ = running.await;
            }
        });
        let mut handle =
            client::connect_stream(Arc::new(client::Config::default()), client_io, Client)
                .await
                .unwrap();
        let _ = handle.authenticate_none("").await;
        assert_eq!(calls.load(Ordering::SeqCst), 1, "host key signer calls");
    }

    pub(crate) struct Client;

    impl client::Handler for Client {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _: &PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    /// Serve with `options`, which have no users, on a free port and return an authenticated
    /// SSH client that never sent `config`. The server stops when the returned sender is dropped.
    async fn connect_raw(
        options: Options,
    ) -> (client::Handle<Client>, tokio::sync::oneshot::Sender<()>) {
        let (mut handle, stop) = connect_ssh(options).await;
        assert!(authenticate_to_open_server(&mut handle).await);
        (handle, stop)
    }

    /// [`connect_ssh`], authenticating as `user`.
    async fn connect_as(
        options: Options,
        user: &str,
        pass: &str,
    ) -> (client::Handle<Client>, tokio::sync::oneshot::Sender<()>) {
        let (mut handle, stop) = connect_ssh(options).await;
        assert!(
            handle
                .authenticate_password(user, pass)
                .await
                .unwrap()
                .success()
        );
        (handle, stop)
    }

    /// Serve with `options` on a free port and return an SSH client that has finished the key
    /// exchange but not authenticated. The server stops when the returned sender is dropped.
    pub(crate) async fn connect_ssh(
        options: Options,
    ) -> (client::Handle<Client>, tokio::sync::oneshot::Sender<()>) {
        connect_ssh_with(options, Client).await
    }

    /// [`connect_ssh`] with `handler` as the client's handler.
    pub(crate) async fn connect_ssh_with<H: client::Handler + Send + 'static>(
        options: Options,
        handler: H,
    ) -> (client::Handle<H>, tokio::sync::oneshot::Sender<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let key = chisel_core::keys::PrivateKey::from_seed(b"config-first").host_key();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = serve(listener, &key, options, async {
                let _ = stopped.await;
            })
            .await;
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let ws = chisel_tunnel::ws_upgrade(tcp, &addr.to_string(), "/", &[], 0)
            .await
            .unwrap();
        let handle = client::connect_stream(Arc::new(client::Config::default()), ws, handler)
            .await
            .unwrap();
        (handle, stop)
    }

    /// Serve one session over an in-memory pipe and return a client that has upgraded and
    /// finished the key exchange, but not authenticated, with the sender that stops the server.
    /// No sockets: a paused clock then only moves when every task is idle.
    async fn connect_in_memory(
        options: Options,
    ) -> (client::Handle<Client>, tokio::sync::watch::Sender<bool>) {
        connect_in_memory_from(options, None).await
    }

    /// [`connect_in_memory`] from the client address `ip`.
    async fn connect_in_memory_from(
        options: Options,
        ip: Option<std::net::IpAddr>,
    ) -> (client::Handle<Client>, tokio::sync::watch::Sender<bool>) {
        connect_in_memory_origin(options, ip, None, Client).await
    }

    /// [`connect_in_memory`] for a client whose TLS layer verified `peer`, with `handler` as
    /// the client's handler: a certificate session without the TLS (decision 0006 §11.2).
    pub(crate) async fn connect_in_memory_cert<H: client::Handler + Send + 'static>(
        options: Options,
        peer: PeerCert,
        handler: H,
    ) -> (client::Handle<H>, tokio::sync::watch::Sender<bool>) {
        connect_in_memory_origin(options, None, Some(peer), handler).await
    }

    async fn connect_in_memory_origin<H: client::Handler + Send + 'static>(
        options: Options,
        ip: Option<std::net::IpAddr>,
        peer_cert: Option<PeerCert>,
        handler: H,
    ) -> (client::Handle<H>, tokio::sync::watch::Sender<bool>) {
        let key = chisel_core::keys::PrivateKey::from_seed(b"in-memory").host_key();
        let config = Arc::new(ssh_config(&key, false).unwrap());
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let (stop_tx, stop) = tokio::sync::watch::channel(false);
        let origin = Origin {
            id: 1,
            peer: "in-memory".into(),
            ip,
            pending: None,
            stop,
            tls_group: None,
            peer_cert,
        };
        tokio::spawn(async move {
            let _ = session(config, server_io, options, origin).await;
        });
        let ws = chisel_tunnel::ws_upgrade(client_io, "in-memory", "/", &[], 0)
            .await
            .unwrap();
        let handle = client::connect_stream(Arc::new(client::Config::default()), ws, handler)
            .await
            .unwrap();
        (handle, stop_tx)
    }

    /// A certificate the TLS layer verified, with the DNS SAN `dns`, valid for another hour:
    /// a test steps the [`stepped`] clock past it.
    pub(crate) fn hour_long_cert(dns: &str) -> PeerCert {
        PeerCert {
            fingerprint: format!("SHA256:test-{dns}"),
            spki: format!("SHA256:test-spki-{dns}"),
            uris: Vec::new(),
            dns: vec![dns.into()],
            not_after: jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
        }
    }

    /// A clock the test steps forward, and its step in seconds.
    pub(crate) fn stepped() -> (Clock, Arc<AtomicI64>) {
        let step = Arc::new(AtomicI64::new(0));
        (Clock(Some(step.clone())), step)
    }

    /// Two hours: past the hour-long certificates of the tests, and before the expiry timer,
    /// which sleeps at most [`EXPIRY_RECHECK`], wakes.
    pub(crate) const PAST_NOT_AFTER: i64 = 7200;

    /// A client that records the channels the server opens, and takes them.
    struct ChannelLog(tokio::sync::mpsc::UnboundedSender<String>);

    impl client::Handler for ChannelLog {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _: &PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }

        async fn server_channel_open_custom(
            &mut self,
            _channel: russh::Channel<client::Msg>,
            _typ: &str,
            data: &[u8],
            reply: client::ChannelOpenHandle,
            _session: &mut client::Session,
        ) -> Result<(), Self::Error> {
            let _ = self.0.send(String::from_utf8_lossy(data).into_owned());
            reply.accept().await;
            Ok(())
        }
    }

    /// Ask for the session's QUIC endpoint by `request` and attach to it on localhost; the
    /// connection is ready for streams once this returns.
    pub(crate) async fn attach_quic<H: client::Handler>(
        handle: &client::Handle<H>,
        request: &str,
    ) -> chisel_tunnel::quic::Connection {
        attach_quic_saying(handle, request, b"").await
    }

    /// [`attach_quic`], with `body` in the endpoint request (`serves-streams`, say).
    pub(crate) async fn attach_quic_saying<H: client::Handler>(
        handle: &client::Handle<H>,
        request: &str,
        body: &[u8],
    ) -> chisel_tunnel::quic::Connection {
        let endpoint = match handle.global_request(request, body).await.unwrap() {
            GlobalRequestReply::Success(p) => chisel_core::quic::Endpoint::decode(&p).unwrap(),
            other => panic!("{other:?}"),
        };
        let port: u16 = endpoint.addr.trim_start_matches(':').parse().unwrap();
        let conn = chisel_tunnel::quic::connect(
            ([127, 0, 0, 1], port).into(),
            &endpoint.cert_sha256,
            &endpoint.token_bytes().unwrap(),
            false,
        )
        .await
        .unwrap();
        // The server takes the attach in after the client has its answer.
        tokio::time::sleep(Duration::from_millis(500)).await;
        conn
    }

    /// A client that asks for the endpoint but never says it serves streams, as one from
    /// before reverse remotes went over QUIC does, is opened SSH channels: it would never
    /// accept a QUIC stream, and the tunnel would wait for ever.
    #[tokio::test]
    async fn a_client_that_does_not_serve_quic_streams_is_opened_channels() {
        let quic = crate::quic::Quic::start(
            "127.0.0.1:0".parse().unwrap(),
            String::new(),
            false,
            Options::default().log,
        )
        .unwrap();
        let options = Options {
            reverse: true,
            quic: Some(quic),
            extensions: Some(Negotiation {
                capabilities: vec![chisel_core::quic::CAPABILITY],
                domain: Some("chisel.test".into()),
            }),
            ..Options::default()
        };
        let (opened_tx, mut opened) = tokio::sync::mpsc::unbounded_channel();
        let (mut handle, _stop) = connect_ssh_with(options, ChannelLog(opened_tx)).await;
        assert!(authenticate_to_open_server(&mut handle).await);
        let local = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let config = format!(
            r#"{{"Version":"v","Remotes":[{{"LocalHost":"127.0.0.1","LocalPort":"{local}","LocalProto":"tcp","RemoteHost":"127.0.0.1","RemotePort":"9","RemoteProto":"tcp","Reverse":true}}],"ChiselRsExtensions":{{"V":1,"Offer":{{"quic":[1]}}}}}}"#
        );
        let reply = handle
            .global_request("config", config.as_bytes())
            .await
            .unwrap();
        assert!(matches!(reply, GlobalRequestReply::Success(_)), "{reply:?}");
        let _conn = attach_quic(&handle, "quic-endpoint@chisel.test").await;
        let _local = TcpStream::connect(("127.0.0.1", local)).await.unwrap();
        let dest = tokio::time::timeout(Duration::from_secs(5), opened.recv())
            .await
            .expect("a channel, not a QUIC stream");
        assert_eq!(dest.as_deref(), Some("127.0.0.1:9"));
    }

    /// B-204 (T-AUTH-1): failed-login throttling, in extension mode only.
    mod throttling {
        use super::*;
        use crate::throttle::Throttle;

        fn secret() -> String {
            format!("secret-{}", std::process::id())
        }

        /// A password that is not alice's, made at run time like `secret()`.
        fn wrong() -> String {
            format!("not-{}", secret())
        }

        fn alice_only() -> Arc<Users> {
            let users = Arc::new(Users::default());
            users.upsert(User::allow_all("alice", &secret()));
            users
        }

        fn client_ip() -> Option<std::net::IpAddr> {
            Some("192.0.2.7".parse().unwrap())
        }

        /// One login attempt on a connection of its own (the server ends a connection after a
        /// refusal, as Go's does): whether it succeeded and how long it took, on the paused clock.
        async fn login(
            options: &Options,
            ip: Option<std::net::IpAddr>,
            user: &str,
            pass: &str,
        ) -> (bool, Duration) {
            let (mut handle, _stop) = connect_in_memory_from(options.clone(), ip).await;
            tokio::time::advance(Duration::from_micros(500)).await;
            let start = tokio::time::Instant::now();
            let ok = handle
                .authenticate_password(user, pass)
                .await
                .unwrap()
                .success();
            (ok, start.elapsed())
        }

        fn options(throttle: Option<Arc<Throttle>>, log: Logger) -> Options {
            Options {
                users: alice_only(),
                throttle,
                log,
                ..Options::default()
            }
        }

        /// The free failures are refused at once; the attempt after them waits out the backoff.
        #[tokio::test(start_paused = true)]
        async fn failures_delay_the_next_attempt() {
            let options = options(Some(Throttle::new(2, 0)), crate::log::stderr());
            for _ in 0..3 {
                let (ok, took) = login(&options, client_ip(), "alice", &wrong()).await;
                assert!(!ok && took < Duration::from_millis(500), "{took:?}");
            }
            let (ok, took) = login(&options, client_ip(), "alice", &wrong()).await;
            assert!(!ok);
            assert!(
                took >= Duration::from_millis(900),
                "the attempt after the free failures was not delayed: {took:?}"
            );
        }

        /// A success resets the count: failures before it no longer delay.
        #[tokio::test(start_paused = true)]
        async fn a_success_resets_the_backoff() {
            let options = options(Some(Throttle::new(2, 0)), crate::log::stderr());
            for _ in 0..3 {
                login(&options, client_ip(), "alice", &wrong()).await;
            }
            let (ok, took) = login(&options, client_ip(), "alice", &secret()).await;
            assert!(ok && took >= Duration::from_millis(900), "{ok} {took:?}");
            let (ok, took) = login(&options, client_ip(), "alice", &wrong()).await;
            assert!(
                !ok && took < Duration::from_millis(500),
                "count not reset: {took:?}"
            );
        }

        /// Without extension mode there is no throttle: Go's behaviour, no delay however many
        /// failures.
        #[tokio::test(start_paused = true)]
        async fn no_throttle_means_no_delay() {
            let options = options(None, crate::log::stderr());
            for _ in 0..8 {
                let (ok, took) = login(&options, client_ip(), "alice", &wrong()).await;
                assert!(!ok && took < Duration::from_millis(500), "{took:?}");
            }
        }

        /// B-204: an address holding its cap of unauthenticated connections is refused the next,
        /// and a freed slot is usable again. Over real sockets: the slot is taken at accept.
        #[tokio::test]
        async fn the_per_address_cap_refuses_the_next_connection() {
            use tokio::io::AsyncReadExt;
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let key = chisel_core::keys::PrivateKey::from_seed(b"cap").host_key();
            let options = options(Some(Throttle::new(5, 1)), crate::log::stderr());
            let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
            tokio::spawn(async move {
                let _ = serve(listener, &key, options, async {
                    let _ = stopped.await;
                })
                .await;
            });
            let settle = || tokio::time::sleep(Duration::from_millis(150));
            let mut first = TcpStream::connect(addr).await.unwrap();
            settle().await;
            let mut second = TcpStream::connect(addr).await.unwrap();
            let mut buf = [0u8; 16];
            let refused = tokio::time::timeout(Duration::from_secs(5), second.read(&mut buf)).await;
            assert!(
                matches!(refused, Ok(Ok(0))),
                "the second connection was not closed: {refused:?}"
            );
            let held = tokio::time::timeout(Duration::from_millis(300), first.read(&mut buf)).await;
            assert!(held.is_err(), "the first connection was closed: {held:?}");
            drop(first);
            settle().await;
            let mut third = TcpStream::connect(addr).await.unwrap();
            let open = tokio::time::timeout(Duration::from_millis(300), third.read(&mut buf)).await;
            assert!(open.is_err(), "a freed slot was not usable: {open:?}");
            drop(stop);
        }

        /// A source that is throttled is logged.
        #[tokio::test(start_paused = true)]
        async fn a_throttled_source_is_logged() {
            let (log, lines) = captured();
            let options = options(Some(Throttle::new(1, 0)), log);
            for _ in 0..3 {
                login(&options, client_ip(), "alice", &wrong()).await;
            }
            let lines = lines.lock().unwrap().clone();
            assert!(
                lines
                    .iter()
                    .any(|l| l.contains("Login throttled") && l.contains("alice")),
                "{lines:?}"
            );
        }
    }

    /// Authenticates against a server without users, which takes any credentials (as Go's does
    /// with no authfile): these are made up per run, nothing the test depends on.
    async fn authenticate_to_open_server<H: client::Handler>(
        handle: &mut client::Handle<H>,
    ) -> bool {
        let anyone = format!("anyone-{}", std::process::id());
        handle
            .authenticate_password(anyone.clone(), anyone)
            .await
            .is_ok_and(|reply| reply.success())
    }

    /// Waits until the server has closed `handle`, failing if it never does.
    async fn wait_closed(handle: &client::Handle<Client>) {
        for _ in 0..1000 {
            if handle.is_closed() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        panic!("server kept a config-less connection open");
    }

    /// Go starts `CONFIG_TIMEOUT` once `ssh.NewServerConn` returns, that is after the key
    /// exchange and authentication (`server_handler.go:63-92`). A client slow to authenticate
    /// (or a loaded machine) must not eat into it.
    #[tokio::test(start_paused = true)]
    async fn config_timeout_starts_after_authentication() {
        let timeout = Duration::from_secs(10);
        let (mut handle, _stop) = connect_in_memory(Options {
            config_timeout: timeout,
            ..Options::default()
        })
        .await;
        tokio::time::sleep(timeout * 2).await;
        assert!(
            authenticate_to_open_server(&mut handle).await,
            "authentication failed after a slow handshake"
        );
        tokio::time::sleep(timeout - Duration::from_millis(1)).await;
        assert!(!handle.is_closed(), "closed before the config timeout");
        tokio::time::sleep(Duration::from_millis(2)).await;
        wait_closed(&handle).await;
    }

    /// `server_handler.go:86-95`: no first request within `CONFIG_TIMEOUT` closes the connection,
    /// and not before. On a paused clock over an in-memory pipe, so machine load cannot move it.
    #[tokio::test(start_paused = true)]
    async fn connection_without_config_is_closed_after_the_config_timeout() {
        let timeout = Duration::from_millis(300);
        let (mut handle, _stop) = connect_in_memory(Options {
            config_timeout: timeout,
            ..Options::default()
        })
        .await;
        assert!(authenticate_to_open_server(&mut handle).await);
        tokio::time::sleep(timeout - Duration::from_millis(1)).await;
        assert!(!handle.is_closed(), "closed before the config timeout");
        tokio::time::sleep(Duration::from_millis(2)).await;
        wait_closed(&handle).await;
    }

    /// Go's client always opens authentication with the `none` method, to learn which methods
    /// the server takes (x/crypto `ssh/client_auth.go:72`), then sends the password. Go's server
    /// refuses `none` at once (x/crypto `ssh/server.go` never waits on a failed attempt), so any
    /// wait is a stall on every Go client's connect: 10 ms of rejection time (crs-el3), then the
    /// up to 1 ms tokio's timer took to fire even a zero wait, since it rounds a deadline up to
    /// its next millisecond tick (crs-byw4, russh CHISEL PATCH 16). On a paused clock any timer
    /// wait shows as elapsed time; the clock starts on a tick boundary, so it is moved off it
    /// first, as a real clock nearly always is.
    #[tokio::test(start_paused = true)]
    async fn go_clients_opening_none_attempt_is_refused_without_delay() {
        let (mut handle, _stop) = connect_in_memory(Options::default()).await;
        tokio::time::advance(Duration::from_micros(500)).await;
        let start = tokio::time::Instant::now();
        let none = handle.authenticate_none("chisel").await.unwrap();
        assert!(!none.success(), "the server took `none`");
        assert!(authenticate_to_open_server(&mut handle).await);
        assert_eq!(
            start.elapsed(),
            Duration::ZERO,
            "authentication waited on a timer"
        );
    }

    /// `server_handler.go:99-102`: the first request must be `config`.
    #[tokio::test]
    async fn first_request_other_than_config_is_refused() {
        let (handle, _stop) = connect_raw(Options::default()).await;
        let reply = handle.global_request("ping", b"").await.unwrap();
        assert_eq!(
            reply,
            GlobalRequestReply::Failure(b"server: expecting config request".to_vec())
        );
    }

    /// The off path of decision 0005 §5: a Go client's `config` (Go's exact bytes, from
    /// `fixtures/config.json`) gets a success reply with no payload. A payload would break a Go
    /// client, which reads any as an error (`client/client_connect.go:135-137`).
    #[tokio::test]
    async fn go_config_gets_a_success_reply_without_payload() {
        let (handle, _stop) = connect_raw(Options::default()).await;
        let reply = handle
            .global_request("config", br#"{"Version":"v","Remotes":null}"#)
            .await
            .unwrap();
        assert_eq!(reply, GlobalRequestReply::Success(Vec::new()));
    }

    /// Go's `Server.Close` and `Shutdown` leave hijacked connections to their handlers, which
    /// go on and log `Close (user=... addr=... duration=...)` when the session really ends
    /// (`server_handler.go:175-196`). A session that outlives the server's stop still logs it.
    #[tokio::test(start_paused = true)]
    async fn a_session_that_outlives_the_server_logs_its_close_line() {
        let (log, lines) = captured();
        let (mut handle, stop) = connect_in_memory(Options {
            log,
            ..Options::default()
        })
        .await;
        assert!(authenticate_to_open_server(&mut handle).await);
        handle
            .global_request("config", br#"{"Version":"v","Remotes":null}"#)
            .await
            .unwrap();
        let has = |what: &str| lines.lock().unwrap().iter().any(|l| l.contains(what));
        assert!(has("Open (user="), "no Open line: {:?}", lines.lock());

        stop.send(true).unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(!has("Close (user="), "Close logged while the session lives");
        // The hijacked request's own line (Go's request log) waits for the handler too.
        assert!(!has("GET / 200"), "request logged while the session lives");
        handle
            .disconnect(russh::Disconnect::ByApplication, "", "en")
            .await
            .unwrap();
        for _ in 0..100 {
            if has("Close (user=") && has("GET / 200") {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!(
            "no Close and request line after the session ended: {:?}",
            lines.lock()
        );
    }

    /// Stand-in capabilities until extensions exist: `auth` needs no wire names, `tun` does.
    const AUTH: Capability = Capability {
        name: "auth",
        versions: &[1, 2],
        wire_names: false,
    };
    const TUN: Capability = Capability {
        name: "tun",
        versions: &[1],
        wire_names: true,
    };
    const OFFER: &[u8] = br#"{"Version":"v","Remotes":null,"ChiselRsExtensions":{"V":1,"Offer":{"auth":[1,2,3],"tun":[1]}}}"#;

    /// A verbose logger whose lines are collected.
    pub(crate) fn captured() -> (Logger, Arc<Mutex<Vec<String>>>) {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = lines.clone();
        let log = Logger::new(
            "server",
            true,
            Some(chisel_core::log::LogSink::new(move |r| {
                sink.lock().unwrap().push(r.line());
            })),
        );
        (log, lines)
    }

    /// Send `payload` as `config` to a server with `extensions`; the reply and the log lines.
    async fn config_reply(
        extensions: Option<Negotiation>,
        payload: &[u8],
    ) -> (GlobalRequestReply, Vec<String>) {
        let (log, lines) = captured();
        let (handle, _stop) = connect_raw(Options {
            extensions,
            log,
            ..Options::default()
        })
        .await;
        let reply = handle.global_request("config", payload).await.unwrap();
        let lines = lines.lock().unwrap().clone();
        (reply, lines)
    }

    fn extended(domain: Option<&str>) -> Option<Negotiation> {
        Some(Negotiation {
            capabilities: vec![AUTH, TUN],
            domain: domain.map(str::to_owned),
        })
    }

    /// Decision 0005 §2: a chisel-rs server without `--extended` ignores an offer, like Go.
    #[tokio::test]
    async fn a_plain_server_ignores_an_offer() {
        let (reply, lines) = config_reply(None, OFFER).await;
        assert_eq!(reply, GlobalRequestReply::Success(Vec::new()));
        assert!(!lines.iter().any(|l| l.contains("xtensions")), "{lines:?}");
    }

    /// §2: an extended server answers only an offer, so a plain (Go) client gets no payload.
    #[tokio::test]
    async fn an_extended_server_answers_a_plain_client_with_no_payload() {
        let go = br#"{"Version":"v","Remotes":null}"#;
        let (reply, lines) = config_reply(extended(Some("jlcodesource.github.io")), go).await;
        assert_eq!(reply, GlobalRequestReply::Success(Vec::new()));
        assert!(
            lines
                .iter()
                .any(|l| l.ends_with(": compatible mode (client did not offer extensions)")),
            "{lines:?}"
        );
    }

    /// §2, §4: an extended server answers an offer with its selection and its domain.
    #[tokio::test]
    async fn an_extended_server_answers_an_offer() {
        let (reply, lines) = config_reply(extended(Some("jlcodesource.github.io")), OFFER).await;
        assert_eq!(
            reply,
            GlobalRequestReply::Success(
                br#"{"ChiselRsExtensions":{"V":1,"Accept":{"auth":2,"tun":1},"Domain":"jlcodesource.github.io"}}"#.to_vec()
            )
        );
        assert!(
            lines
                .iter()
                .any(|l| l.ends_with(": extensions auth/2, tun/1")),
            "{lines:?}"
        );
    }

    /// §4: without a domain the server accepts no extension with wire names, and sends none.
    #[tokio::test]
    async fn an_extended_server_without_a_domain_accepts_no_wire_names() {
        let (reply, _) = config_reply(extended(None), OFFER).await;
        assert_eq!(
            reply,
            GlobalRequestReply::Success(
                br#"{"ChiselRsExtensions":{"V":1,"Accept":{"auth":2}}}"#.to_vec()
            )
        );
    }

    /// §3: an offer with nothing in common is answered (so the client knows the server is
    /// extended) and logged at debug only.
    #[tokio::test]
    async fn an_offer_with_nothing_in_common_gets_an_empty_accept() {
        let offer =
            br#"{"Version":"v","Remotes":null,"ChiselRsExtensions":{"V":1,"Offer":{"vpn":[1]}}}"#;
        let (reply, lines) = config_reply(extended(None), offer).await;
        assert_eq!(
            reply,
            GlobalRequestReply::Success(br#"{"ChiselRsExtensions":{"V":1,"Accept":{}}}"#.to_vec())
        );
        assert!(
            lines
                .iter()
                .any(|l| l.ends_with(": compatible mode (no extensions agreed)")),
            "{lines:?}"
        );
    }

    /// Go only serves channels once the config request was accepted (`server_handler.go:150+`).
    #[tokio::test]
    async fn channel_before_config_is_rejected() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest = target.local_addr().unwrap().to_string();
        let (handle, _stop) = connect_raw(Options::default()).await;
        let opened = handle.channel_open_custom("chisel", dest.as_bytes()).await;
        assert!(opened.is_err(), "channel accepted before config");
    }

    /// An authfile with users `gone` and `kept` (password `pw`), loaded; its path is unique to `tag`.
    fn authfile_with_two_users(tag: &str) -> (std::path::PathBuf, Arc<Users>) {
        let path = std::env::temp_dir().join(format!("chisel-{tag}-{}.json", std::process::id()));
        std::fs::write(&path, r#"{"gone:pw": ["*"], "kept:pw": ["*"]}"#).unwrap();
        let users = Arc::new(Users::load(Vec::new(), path.to_str(), crate::log::stderr()).unwrap());
        (path, users)
    }

    /// `server_handler.go:72-80`: a user removed by an authfile reload after authenticating
    /// but before the handshake completes gets the connection closed, not a config reply.
    #[tokio::test]
    async fn user_removed_after_authentication_closes_the_session() {
        let (path, users) = authfile_with_two_users("gone");
        let options = Options {
            users: users.clone(),
            ..Options::default()
        };
        let (handle, _stop) = connect_as(options, "gone", "pw").await;
        std::fs::write(&path, r#"{"kept:pw": ["*"]}"#).unwrap();
        users.reload().unwrap();
        std::fs::remove_file(&path).unwrap();
        let reply = handle.global_request("config", b"").await;
        assert!(reply.is_err(), "removed user got a reply: {reply:?}");
    }

    /// `server_handler.go:72-80`: Go checks for a removed user straight after the SSH
    /// handshake, before it waits for `config`, and closes at once. A client that never sends
    /// `config` must not be left waiting for `CONFIG_TIMEOUT`.
    #[tokio::test]
    async fn user_removed_during_the_handshake_is_closed_without_waiting_for_config() {
        let (path, users) = authfile_with_two_users("race");
        std::fs::write(&path, r#"{"kept:pw": ["*"]}"#).unwrap();
        users
            .reload_after_authenticate
            .store(true, Ordering::SeqCst);
        let options = Options {
            users,
            config_timeout: Duration::from_secs(30),
            ..Options::default()
        };
        let (handle, _stop) = connect_as(options, "gone", "pw").await;
        std::fs::remove_file(&path).unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while !handle.is_closed() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("removed user kept its connection until the config timeout");
    }

    mod identity {
        //! Decision 0006 §4/§5: key identities in extension mode.

        use super::*;
        use crate::handshake::tests::payload;
        use crate::identities::Identities;
        use crate::identities::test_keys::*;
        use crate::identities::tests::File;
        use russh::MethodKind;
        use russh::keys::PrivateKeyWithHashAlg;

        /// An identities file with `alice` (allowed `localhost:3000` only) and `ci` (allowed
        /// everything), loaded; the file is unique to `tag` and removed on drop.
        fn identities(tag: &str) -> (File, Arc<Identities>) {
            let file = File::new(
                &format!("session-{tag}"),
                &serde_json::json!({
                    "alice": {"keys": [alice().line], "remotes": ["^localhost:3000$"]},
                    "ci": {"keys": [ci().line], "remotes": ["*"]},
                }),
            );
            let ids = file.load();
            (file, ids)
        }

        fn write_identities(file: &File, json: &serde_json::Value) {
            file.rewrite(&json.to_string());
        }

        /// A Go `config` for `remotes` that also offers `identity`, as a key client's does
        /// (decision 0006 §4).
        fn config(remotes: &[&str]) -> Vec<u8> {
            let mut config: serde_json::Value = serde_json::from_slice(&payload(remotes)).unwrap();
            config["ChiselRsExtensions"] = serde_json::json!({"V": 1, "Offer": {"identity": [1]}});
            serde_json::to_vec(&config).unwrap()
        }

        fn extended(ids: &Arc<Identities>) -> Options {
            Options {
                identities: Some(ids.clone()),
                extensions: Some(Negotiation {
                    capabilities: vec![chisel_core::identities::CAPABILITY],
                    domain: None,
                }),
                ..Options::default()
            }
        }

        /// A Go `config` with no remotes, offering `offer` (`{"identity":[1]}` and so on).
        pub(super) fn offering(offer: &str) -> Vec<u8> {
            format!(
                r#"{{"Version":"v","Remotes":null,"ChiselRsExtensions":{{"V":1,"Offer":{offer}}}}}"#
            )
            .into_bytes()
        }

        /// The `ChiselRsExtensions` object of a success reply.
        pub(super) fn answer(reply: GlobalRequestReply) -> serde_json::Value {
            match reply {
                GlobalRequestReply::Success(payload) => {
                    let mut v: serde_json::Value = serde_json::from_slice(&payload).unwrap();
                    v["ChiselRsExtensions"].take()
                }
                other => panic!("config refused: {other:?}"),
            }
        }

        /// §6: a key session that offers `identity` gets it, with the bound name and key.
        #[tokio::test]
        async fn a_key_session_is_told_its_identity() {
            let (_file, ids) = identities("answer");
            let (mut handle, _stop) = connect_ssh(extended(&ids)).await;
            assert!(with_key(&mut handle, "", alice()).await.success());
            let reply = handle
                .global_request("config", &offering(r#"{"identity":[1]}"#))
                .await
                .unwrap();
            assert_eq!(
                answer(reply),
                serde_json::json!({
                    "V": 1,
                    "Accept": {"identity": 1},
                    "Data": {"identity": {"Name": "alice", "Key": alice().fingerprint}},
                })
            );
        }

        /// §6: a password session may offer `identity` (a client that fell back); the answer
        /// leaves it out.
        #[tokio::test]
        async fn a_password_session_offering_identity_is_not_given_it() {
            let (_file, ids) = identities("password-offer");
            let users = Arc::new(Users::default());
            let pass = password();
            users.upsert(User::allow_all("bob", &pass));
            let options = Options {
                users,
                ..extended(&ids)
            };
            let (mut handle, _stop) = connect_ssh(options).await;
            assert!(
                handle
                    .authenticate_password("bob", pass)
                    .await
                    .unwrap()
                    .success()
            );
            let reply = handle
                .global_request("config", &offering(r#"{"identity":[1]}"#))
                .await
                .unwrap();
            assert_eq!(answer(reply), serde_json::json!({"V": 1, "Accept": {}}));
        }

        /// §4: a session authenticated by key must negotiate `identity` in its `config`;
        /// otherwise the config is refused and the session closed.
        #[tokio::test]
        async fn a_key_session_that_does_not_negotiate_identity_is_refused_and_closed() {
            let (_file, ids) = identities("consistency");
            let go = br#"{"Version":"v","Remotes":null}"#.to_vec();
            for payload in [
                go,
                offering(r#"{"vpn":[1]}"#),
                offering(r#"{"identity":[9]}"#),
            ] {
                let (mut handle, _stop) = connect_ssh(extended(&ids)).await;
                assert!(with_key(&mut handle, "", alice()).await.success());
                let reply = handle.global_request("config", &payload).await.unwrap();
                assert_eq!(
                    reply,
                    GlobalRequestReply::Failure(b"identity extension not negotiated".to_vec()),
                    "{}",
                    String::from_utf8_lossy(&payload)
                );
                wait_closed(&handle).await;
            }
        }

        pub(super) async fn with_key<H: client::Handler>(
            handle: &mut client::Handle<H>,
            user: &str,
            key: &TestKey,
        ) -> russh::client::AuthResult {
            handle
                .authenticate_publickey(user, PrivateKeyWithHashAlg::new(key.private.clone(), None))
                .await
                .unwrap()
        }

        fn methods(result: &russh::client::AuthResult) -> Vec<MethodKind> {
            match result {
                russh::client::AuthResult::Success => panic!("authenticated"),
                russh::client::AuthResult::Failure {
                    remaining_methods, ..
                } => remaining_methods.iter().copied().collect(),
            }
        }

        /// Golden: without `--extended`/`--identities` the server lists `password` alone after
        /// `none`, after a refused key and after a refused password, as Go's
        /// PasswordCallback-only server does.
        #[tokio::test]
        async fn plain_mode_advertises_password_only_and_refuses_keys() {
            let users = Arc::new(Users::default());
            users.upsert(User::allow_all("alice", &password()));
            let options = Options {
                users,
                ..Options::default()
            };
            let (mut handle, _stop) = connect_ssh(options).await;
            let none = handle.authenticate_none("alice").await.unwrap();
            assert_eq!(methods(&none), [MethodKind::Password]);
            let key = with_key(&mut handle, "alice", alice()).await;
            assert_eq!(methods(&key), [MethodKind::Password]);
            let wrong = handle
                .authenticate_password("alice", password())
                .await
                .unwrap();
            // Go builds the failure's method list from its callbacks every time
            // (x/crypto server.go: `failureMsg.Methods`), so `password` is listed again.
            assert_eq!(methods(&wrong), [MethodKind::Password]);
        }

        /// Golden: extension mode with an empty identities index still lists `password` alone.
        #[tokio::test]
        async fn an_empty_index_advertises_password_only() {
            let (file, ids) = identities("empty");
            write_identities(&file, &serde_json::json!({}));
            ids.reload().unwrap();
            let (mut handle, _stop) = connect_ssh(extended(&ids)).await;
            let none = handle.authenticate_none("").await.unwrap();
            assert_eq!(methods(&none), [MethodKind::Password]);
            let key = with_key(&mut handle, "", alice()).await;
            assert_eq!(methods(&key), [MethodKind::Password]);
        }

        #[tokio::test]
        async fn a_non_empty_index_advertises_publickey_too() {
            let (_file, ids) = identities("advertise");
            let (mut handle, _stop) = connect_ssh(extended(&ids)).await;
            let none = handle.authenticate_none("").await.unwrap();
            let mut got = methods(&none);
            got.sort_by_key(|m| format!("{m:?}"));
            assert_eq!(got, [MethodKind::Password, MethodKind::PublicKey]);
        }

        #[tokio::test]
        async fn a_known_key_authenticates_with_an_empty_or_matching_username() {
            let (_file, ids) = identities("known");
            for user in ["", "alice"] {
                let (mut handle, _stop) = connect_ssh(extended(&ids)).await;
                assert!(
                    with_key(&mut handle, user, alice()).await.success(),
                    "{user:?}"
                );
            }
        }

        /// §4: the key selects the identity; a different username is refused.
        #[tokio::test]
        async fn a_key_presented_under_another_name_is_refused() {
            let (_file, ids) = identities("mismatch");
            let (mut handle, _stop) = connect_ssh(extended(&ids)).await;
            assert!(!with_key(&mut handle, "ci", alice()).await.success());
        }

        #[tokio::test]
        async fn an_unknown_key_is_refused() {
            let (file, ids) = identities("unknown");
            write_identities(&file, &serde_json::json!({"ci": {"keys": [ci().line]}}));
            ids.reload().unwrap();
            let (mut handle, _stop) = connect_ssh(extended(&ids)).await;
            assert!(!with_key(&mut handle, "", alice()).await.success());
        }

        /// §4: with identities but no password users, password auth is closed, not open.
        #[tokio::test]
        async fn a_key_only_server_refuses_every_password() {
            let (_file, ids) = identities("closed");
            let (mut handle, _stop) = connect_ssh(extended(&ids)).await;
            assert!(
                !authenticate_to_open_server(&mut handle).await,
                "an empty password index opened the door"
            );
        }

        /// crs-wwxa.20 (security review crs-wwxa.8): with `--identities` configured the open
        /// door is never taken, so revoking the last identity (the file reloaded as `{}`)
        /// does not let every password in.
        #[tokio::test]
        async fn an_empty_index_does_not_open_the_password_door() {
            let (file, ids) = identities("open");
            write_identities(&file, &serde_json::json!({}));
            ids.reload().unwrap();
            let (mut handle, _stop) = connect_ssh(extended(&ids)).await;
            assert!(
                !authenticate_to_open_server(&mut handle).await,
                "an emptied identities file opened the door"
            );
        }

        /// Go's open door stays only when no identities file is configured at all.
        #[tokio::test]
        async fn no_identities_file_keeps_gos_open_password_door() {
            let (mut handle, _stop) = connect_ssh(Options::default()).await;
            assert!(authenticate_to_open_server(&mut handle).await);
        }

        /// Password users keep working next to key identities.
        #[tokio::test]
        async fn password_users_still_authenticate_beside_identities() {
            let (_file, ids) = identities("mixed");
            let users = Arc::new(Users::default());
            let pass = password();
            users.upsert(User::allow_all("bob", &pass));
            let options = Options {
                users,
                ..extended(&ids)
            };
            let (mut handle, _stop) = connect_ssh(options).await;
            assert!(
                handle
                    .authenticate_password("bob", pass)
                    .await
                    .unwrap()
                    .success()
            );
        }

        /// §2: an identity's `remotes` is its ACL, checked on `config` like a password user's.
        #[tokio::test]
        async fn the_identitys_remotes_gate_the_config() {
            let (_file, ids) = identities("acl");
            let (mut handle, _stop) = connect_ssh(extended(&ids)).await;
            assert!(with_key(&mut handle, "", alice()).await.success());
            let reply = handle
                .global_request("config", &config(&["3001:localhost:3001"]))
                .await
                .unwrap();
            assert_eq!(
                reply,
                GlobalRequestReply::Failure(b"server: access to 'localhost:3001' denied".to_vec())
            );
            let (mut handle, _stop) = connect_ssh(extended(&ids)).await;
            assert!(with_key(&mut handle, "", alice()).await.success());
            let reply = handle
                .global_request("config", &config(&["3000:localhost:3000"]))
                .await
                .unwrap();
            assert!(matches!(reply, GlobalRequestReply::Success(_)), "{reply:?}");
        }

        /// §5: `remotes` is re-resolved by name on every channel, so an ACL change reaches a
        /// connected key session.
        #[tokio::test]
        async fn an_acl_change_applies_to_new_channels() {
            let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let dest = target.local_addr().unwrap().to_string();
            let (file, ids) = identities("channel-acl");
            let (mut handle, _stop) = connect_ssh(extended(&ids)).await;
            assert!(with_key(&mut handle, "", ci()).await.success());
            let reply = handle.global_request("config", &config(&[])).await.unwrap();
            assert!(matches!(reply, GlobalRequestReply::Success(_)), "{reply:?}");
            assert!(
                handle
                    .channel_open_custom("chisel", dest.as_bytes())
                    .await
                    .is_ok()
            );
            write_identities(
                &file,
                &serde_json::json!({"ci": {"keys": [ci().line], "remotes": ["^nowhere$"]}}),
            );
            ids.reload().unwrap();
            let opened = handle.channel_open_custom("chisel", dest.as_bytes()).await;
            assert!(opened.is_err(), "the narrowed ACL let a channel through");
            assert!(!handle.is_closed(), "an ACL change is not a revocation");
        }

        /// §5: a reload that removes a key closes its live sessions at once.
        #[tokio::test]
        async fn revoking_a_key_closes_its_session() {
            let (file, ids) = identities("revoke");
            let (mut handle, _stop) = connect_ssh(extended(&ids)).await;
            assert!(with_key(&mut handle, "", alice()).await.success());
            let reply = handle.global_request("config", &config(&[])).await.unwrap();
            assert!(matches!(reply, GlobalRequestReply::Success(_)), "{reply:?}");
            write_identities(&file, &serde_json::json!({"ci": {"keys": [ci().line]}}));
            ids.reload().unwrap();
            tokio::time::timeout(Duration::from_secs(5), async {
                while !handle.is_closed() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("a revoked key kept its session");
        }

        /// §5: a key moved to another identity is a revocation too.
        #[tokio::test]
        async fn moving_a_key_to_another_identity_closes_its_session() {
            let (file, ids) = identities("move");
            let (mut handle, _stop) = connect_ssh(extended(&ids)).await;
            assert!(with_key(&mut handle, "", alice()).await.success());
            write_identities(
                &file,
                &serde_json::json!({"mallory": {"keys": [alice().line]}}),
            );
            ids.reload().unwrap();
            let reply = handle.global_request("config", &config(&[])).await;
            assert!(reply.is_err(), "a moved key got a config reply: {reply:?}");
        }
    }

    mod cert_login {
        //! Decision 0006 §11.2: a verified, bound client certificate signs in by SSH `none`,
        //! with `identity` v2 and, when keys are listed too, both factors. Every session
        //! here is a real TLS connection to the server, so the certificate is the one the
        //! handshake verified.
        use super::identity::{answer, offering, with_key};
        use super::*;
        use crate::identities::test_keys::*;
        use crate::identities::tests::File;
        use chisel_test_keys::TempFile;
        use rcgen::{
            BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
        };
        use russh::MethodKind;
        use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
        use tokio_rustls::rustls::{ClientConfig, RootCertStore};

        struct Leaf {
            der: CertificateDer<'static>,
            key: KeyPair,
        }

        impl Leaf {
            fn fingerprint(&self) -> String {
                chisel_core::identities::PeerCert::from_der(&self.der)
                    .unwrap()
                    .fingerprint
            }
        }

        /// A CA, the server's certificate, and what a TLS client needs to trust the server.
        struct Rig {
            ca_file: TempFile,
            issuer: Issuer<'static, KeyPair>,
            server_cert: TempFile,
            server_key: TempFile,
            server_der: CertificateDer<'static>,
        }

        impl Rig {
            fn new() -> Rig {
                let key = KeyPair::generate().unwrap();
                let mut p = CertificateParams::new(vec![]).unwrap();
                p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
                let ca_der = p.self_signed(&key).unwrap().der().clone();
                let issuer = Issuer::new(p, key);
                let mut sp = CertificateParams::new(vec!["localhost".into()]).unwrap();
                sp.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
                let skey = KeyPair::generate().unwrap();
                let server_der = sp.self_signed(&skey).unwrap().der().clone();
                Rig {
                    ca_file: TempFile::new("cl-ca.pem", &chisel_test_keys::cert_pem(&ca_der)),
                    issuer,
                    server_cert: TempFile::new(
                        "cl-server.pem",
                        &chisel_test_keys::cert_pem(&server_der),
                    ),
                    server_key: TempFile::new("cl-server-key.pem", &skey.serialize_pem()),
                    server_der,
                }
            }

            /// A client certificate from the CA, with this DNS SAN.
            fn leaf(&self, dns: &str) -> Leaf {
                self.leaf_until(dns, CertificateParams::default().not_after)
            }

            /// A client certificate from the CA, with this DNS SAN, valid until `not_after`.
            fn leaf_until(&self, dns: &str, not_after: time::OffsetDateTime) -> Leaf {
                let mut p = CertificateParams::new(vec![dns.into()]).unwrap();
                p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
                p.not_before = time::OffsetDateTime::now_utc() - time::Duration::hours(1);
                p.not_after = not_after;
                let key = KeyPair::generate().unwrap();
                let der = p.signed_by(&key, &self.issuer).unwrap().der().clone();
                Leaf { der, key }
            }

            /// `base` with TLS on, trusting the CA, and `identity` offered.
            fn options(&self, ids: &Arc<Identities>) -> Options {
                let tls = crate::live_tls::LiveTls::load(
                    self.server_key.path(),
                    self.server_cert.path(),
                    crate::handle::Trust::Ca(self.ca_file.path().to_owned()),
                    false,
                    &Options::default().log,
                )
                .unwrap();
                Options {
                    identities: Some(ids.clone()),
                    extensions: Some(Negotiation {
                        capabilities: vec![chisel_core::identities::CAPABILITY],
                        domain: None,
                    }),
                    tls: Some(Tls::Static(Arc::new(tls))),
                    ..Options::default()
                }
            }

            /// An SSH client over TLS presenting `leaf`.
            async fn connect(
                &self,
                options: Options,
                leaf: &Leaf,
            ) -> (client::Handle<Client>, tokio::sync::oneshot::Sender<()>) {
                self.try_connect(options, leaf).await.unwrap()
            }

            /// [`Rig::connect`], or why the TLS, WebSocket or SSH handshake failed.
            async fn try_connect(
                &self,
                options: Options,
                leaf: &Leaf,
            ) -> Result<(client::Handle<Client>, tokio::sync::oneshot::Sender<()>), String>
            {
                let mut roots = RootCertStore::empty();
                roots.add(self.server_der.clone()).unwrap();
                let key = PrivateKeyDer::try_from(leaf.key.serialize_der()).unwrap();
                let config = Arc::new(
                    ClientConfig::builder()
                        .with_root_certificates(roots)
                        .with_client_auth_cert(vec![leaf.der.clone()], key)
                        .unwrap(),
                );
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let host = chisel_core::keys::PrivateKey::from_seed(b"cert-login").host_key();
                let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
                tokio::spawn(async move {
                    let _ = serve(listener, &host, options, async {
                        let _ = stopped.await;
                    })
                    .await;
                });
                let tcp = TcpStream::connect(addr).await.unwrap();
                let ws = chisel_tunnel::ws_upgrade_tls(
                    tcp,
                    &addr.to_string(),
                    ServerName::try_from("localhost").unwrap(),
                    config,
                    "/",
                    &[],
                    0,
                )
                .await
                .map_err(|e| e.to_string())?;
                let handle =
                    client::connect_stream(Arc::new(client::Config::default()), ws, Client)
                        .await
                        .map_err(|e| e.to_string())?;
                Ok((handle, stop))
            }
        }

        fn ids(tag: &str, json: serde_json::Value) -> (File, Arc<Identities>) {
            let file = File::new(&format!("session-cert-{tag}"), &json);
            let ids = file.load();
            (file, ids)
        }

        fn methods(result: &russh::client::AuthResult) -> (Vec<MethodKind>, bool) {
            match result {
                russh::client::AuthResult::Success => panic!("authenticated"),
                russh::client::AuthResult::Failure {
                    remaining_methods,
                    partial_success,
                } => (
                    remaining_methods.iter().copied().collect(),
                    *partial_success,
                ),
            }
        }

        const DNS: &str = "alice.example.org";

        fn cert_only() -> serde_json::Value {
            serde_json::json!({"alice": {"certs": [{"dns": DNS}], "remotes": ["*"]}})
        }

        /// The meaning of a bound certificate: `none` under its identity's name, or the empty
        /// one, signs in; another name does not.
        #[tokio::test]
        async fn a_bound_certificate_signs_in_by_none() {
            let rig = Rig::new();
            let (_f, ids) = ids("none", cert_only());
            let leaf = rig.leaf(DNS);
            for user in ["", "alice"] {
                let (mut handle, _stop) = rig.connect(rig.options(&ids), &leaf).await;
                assert!(
                    handle.authenticate_none(user).await.unwrap().success(),
                    "{user:?}"
                );
            }
            let (mut handle, _stop) = rig.connect(rig.options(&ids), &leaf).await;
            let refused = handle.authenticate_none("bob").await.unwrap();
            assert!(!refused.success());
        }

        /// A valid certificate no identity lists gets the usual refusal and the usual methods.
        #[tokio::test]
        async fn an_unbound_certificate_is_refused_none() {
            let rig = Rig::new();
            let (_f, ids) = ids("unbound", cert_only());
            let (mut handle, _stop) = rig
                .connect(rig.options(&ids), &rig.leaf("mallory.example.org"))
                .await;
            let none = handle.authenticate_none("").await.unwrap();
            let (mut listed, partial) = methods(&none);
            listed.sort_by_key(|m| format!("{m:?}"));
            assert_eq!(
                (listed, partial),
                (vec![MethodKind::Password, MethodKind::PublicKey], false)
            );
        }

        /// A certificate that matches two identities through different attributes binds none.
        #[tokio::test]
        async fn an_ambiguous_certificate_is_refused() {
            let rig = Rig::new();
            let leaf = rig.leaf(DNS);
            let (_f, ids) = ids(
                "ambiguous",
                serde_json::json!({
                    "alice": {"certs": [{"dns": DNS}]},
                    "bob": {"certs": [{"fingerprint": leaf.fingerprint()}]},
                }),
            );
            let (mut handle, _stop) = rig.connect(rig.options(&ids), &leaf).await;
            assert!(!handle.authenticate_none("").await.unwrap().success());
        }

        /// `none` is accepted only for a bound certificate: without TLS, as behind a
        /// terminating proxy, it is refused as before.
        #[tokio::test]
        async fn none_without_a_certificate_is_refused() {
            let (_f, ids) = ids("plain", cert_only());
            let options = Options {
                identities: Some(ids.clone()),
                ..Options::default()
            };
            let (mut handle, _stop) = connect_ssh(options).await;
            assert!(!handle.authenticate_none("alice").await.unwrap().success());
        }

        /// §11.2: the session agrees `identity` v2, whose data names the certificate and, with
        /// no key, no key; a client that offers only v1 is refused, as a key session without it.
        #[tokio::test]
        async fn a_certificate_session_agrees_identity_v2_with_the_cert_fingerprint() {
            let rig = Rig::new();
            let (_f, ids) = ids("v2", cert_only());
            let leaf = rig.leaf(DNS);
            let (mut handle, _stop) = rig.connect(rig.options(&ids), &leaf).await;
            assert!(handle.authenticate_none("").await.unwrap().success());
            let reply = handle
                .global_request("config", &offering(r#"{"identity":[1,2]}"#))
                .await
                .unwrap();
            assert_eq!(
                answer(reply),
                serde_json::json!({
                    "V": 1,
                    "Accept": {"identity": 2},
                    "Data": {"identity": {"Name": "alice", "Cert": leaf.fingerprint()}},
                })
            );
            let (mut v1, _stop) = rig.connect(rig.options(&ids), &leaf).await;
            assert!(v1.authenticate_none("").await.unwrap().success());
            let reply = v1
                .global_request("config", &offering(r#"{"identity":[1]}"#))
                .await
                .unwrap();
            assert_eq!(
                reply,
                GlobalRequestReply::Failure(b"identity extension not negotiated".to_vec())
            );
        }

        fn both() -> serde_json::Value {
            serde_json::json!({
                "alice": {"keys": [alice().line], "certs": [{"dns": DNS}], "remotes": ["*"]},
                "ci": {"keys": [ci().line], "remotes": ["*"]},
            })
        }

        /// §11.2: with keys and certs listed, both are required: `none` is a partial success
        /// that leaves `publickey`, and the key then completes the sign-in.
        #[tokio::test]
        async fn both_factors_are_required_by_default() {
            let rig = Rig::new();
            let (_f, ids) = ids("both", both());
            let leaf = rig.leaf(DNS);
            let (mut handle, _stop) = rig.connect(rig.options(&ids), &leaf).await;
            let none = handle.authenticate_none("").await.unwrap();
            assert_eq!(methods(&none), (vec![MethodKind::PublicKey], true));
            assert!(with_key(&mut handle, "", alice()).await.success());
            // The answer names both.
            let reply = handle
                .global_request("config", &offering(r#"{"identity":[1,2]}"#))
                .await
                .unwrap();
            assert_eq!(
                answer(reply)["Data"]["identity"],
                serde_json::json!({
                    "Name": "alice", "Key": alice().fingerprint, "Cert": leaf.fingerprint()
                })
            );
        }

        /// The key alone is not enough for an identity that needs both, nor is another
        /// identity's key under this certificate.
        #[tokio::test]
        async fn a_key_without_its_certificate_is_refused() {
            let rig = Rig::new();
            let (_f, ids) = ids("keyonly", both());
            // No certificate at all (plain connection).
            let options = Options {
                identities: Some(ids.clone()),
                ..Options::default()
            };
            let (mut handle, _stop) = connect_ssh(options).await;
            assert!(!with_key(&mut handle, "", alice()).await.success());
            // A certificate that binds nothing.
            let (mut handle, _stop) = rig
                .connect(rig.options(&ids), &rig.leaf("mallory.example.org"))
                .await;
            assert!(!with_key(&mut handle, "", alice()).await.success());
            // Alice's certificate with ci's key (ci needs no certificate, so it signs in as ci).
            let (mut handle, _stop) = rig.connect(rig.options(&ids), &rig.leaf(DNS)).await;
            assert!(with_key(&mut handle, "ci", ci()).await.success());
        }

        /// `"require": "any"` is the migration path: the key alone, or the certificate alone.
        #[tokio::test]
        async fn require_any_accepts_either_factor() {
            let rig = Rig::new();
            let mut json = both();
            json["alice"]["require"] = "any".into();
            let (_f, ids) = ids("any", json);
            let (mut handle, _stop) = rig.connect(rig.options(&ids), &rig.leaf(DNS)).await;
            assert!(handle.authenticate_none("").await.unwrap().success());
            let options = Options {
                identities: Some(ids.clone()),
                ..Options::default()
            };
            let (mut handle, _stop) = connect_ssh(options).await;
            assert!(with_key(&mut handle, "", alice()).await.success());
        }

        /// A key-only identity is unchanged by a certificate on the connection.
        #[tokio::test]
        async fn a_key_identity_ignores_the_connections_certificate() {
            let rig = Rig::new();
            let (_f, ids) = ids("keyid", both());
            let (mut handle, _stop) = rig.connect(rig.options(&ids), &rig.leaf("x.example")).await;
            let none = handle.authenticate_none("ci").await.unwrap();
            assert!(!none.success());
            assert!(with_key(&mut handle, "", ci()).await.success());
        }

        const PROXY: &str = "identity \"alice\" needs a client certificate but this connection \
                             has none (a TLS-terminating proxy?)";

        fn plain(ids: &Arc<Identities>, log: Logger) -> Options {
            Options {
                identities: Some(ids.clone()),
                log,
                ..Options::default()
            }
        }

        fn proxy_lines(lines: &Arc<Mutex<Vec<String>>>) -> usize {
            lines
                .lock()
                .unwrap()
                .iter()
                .filter(|l| l.contains(PROXY))
                .count()
        }

        /// §11.4: behind a TLS-terminating proxy there is no certificate to bind, so a cert-bound
        /// identity cannot sign in, and the server says why, once per connection.
        #[tokio::test]
        async fn none_under_a_cert_identitys_name_without_a_certificate_logs_why_once() {
            let (_f, ids) = ids("proxy-none", cert_only());
            let (log, lines) = captured();
            let (mut handle, _stop) = connect_ssh(plain(&ids, log)).await;
            for _ in 0..2 {
                assert!(!handle.authenticate_none("alice").await.unwrap().success());
            }
            assert_eq!(proxy_lines(&lines), 1, "{:?}", lines.lock().unwrap());
        }

        /// The same for a key login of an identity that needs both factors.
        #[tokio::test]
        async fn a_key_of_a_both_factor_identity_without_a_certificate_logs_why() {
            let (_f, ids) = ids("proxy-key", both());
            let (log, lines) = captured();
            let (mut handle, _stop) = connect_ssh(plain(&ids, log)).await;
            assert!(!with_key(&mut handle, "", alice()).await.success());
            assert_eq!(proxy_lines(&lines), 1, "{:?}", lines.lock().unwrap());
        }

        /// Key and password identities still work through the proxy, and say nothing about it.
        #[tokio::test]
        async fn key_identities_and_require_any_work_through_a_proxy_without_the_line() {
            let (_f, keys) = ids("proxy-quiet", both());
            let (log, lines) = captured();
            let (mut handle, _stop) = connect_ssh(plain(&keys, log.clone())).await;
            assert!(with_key(&mut handle, "", ci()).await.success());
            let mut json = both();
            json["alice"]["require"] = "any".into();
            let (_f2, any) = ids("proxy-any", json);
            let (mut handle, _stop) = connect_ssh(plain(&any, log)).await;
            assert!(with_key(&mut handle, "", alice()).await.success());
            assert_eq!(proxy_lines(&lines), 0, "{:?}", lines.lock().unwrap());
        }

        /// A certificate that binds nothing is a different failure: no proxy hint.
        #[tokio::test]
        async fn an_unbound_certificate_does_not_blame_a_proxy() {
            let rig = Rig::new();
            let (_f, ids) = ids("proxy-unbound", cert_only());
            let (log, lines) = captured();
            let options = Options {
                log,
                ..rig.options(&ids)
            };
            let (mut handle, _stop) = rig.connect(options, &rig.leaf("mallory.example.org")).await;
            assert!(!handle.authenticate_none("alice").await.unwrap().success());
            assert_eq!(proxy_lines(&lines), 0, "{:?}", lines.lock().unwrap());
        }

        /// §11.3: unbinding the certificate and reloading closes the live session with the line
        /// §5 defines for keys.
        #[tokio::test]
        async fn removing_the_binding_closes_the_session() {
            let rig = Rig::new();
            let (file, ids) = ids("unbind", cert_only());
            let leaf = rig.leaf(DNS);
            let (log, lines) = captured();
            let options = Options {
                log,
                ..rig.options(&ids)
            };
            let (handle, _stop) = certificate_session(&rig, options, &leaf).await;
            unbind(&file, &ids);
            closed_within(&handle, Duration::from_secs(1)).await;
            let want = format!(
                "certificate {} for identity alice was revoked; closing",
                leaf.fingerprint()
            );
            assert!(
                lines.lock().unwrap().iter().any(|l| l.contains(&want)),
                "{:?}",
                lines.lock().unwrap()
            );
        }

        /// Now plus `secs` seconds, as a certificate states it: whole seconds.
        fn seconds_from_now(secs: i64) -> time::OffsetDateTime {
            (time::OffsetDateTime::now_utc() + time::Duration::seconds(secs))
                .replace_nanosecond(0)
                .unwrap()
        }

        /// Wait up to `limit` for the server to close the connection.
        async fn closed_within(handle: &client::Handle<Client>, limit: Duration) {
            let deadline = tokio::time::Instant::now() + limit;
            while !handle.is_closed() {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the session is still open after {limit:?}"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }

        /// Rewrite the identities file so alice's certificate binds nothing, and reload it.
        fn unbind(file: &File, ids: &Identities) {
            file.rewrite(
                &serde_json::json!({"alice": {"certs": [{"dns": "other.example.org"}]}})
                    .to_string(),
            );
            ids.reload().unwrap();
        }

        /// A certificate session, signed in by `none` and configured with `identity` v2.
        async fn certificate_session(
            rig: &Rig,
            options: Options,
            leaf: &Leaf,
        ) -> (client::Handle<Client>, tokio::sync::oneshot::Sender<()>) {
            let (mut handle, stop) = rig.connect(options, leaf).await;
            assert!(handle.authenticate_none("").await.unwrap().success());
            let reply = handle
                .global_request("config", &offering(r#"{"identity":[2]}"#))
                .await
                .unwrap();
            answer(reply);
            (handle, stop)
        }

        /// §11.3.2: TLS checks validity only at the handshake, so the server closes a
        /// certificate session at its certificate's `notAfter`, not before, with a log line.
        #[tokio::test]
        async fn a_certificate_session_closes_at_not_after() {
            let rig = Rig::new();
            let (_f, ids) = ids("expiry", cert_only());
            let end = seconds_from_now(3);
            let leaf = rig.leaf_until(DNS, end);
            let (log, lines) = captured();
            let options = Options {
                log,
                ..rig.options(&ids)
            };
            let (handle, _stop) = certificate_session(&rig, options, &leaf).await;
            closed_within(&handle, Duration::from_secs(10)).await;
            assert!(
                time::OffsetDateTime::now_utc() >= end,
                "closed before notAfter"
            );
            let at = jiff::Timestamp::from_second(end.unix_timestamp()).unwrap();
            let want = format!(
                "certificate {} for identity alice expired at {at}; closing",
                leaf.fingerprint()
            );
            assert!(
                lines.lock().unwrap().iter().any(|l| l.contains(&want)),
                "{:?}",
                lines.lock().unwrap()
            );
        }

        /// The gate each channel open checks (§11.3.2), so no channel is admitted from
        /// `notAfter` on even before the timer closes the session: a certificate session is
        /// expired from that second, a key session never.
        #[test]
        fn a_certificate_session_expires_at_not_after_and_a_key_session_never() {
            let rig = Rig::new();
            let end = seconds_from_now(3600);
            let leaf = rig.leaf_until(DNS, end);
            let at = jiff::Timestamp::from_second(end.unix_timestamp()).unwrap();
            let principal = Principal::certificate_only("alice");
            let cert = Held {
                principal: principal.clone(),
                peer: Some(chisel_core::identities::PeerCert::from_der(&leaf.der).unwrap()),
            };
            assert_eq!(cert.expired(at - jiff::SignedDuration::from_secs(1)), None);
            let want = format!(
                "certificate {} for identity alice expired at {at}; closing",
                leaf.fingerprint()
            );
            assert_eq!(cert.expired(at), Some(want.clone()));
            assert_eq!(cert.expired(jiff::Timestamp::MAX), Some(want));
            let key = Held {
                principal,
                peer: None,
            };
            assert_eq!(key.expired(jiff::Timestamp::MAX), None);
        }

        /// The timer sleeps until `notAfter` when that is near, and otherwise re-reads the
        /// wall clock every ten seconds: after a forward clock step, what the session already
        /// has open outlives `notAfter` by at most that.
        #[test]
        fn the_expiry_timer_rereads_the_clock_every_ten_seconds() {
            let peer = hour_long_cert(DNS);
            let held = Held {
                principal: Principal {
                    name: "alice".into(),
                    fingerprint: String::new(),
                },
                peer: Some(peer.clone()),
            };
            assert_eq!(
                held.until_expiry(jiff::Timestamp::now()),
                Duration::from_secs(10)
            );
            let near = peer.not_after - jiff::SignedDuration::from_secs(3);
            assert_eq!(held.until_expiry(near), Duration::from_secs(3));
        }

        /// A certificate already past `notAfter` fails the TLS handshake, as it always did:
        /// no session starts to be closed.
        #[tokio::test]
        async fn a_certificate_past_not_after_fails_the_handshake() {
            let rig = Rig::new();
            let (_f, ids) = ids("expired", cert_only());
            let leaf = rig.leaf_until(DNS, seconds_from_now(-60));
            let Err(why) = rig.try_connect(rig.options(&ids), &leaf).await else {
                panic!("the TLS handshake took an expired certificate");
            };
            assert!(why.contains("CertificateExpired"), "{why}");
        }

        /// A session that signed in by key keeps no deadline from the TLS client certificate
        /// it came through (mTLS as the gate only, as Go's): it outlives its `notAfter`.
        #[tokio::test]
        async fn a_key_session_outlives_its_tls_certificate() {
            let rig = Rig::new();
            let (_f, ids) = ids(
                "key-over-tls",
                serde_json::json!({"alice": {"keys": [alice().line], "remotes": ["*"]}}),
            );
            let end = seconds_from_now(2);
            let leaf = rig.leaf_until("mallory.example.org", end);
            let (log, lines) = captured();
            let options = Options {
                log,
                ..rig.options(&ids)
            };
            let (mut handle, _stop) = rig.connect(options, &leaf).await;
            assert!(with_key(&mut handle, "", alice()).await.success());
            let reply = handle
                .global_request("config", &offering(r#"{"identity":[1]}"#))
                .await
                .unwrap();
            answer(reply);
            tokio::time::sleep(Duration::from_secs(3)).await;
            assert!(time::OffsetDateTime::now_utc() > end);
            assert_eq!(
                handle.global_request("ping", b"").await.unwrap(),
                GlobalRequestReply::Success(b"pong".to_vec())
            );
            assert!(
                !lines.lock().unwrap().iter().any(|l| l.contains("expired")),
                "{:?}",
                lines.lock().unwrap()
            );
        }

        /// `"require": "any"` signed in by key over a connection whose certificate binds the
        /// same identity: the certificate is one of its factors, so the deadline holds too.
        #[tokio::test]
        async fn a_require_any_key_login_with_its_certificate_keeps_the_deadline() {
            let rig = Rig::new();
            let mut json = both();
            json["alice"]["require"] = "any".into();
            let (_f, ids) = ids("any-expiry", json);
            let leaf = rig.leaf_until(DNS, seconds_from_now(2));
            let (log, lines) = captured();
            let options = Options {
                log,
                ..rig.options(&ids)
            };
            let (mut handle, _stop) = rig.connect(options, &leaf).await;
            assert!(with_key(&mut handle, "", alice()).await.success());
            let reply = handle
                .global_request("config", &offering(r#"{"identity":[1,2]}"#))
                .await
                .unwrap();
            answer(reply);
            closed_within(&handle, Duration::from_secs(10)).await;
            let want = format!(
                "certificate {} for identity alice expired at",
                leaf.fingerprint()
            );
            assert!(
                lines.lock().unwrap().iter().any(|l| l.contains(&want)),
                "{:?}",
                lines.lock().unwrap()
            );
        }

        /// §11.3.2: a channel open past `notAfter` is refused, though the timer (asleep, as
        /// after a forward clock step) has not closed the session yet.
        #[tokio::test]
        async fn a_channel_after_not_after_is_refused_before_the_timer_fires() {
            let rig = Rig::new();
            let (_f, ids) = ids("channel-expiry", cert_only());
            let leaf = rig.leaf_until(DNS, seconds_from_now(3600));
            let (clock, step) = stepped();
            let (log, lines) = captured();
            let options = Options {
                log,
                clock,
                ..rig.options(&ids)
            };
            let (handle, _stop) = certificate_session(&rig, options, &leaf).await;
            let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let dest = target.local_addr().unwrap().to_string();
            let open = handle.channel_open_custom("chisel", dest.as_bytes()).await;
            assert!(open.is_ok(), "refused before notAfter");
            step.store(PAST_NOT_AFTER, Ordering::Relaxed);
            let open = handle.channel_open_custom("chisel", dest.as_bytes()).await;
            assert!(open.is_err(), "a channel opened past notAfter");
            assert!(!handle.is_closed());
            assert!(
                lines
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|l| l.contains("the client certificate has expired")),
                "{:?}",
                lines.lock().unwrap()
            );
        }

        const QUIC_DOMAIN: &str = "chisel.test";

        /// [`Rig::options`] with a QUIC listener and `quic` offered, on a stepped clock.
        fn quic_options(rig: &Rig, ids: &Arc<Identities>, clock: Clock) -> Options {
            let quic = crate::quic::Quic::start(
                "127.0.0.1:0".parse().unwrap(),
                String::new(),
                false,
                Options::default().log,
            )
            .unwrap();
            Options {
                quic: Some(quic),
                extensions: Some(Negotiation {
                    capabilities: vec![
                        chisel_core::identities::CAPABILITY,
                        chisel_core::quic::CAPABILITY,
                    ],
                    domain: Some(QUIC_DOMAIN.into()),
                }),
                clock,
                ..rig.options(ids)
            }
        }

        /// A certificate session that agreed `quic`.
        async fn quic_session(
            rig: &Rig,
            options: Options,
            leaf: &Leaf,
        ) -> (client::Handle<Client>, tokio::sync::oneshot::Sender<()>) {
            let (mut handle, stop) = rig.connect(options, leaf).await;
            assert!(handle.authenticate_none("").await.unwrap().success());
            let reply = handle
                .global_request("config", &offering(r#"{"identity":[2],"quic":[1]}"#))
                .await
                .unwrap();
            answer(reply);
            (handle, stop)
        }

        fn quic_endpoint_request() -> String {
            format!("{}@{QUIC_DOMAIN}", chisel_core::quic::ENDPOINT)
        }

        /// §11.3.2: past `notAfter` every global request but `ping` is refused, so no QUIC
        /// endpoint (nor mapping, VPN or extension request) is granted before the timer fires.
        #[tokio::test]
        async fn global_requests_after_not_after_are_refused_but_ping() {
            let rig = Rig::new();
            let (_f, ids) = ids("global-expiry", cert_only());
            let leaf = rig.leaf_until(DNS, seconds_from_now(3600));
            let (clock, step) = stepped();
            let (handle, _stop) = quic_session(&rig, quic_options(&rig, &ids, clock), &leaf).await;
            step.store(PAST_NOT_AFTER, Ordering::Relaxed);
            let reply = handle
                .global_request(&quic_endpoint_request(), b"")
                .await
                .unwrap();
            assert!(
                matches!(reply, GlobalRequestReply::Failure(_)),
                "a QUIC endpoint past notAfter: {reply:?}"
            );
            assert_eq!(
                handle.global_request("ping", b"").await.unwrap(),
                GlobalRequestReply::Success(b"pong".to_vec())
            );
        }

        /// §11.3.2: a QUIC stream bypasses the channel gate, so it checks the deadline too.
        #[tokio::test]
        async fn a_quic_stream_after_not_after_is_refused() {
            let rig = Rig::new();
            let (_f, ids) = ids("quic-expiry", cert_only());
            let leaf = rig.leaf_until(DNS, seconds_from_now(3600));
            let (clock, step) = stepped();
            let (handle, _stop) = quic_session(&rig, quic_options(&rig, &ids, clock), &leaf).await;
            let conn = attach_quic(&handle, &quic_endpoint_request()).await;
            let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let dest = target.local_addr().unwrap().to_string();
            assert!(
                chisel_tunnel::quic::open_tunnel(&conn, &dest).await.is_ok(),
                "refused before notAfter"
            );
            step.store(PAST_NOT_AFTER, Ordering::Relaxed);
            match chisel_tunnel::quic::open_tunnel(&conn, &dest).await {
                Err(chisel_tunnel::quic::OpenError::Refused(why)) => {
                    assert!(why.contains("expired"), "{why}")
                }
                other => panic!("a QUIC stream past notAfter: {:?}", other.map(|_| ())),
            }
        }

        /// A reverse remote `R:127.0.0.1:<port>:127.0.0.1:9` offering `identity` `version`,
        /// and the port, free when chosen.
        fn reverse_config(version: u32) -> (Vec<u8>, u16) {
            let local = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let config = format!(
                r#"{{"Version":"v","Remotes":[{{"LocalHost":"127.0.0.1","LocalPort":"{local}","LocalProto":"tcp","RemoteHost":"127.0.0.1","RemotePort":"9","RemoteProto":"tcp","Reverse":true}}],"ChiselRsExtensions":{{"V":1,"Offer":{{"identity":[{version}]}}}}}}"#
            );
            (config.into_bytes(), local)
        }

        /// §11.3.2: past `notAfter` a reverse listener the session holds drops each
        /// connection it accepts and opens no channel to the client, though the timer (asleep,
        /// as after a forward clock step) has not closed the session.
        #[tokio::test]
        async fn a_reverse_listener_opens_nothing_after_not_after() {
            let (_f, ids) = ids("reverse-expiry", cert_only());
            let (clock, step) = stepped();
            let (log, lines) = captured();
            let options = Options {
                identities: Some(ids.clone()),
                extensions: Some(Negotiation {
                    capabilities: vec![chisel_core::identities::CAPABILITY],
                    domain: None,
                }),
                reverse: true,
                log,
                clock,
                ..Options::default()
            };
            let (opened_tx, mut opened) = tokio::sync::mpsc::unbounded_channel();
            let (mut handle, _stop) =
                connect_in_memory_cert(options, hour_long_cert(DNS), ChannelLog(opened_tx)).await;
            assert!(handle.authenticate_none("").await.unwrap().success());
            let (config, local) = reverse_config(2);
            answer(handle.global_request("config", &config).await.unwrap());
            let _before = TcpStream::connect(("127.0.0.1", local)).await.unwrap();
            let dest = tokio::time::timeout(Duration::from_secs(5), opened.recv())
                .await
                .expect("a channel before notAfter");
            assert_eq!(dest.as_deref(), Some("127.0.0.1:9"));
            step.store(PAST_NOT_AFTER, Ordering::Relaxed);
            let mut after = TcpStream::connect(("127.0.0.1", local)).await.unwrap();
            let mut byte = [0u8; 1];
            let read = tokio::time::timeout(Duration::from_secs(5), after.read(&mut byte)).await;
            assert!(
                matches!(read, Ok(Ok(0) | Err(_))),
                "the connection was not dropped: {read:?}"
            );
            assert!(opened.try_recv().is_err(), "a channel opened past notAfter");
            assert!(!handle.is_closed());
            assert!(
                lines
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|l| l.contains("the client certificate has expired")),
                "{:?}",
                lines.lock().unwrap()
            );
        }

        /// A key session has no `notAfter`: however far the clock steps, its reverse listener
        /// still opens a channel for each connection.
        #[tokio::test]
        async fn a_key_sessions_reverse_listener_ignores_the_clock() {
            let (_f, ids) = ids(
                "reverse-key",
                serde_json::json!({"alice": {"keys": [alice().line], "remotes": ["*"]}}),
            );
            let (clock, step) = stepped();
            let options = Options {
                identities: Some(ids.clone()),
                extensions: Some(Negotiation {
                    capabilities: vec![chisel_core::identities::CAPABILITY],
                    domain: None,
                }),
                reverse: true,
                clock,
                ..Options::default()
            };
            let (opened_tx, mut opened) = tokio::sync::mpsc::unbounded_channel();
            let (mut handle, _stop) = connect_ssh_with(options, ChannelLog(opened_tx)).await;
            assert!(with_key(&mut handle, "", alice()).await.success());
            let (config, local) = reverse_config(1);
            answer(handle.global_request("config", &config).await.unwrap());
            step.store(PAST_NOT_AFTER, Ordering::Relaxed);
            let _conn = TcpStream::connect(("127.0.0.1", local)).await.unwrap();
            let dest = tokio::time::timeout(Duration::from_secs(5), opened.recv())
                .await
                .expect("a key session's channel");
            assert_eq!(dest.as_deref(), Some("127.0.0.1:9"));
        }

        /// An extension that keeps the context of the session that agreed it, so a test can
        /// open its `probe-stream` channels to the client.
        #[cfg(feature = "ext")]
        #[derive(Default)]
        struct Probe(Mutex<Option<chisel_core::ext::SessionCtx>>);

        #[cfg(feature = "ext")]
        impl chisel_core::ext::Extension for Probe {
            fn capability(&self) -> chisel_core::ext::Capability {
                chisel_core::ext::Capability::new("probe", &[1]).with_wire_names(["probe-stream"])
            }

            fn init(&self, _: &serde_json::Value) -> Result<(), chisel_core::ext::Error> {
                Ok(())
            }

            fn accept<'a>(
                &'a self,
                ctx: &'a chisel_core::ext::SessionCtx,
                _offered: &'a [u32],
            ) -> chisel_core::ext::BoxFuture<'a, chisel_core::ext::Decision> {
                *self.0.lock().unwrap() = Some(ctx.clone());
                Box::pin(async { chisel_core::ext::Decision::accept(1) })
            }
        }

        /// §11.3.2: past `notAfter` an extension opens no channel to the client, though the
        /// session's timer (asleep, as after a forward clock step) has not closed it.
        #[cfg(feature = "ext")]
        #[tokio::test]
        async fn an_extension_opens_nothing_after_not_after() {
            let probe = Arc::new(Probe::default());
            let enabled: Vec<Arc<dyn chisel_core::ext::Extension>> = vec![probe.clone()];
            let host = chisel_core::ext::Host::new(
                &enabled,
                Duration::from_secs(30),
                8,
                Duration::ZERO,
                Options::default().log,
            );
            let (_f, ids) = ids("ext-expiry", cert_only());
            let (clock, step) = stepped();
            let (log, lines) = captured();
            let options = Options {
                identities: Some(ids.clone()),
                extensions: Some(Negotiation {
                    capabilities: vec![chisel_core::identities::CAPABILITY],
                    domain: Some("chisel.test".into()),
                }),
                ext: Some(Arc::new(host)),
                log,
                clock,
                ..Options::default()
            };
            let (opened_tx, mut opened) = tokio::sync::mpsc::unbounded_channel();
            let (mut handle, _stop) =
                connect_in_memory_cert(options, hour_long_cert(DNS), ChannelLog(opened_tx)).await;
            assert!(handle.authenticate_none("").await.unwrap().success());
            let reply = handle
                .global_request("config", &offering(r#"{"identity":[2],"probe":[1]}"#))
                .await
                .unwrap();
            assert_eq!(answer(reply)["Accept"]["probe"], 1);
            let ctx = probe.0.lock().unwrap().clone().expect("the probe agreed");
            let before = ctx.open_channel("probe-stream", b"").await;
            assert!(before.is_ok(), "{:?}", before.err());
            tokio::time::timeout(Duration::from_secs(5), opened.recv())
                .await
                .expect("a channel before notAfter");
            step.store(PAST_NOT_AFTER, Ordering::Relaxed);
            let after = ctx.open_channel("probe-stream", b"").await;
            assert!(after.is_err(), "an extension channel opened past notAfter");
            assert!(opened.try_recv().is_err(), "a channel opened past notAfter");
            assert!(!handle.is_closed());
            assert!(
                lines
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|l| l.contains("the client certificate has expired")),
                "{:?}",
                lines.lock().unwrap()
            );
        }

        /// A reload that unbinds the certificate before `notAfter` still closes the session at
        /// once, as revoked (B-402), and the expiry says nothing afterwards.
        #[tokio::test]
        async fn unbinding_before_not_after_closes_as_revoked() {
            let rig = Rig::new();
            let (file, ids) = ids("unbind-first", cert_only());
            let end = seconds_from_now(2);
            let leaf = rig.leaf_until(DNS, end);
            let (log, lines) = captured();
            let options = Options {
                log,
                ..rig.options(&ids)
            };
            let (handle, _stop) = certificate_session(&rig, options, &leaf).await;
            unbind(&file, &ids);
            closed_within(&handle, Duration::from_secs(1)).await;
            tokio::time::sleep(Duration::from_secs(3)).await;
            let lines = lines.lock().unwrap();
            assert!(
                lines.iter().any(|l| l.contains("was revoked; closing")),
                "{lines:?}"
            );
            assert!(!lines.iter().any(|l| l.contains("expired")), "{lines:?}");
        }
        /// What an extension is told of a session that a certificate signed in (decision 0016
        /// §4, 0006 §11.2): the principal names the certificate, never an empty key.
        #[cfg(feature = "ext")]
        mod ext_principal {
            use super::*;
            use chisel_core::ext::{AuthMethod, BoxFuture, Decision, Error, Extension, SessionCtx};

            /// An extension that records the principal each session gave it, and agrees
            /// unless told to decline.
            #[derive(Default)]
            struct Spy(Mutex<Vec<Option<chisel_core::ext::Principal>>>, bool);

            impl Extension for Spy {
                fn capability(&self) -> chisel_core::ext::Capability {
                    chisel_core::ext::Capability::new("spy-x", &[1])
                }
                fn init(&self, _: &serde_json::Value) -> Result<(), Error> {
                    Ok(())
                }
                fn accept<'a>(
                    &'a self,
                    ctx: &'a SessionCtx,
                    _: &'a [u32],
                ) -> BoxFuture<'a, Decision> {
                    self.0.lock().unwrap().push(ctx.principal().cloned());
                    let decision = if self.1 {
                        Decision::decline("not today")
                    } else {
                        Decision::accept(1)
                    };
                    Box::pin(async { decision })
                }
            }

            /// `options` with the spy enabled and offered beside `identity`.
            fn spied(options: Options) -> (Options, Arc<Spy>) {
                spied_with(options, Spy::default())
            }

            /// [`spied`] with this spy.
            fn spied_with(options: Options, spy: Spy) -> (Options, Arc<Spy>) {
                let spy = Arc::new(spy);
                let enabled: Vec<Arc<dyn Extension>> = vec![spy.clone()];
                let host = chisel_core::ext::Host::new(
                    &enabled,
                    Duration::from_secs(30),
                    8,
                    Duration::ZERO,
                    options.log.clone(),
                );
                let mut capabilities = vec![chisel_core::identities::CAPABILITY];
                capabilities.extend(host.capabilities());
                let options = Options {
                    extensions: Some(Negotiation {
                        capabilities,
                        domain: None,
                    }),
                    ext: Some(Arc::new(host)),
                    ..options
                };
                (options, spy)
            }

            /// Sends `config` offering `identity` and the spy; the principal the spy was given.
            async fn principal_of(
                handle: &client::Handle<Client>,
                spy: &Spy,
                identity: &str,
            ) -> Option<chisel_core::ext::Principal> {
                let offer = format!(r#"{{"identity":{identity},"spy-x":[1]}}"#);
                let reply = handle
                    .global_request("config", &offering(&offer))
                    .await
                    .unwrap();
                assert_eq!(answer(reply)["Accept"]["spy-x"], 1);
                let seen = spy.0.lock().unwrap();
                assert_eq!(seen.len(), 1, "{seen:?}");
                seen[0].clone()
            }

            /// A certificate alone: the principal carries the certificate's fingerprint, not
            /// an empty key fingerprint under a key algorithm it never used.
            #[tokio::test]
            async fn a_certificate_session_names_its_certificate() {
                let rig = Rig::new();
                let (_f, ids) = ids("ext-cert", cert_only());
                let leaf = rig.leaf(DNS);
                let (options, spy) = spied(rig.options(&ids));
                let (mut handle, _stop) = rig.connect(options, &leaf).await;
                assert!(handle.authenticate_none("").await.unwrap().success());
                let p = principal_of(&handle, &spy, "[2]").await.unwrap();
                assert_eq!(p.identity(), "alice");
                assert_eq!(p.fingerprint(), leaf.fingerprint());
                assert_eq!(p.algorithm(), "x509");
                assert_eq!(p.auth_method(), AuthMethod::Certificate);
                assert_eq!(
                    p.certificate_fingerprint(),
                    Some(leaf.fingerprint().as_str())
                );
                assert!(p.has_remotes());
            }

            /// Both factors (`require` `all`): the key completed the login, so the principal
            /// is a key login, and it also names the certificate that was the first factor.
            #[tokio::test]
            async fn a_two_factor_session_names_its_key_and_its_certificate() {
                let rig = Rig::new();
                let (_f, ids) = ids("ext-both", both());
                let leaf = rig.leaf(DNS);
                let (options, spy) = spied(rig.options(&ids));
                let (mut handle, _stop) = rig.connect(options, &leaf).await;
                let none = handle.authenticate_none("").await.unwrap();
                assert_eq!(methods(&none), (vec![MethodKind::PublicKey], true));
                assert!(with_key(&mut handle, "", alice()).await.success());
                let p = principal_of(&handle, &spy, "[2]").await.unwrap();
                assert_eq!(p.identity(), "alice");
                assert_eq!(p.auth_method(), AuthMethod::Key);
                assert_eq!(p.fingerprint(), alice().fingerprint);
                assert_eq!(p.algorithm(), "ssh-ed25519");
                assert_eq!(
                    p.certificate_fingerprint(),
                    Some(leaf.fingerprint().as_str())
                );
            }

            /// Under `require` `any`, a key login over a connection whose certificate binds the
            /// same identity carries the certificate too: both were verified.
            #[tokio::test]
            async fn a_key_login_whose_certificate_also_binds_names_both() {
                let rig = Rig::new();
                let mut json = both();
                json["alice"]["require"] = "any".into();
                let (_f, ids) = ids("ext-any", json);
                let leaf = rig.leaf(DNS);
                let (options, spy) = spied(rig.options(&ids));
                let (mut handle, _stop) = rig.connect(options, &leaf).await;
                assert!(with_key(&mut handle, "", alice()).await.success());
                let p = principal_of(&handle, &spy, "[2]").await.unwrap();
                assert_eq!(p.auth_method(), AuthMethod::Key);
                assert_eq!(p.fingerprint(), alice().fingerprint);
                assert_eq!(
                    p.certificate_fingerprint(),
                    Some(leaf.fingerprint().as_str())
                );
            }

            /// The line that logs a declined extension names the certificate as a certificate,
            /// not as a key.
            #[tokio::test]
            async fn a_declined_extension_logs_a_certificate_session_by_its_certificate() {
                let rig = Rig::new();
                let (_f, ids) = ids("ext-declined", cert_only());
                let leaf = rig.leaf(DNS);
                let (log, lines) = captured();
                let options = Options {
                    log,
                    ..rig.options(&ids)
                };
                let (options, _spy) = spied_with(options, Spy(Mutex::default(), true));
                let (mut handle, _stop) = rig.connect(options, &leaf).await;
                assert!(handle.authenticate_none("").await.unwrap().success());
                let reply = handle
                    .global_request("config", &offering(r#"{"identity":[2],"spy-x":[1]}"#))
                    .await
                    .unwrap();
                assert_eq!(answer(reply)["Accept"].get("spy-x"), None);
                let want = format!(
                    "extension spy-x not agreed for alice (certificate {}): not today",
                    leaf.fingerprint()
                );
                let lines = lines.lock().unwrap();
                assert!(lines.iter().any(|l| l.contains(&want)), "{lines:?}");
            }

            /// A key alone is reported as it always was.
            #[tokio::test]
            async fn a_key_session_is_unchanged() {
                let (_f, ids) = ids(
                    "ext-key",
                    serde_json::json!({"ci": {"keys": [ci().line], "remotes": ["*"]}}),
                );
                let (options, spy) = spied(Options {
                    identities: Some(ids.clone()),
                    ..Options::default()
                });
                let (mut handle, _stop) = connect_ssh(options).await;
                assert!(with_key(&mut handle, "", ci()).await.success());
                let p = principal_of(&handle, &spy, "[1]").await.unwrap();
                assert_eq!(p.identity(), "ci");
                assert_eq!(p.fingerprint(), ci().fingerprint);
                assert_eq!(p.algorithm(), "ssh-ed25519");
                assert_eq!(p.auth_method(), AuthMethod::Key);
                assert_eq!(p.certificate_fingerprint(), None);
            }

            /// A password user is no identity, so an extension sees no principal, as before.
            #[tokio::test]
            async fn a_password_session_has_no_principal() {
                let users = Arc::new(Users::default());
                let pass = password();
                users.upsert(User::allow_all("bob", &pass));
                let (options, spy) = spied(Options {
                    users,
                    ..Options::default()
                });
                let (mut handle, _stop) = connect_ssh(options).await;
                assert!(
                    handle
                        .authenticate_password("bob", pass)
                        .await
                        .unwrap()
                        .success()
                );
                assert_eq!(principal_of(&handle, &spy, "[1]").await, None);
            }
        }
    }

    mod vpn {
        //! Decision 0007 §2.1, §2.2, §2.4, §7: `vpn-setup@D` and `vpn-packets@D`.

        use super::identity::{answer, offering, with_key};
        use super::*;
        use crate::identities::test_keys::*;
        use crate::identities::tests::File;
        use crate::vpn::gate::Stage;
        use crate::vpn::tests::{ICMP, TestEgress, frames, ipv4, test_egress};
        use chisel_core::vpn;
        use std::sync::atomic::AtomicUsize;

        const DOMAIN: &str = "jlcodesource.github.io";

        fn setup_request() -> String {
            vpn::wire_name(vpn::SETUP, DOMAIN)
        }

        fn packets_channel() -> String {
            vpn::wire_name(vpn::PACKETS, DOMAIN)
        }

        /// Alice may reach 10.0.0.0/8; ci has no VPN.
        fn identities(tag: &str) -> (File, Arc<Identities>) {
            let file = File::new(
                &format!("session-vpn-{tag}"),
                &serde_json::json!({
                    "alice": {"keys": [alice().line], "vpn": {"allow": ["10.0.0.0/8"]}},
                    "ci": {"keys": [ci().line], "remotes": ["*"]},
                }),
            );
            let ids = file.load();
            (file, ids)
        }

        /// An `--extended --vpn` server with `ids`, whose egress is the test's.
        fn vpn_server(ids: &Arc<Identities>, log: Logger) -> (Options, TestEgress) {
            let (egress, test) = test_egress();
            let options = Options {
                identities: Some(ids.clone()),
                extensions: Some(Negotiation {
                    capabilities: vec![chisel_core::identities::CAPABILITY, vpn::CAPABILITY],
                    domain: Some(DOMAIN.into()),
                }),
                vpn: Some(egress),
                log,
                ..Options::default()
            };
            (options, test)
        }

        /// A session authenticated with `key` whose `config` offered `offer`; the answer.
        async fn configured(
            options: Options,
            key: &TestKey,
            offer: &str,
        ) -> (
            client::Handle<Client>,
            serde_json::Value,
            tokio::sync::oneshot::Sender<()>,
        ) {
            let (mut handle, stop) = connect_ssh(options).await;
            assert!(with_key(&mut handle, "", key).await.success());
            let reply = handle
                .global_request("config", &offering(offer))
                .await
                .unwrap();
            (handle, answer(reply), stop)
        }

        const BOTH: &str = r#"{"identity":[1],"vpn":[1]}"#;

        const OFFERING: &str = r#"{"identity":[1],"vpn":[1],"vpn-offer":[1]}"#;

        fn offer_request() -> String {
            vpn::wire_name(vpn::OFFER, DOMAIN)
        }

        /// Alice may offer `alice_offers` and phone `phone_offers` (rule objects); ci may not.
        fn offerers(
            tag: &str,
            alice_offers: serde_json::Value,
            phone_offers: serde_json::Value,
        ) -> (File, Arc<Identities>) {
            let file = File::new(
                &format!("session-vpn-{tag}"),
                &serde_json::json!({
                    "alice": {"keys": [alice().line], "vpn": {"offer": alice_offers}},
                    "phone": {"keys": [phone().line], "vpn": {"offer": phone_offers}},
                    "ci": {"keys": [ci().line], "vpn": {"allow": ["10.0.0.0/8"]}},
                }),
            );
            let ids = file.load();
            (file, ids)
        }

        /// A VPN server that accepts offers.
        fn offer_server(ids: &Arc<Identities>, log: Logger) -> Options {
            let (mut options, _egress) = vpn_server(ids, log);
            options
                .extensions
                .as_mut()
                .unwrap()
                .capabilities
                .push(vpn::OFFER_CAPABILITY);
            options.vpn_offers = Some(Arc::new(crate::vpn::Offers::new(
                Duration::from_secs(600),
                chisel_core::offers::Limits::default(),
            )));
            options
        }

        /// Send `body` as a `vpn-offer@D` request; the reply as JSON, or the failure text.
        async fn declare(
            handle: &client::Handle<Client>,
            offers: serde_json::Value,
        ) -> Result<serde_json::Value, String> {
            let body = serde_json::json!({ "Offers": offers }).to_string();
            match handle
                .global_request(&offer_request(), body.as_bytes())
                .await
                .unwrap()
            {
                GlobalRequestReply::Success(p) => Ok(serde_json::from_slice(&p).unwrap()),
                GlobalRequestReply::Failure(p) => Err(String::from_utf8_lossy(&p).into_owned()),
            }
        }

        /// 0013 §2: `vpn-offer` is agreed alongside `vpn` on a server that accepts offers.
        #[tokio::test]
        async fn vpn_offer_is_agreed_with_vpn() {
            let (_file, ids) =
                offerers("offer-agree", serde_json::json!([]), serde_json::json!([]));
            let options = offer_server(&ids, crate::log::stderr());
            let (_handle, answer, _stop) = configured(options, alice(), OFFERING).await;
            assert_eq!(
                answer["Accept"],
                serde_json::json!({"identity": 1, "vpn": 1, "vpn-offer": 1})
            );
        }

        /// 0013 §2: a server not started with `--vpn-offer` does not agree it.
        #[tokio::test]
        async fn vpn_offer_is_not_agreed_without_the_server_setting() {
            let (_file, ids) = offerers("offer-off", serde_json::json!([]), serde_json::json!([]));
            let mut options = offer_server(&ids, crate::log::stderr());
            options.vpn_offers = None;
            let (handle, answer, _stop) = configured(options, alice(), OFFERING).await;
            assert_eq!(
                answer["Accept"],
                serde_json::json!({"identity": 1, "vpn": 1})
            );
            let reply = declare(&handle, serde_json::json!([{"Net": "10.9.0.0/16"}])).await;
            assert!(reply.is_err(), "{reply:?}");
        }

        /// 0013 §2, §3: every offer is judged on its own: the ones inside an `offer` rule are
        /// accepted, the others refused with a code, and the server logs both.
        #[tokio::test]
        async fn each_offer_is_judged_on_its_own() {
            let (_file, ids) = offerers(
                "offer-each",
                serde_json::json!([
                    {"to": "192.168.1.0/24", "ports": "22,443,3389", "proto": "tcp"},
                    {"to": "10.9.0.0/16"}
                ]),
                serde_json::json!([]),
            );
            let (log, lines) = captured();
            let (handle, _, _stop) = configured(offer_server(&ids, log), alice(), OFFERING).await;
            let reply = declare(
                &handle,
                serde_json::json!([
                    {"Net": "192.168.1.0/24", "Ports": "22", "Proto": "tcp"},
                    {"Net": "10.9.0.0/16"},
                    {"Net": "172.16.0.0/12"},
                    {"Net": "0.0.0.0/0"}
                ]),
            )
            .await
            .unwrap();
            assert_eq!(
                reply,
                serde_json::json!({
                    "Accepted": [
                        {"Net": "192.168.1.0/24", "Ports": "22", "Proto": "tcp"},
                        {"Net": "10.9.0.0/16"}
                    ],
                    "Refused": [
                        {"Net": "172.16.0.0/12", "Code": "not-authorised",
                         "Reason": "not authorised to offer this network"},
                        {"Net": "0.0.0.0/0", "Code": "invalid",
                         "Reason": "default routes are not offered"}
                    ]
                })
            );
            let who = format!("alice (key {})", alice().fingerprint);
            for want in [
                format!("vpn: accepted offer 192.168.1.0/24:22/tcp from {who}"),
                format!("vpn: accepted offer 10.9.0.0/16 from {who}"),
                format!("vpn: refused offer 172.16.0.0/12 from {who}: not-authorised"),
                format!("vpn: refused offer 0.0.0.0/0 from {who}: invalid"),
            ] {
                let lines = lines.lock().unwrap().clone();
                assert!(
                    lines.iter().any(|l| l.contains(&want)),
                    "{want}\n{lines:#?}"
                );
            }
        }

        /// 0013 §7: the first claimant keeps an overlapping range; the other is refused
        /// without learning who owns it, and the server's log names both.
        #[tokio::test]
        async fn an_overlapping_offer_is_refused_without_naming_the_owner() {
            let both = serde_json::json!([{"to": "10.0.0.0/8"}]);
            let (_file, ids) = offerers("offer-overlap", both.clone(), both);
            let (log, lines) = captured();
            let options = offer_server(&ids, log);
            let (a, _, _stop_a) = configured(options.clone(), alice(), OFFERING).await;
            let (b, _, _stop_b) = configured(options, phone(), OFFERING).await;
            assert!(
                declare(&a, serde_json::json!([{"Net": "10.9.0.0/16"}]))
                    .await
                    .is_ok()
            );
            let reply = declare(&b, serde_json::json!([{"Net": "10.9.1.0/24"}]))
                .await
                .unwrap();
            assert_eq!(
                reply,
                serde_json::json!({
                    "Accepted": [],
                    "Refused": [{"Net": "10.9.1.0/24", "Code": "overlap",
                                 "Reason": "overlaps an offer by another identity"}]
                })
            );
            assert!(!reply.to_string().contains("alice"));
            let lines = lines.lock().unwrap().clone();
            assert!(
                lines
                    .iter()
                    .any(|l| l.contains("refused offer 10.9.1.0/24 from phone")
                        && l.contains("overlap")
                        && l.contains("alice")),
                "{lines:#?}"
            );
        }

        /// 0013 §2: a later request replaces the earlier one, releasing what it no longer offers.
        #[tokio::test]
        async fn a_later_request_replaces_the_earlier_offers() {
            let both = serde_json::json!([{"to": "10.0.0.0/8"}]);
            let (_file, ids) = offerers("offer-replace", both.clone(), both);
            let options = offer_server(&ids, crate::log::stderr());
            let (a, _, _stop_a) = configured(options.clone(), alice(), OFFERING).await;
            let (b, _, _stop_b) = configured(options, phone(), OFFERING).await;
            declare(&a, serde_json::json!([{"Net": "10.9.0.0/16"}]))
                .await
                .unwrap();
            declare(&a, serde_json::json!([{"Net": "10.8.0.0/16"}]))
                .await
                .unwrap();
            let reply = declare(&b, serde_json::json!([{"Net": "10.9.0.0/16"}]))
                .await
                .unwrap();
            assert_eq!(reply["Accepted"].as_array().unwrap().len(), 1, "{reply}");
        }

        /// 0013 §2: an identity with no `offer` rights, and a malformed request, fail as
        /// requests, with the reason.
        #[tokio::test]
        async fn a_request_without_offer_rights_or_well_formed_fails() {
            let (_file, ids) = offerers(
                "offer-rights",
                serde_json::json!([{"to": "10.0.0.0/8"}]),
                serde_json::json!([]),
            );
            let options = offer_server(&ids, crate::log::stderr());
            let (no_rights, _, _stop) = configured(options.clone(), ci(), OFFERING).await;
            assert_eq!(
                declare(&no_rights, serde_json::json!([{"Net": "10.9.0.0/16"}]))
                    .await
                    .unwrap_err(),
                "vpn-offer not allowed for this identity"
            );
            let (handle, _, _stop) = configured(options, alice(), OFFERING).await;
            let reply = handle
                .global_request(
                    &offer_request(),
                    b"{\"Offers\":[{\"Net\":\"10.0.0.0/8\",\"Ports\":\"0\"}]}",
                )
                .await
                .unwrap();
            let GlobalRequestReply::Failure(why) = reply else {
                panic!("accepted a bad port: {reply:?}");
            };
            assert!(
                String::from_utf8_lossy(&why).starts_with("invalid vpn-offer request: "),
                "{}",
                String::from_utf8_lossy(&why)
            );
        }

        /// §2.4: `vpn` is agreed with the server's domain when offered.
        #[tokio::test]
        async fn vpn_is_agreed_when_offered() {
            let (_file, ids) = identities("agree");
            let (options, _egress) = vpn_server(&ids, crate::log::stderr());
            let (_handle, answer, _stop) = configured(options, alice(), BOTH).await;
            assert_eq!(
                answer["Accept"],
                serde_json::json!({"identity": 1, "vpn": 1})
            );
            assert_eq!(answer["Domain"], DOMAIN);
        }

        /// §2.1: the setup reply grants the routes within the identity's policy, and the grant
        /// is logged with the identity and key (decision 0006 §8).
        #[tokio::test]
        async fn setup_grants_routes_within_the_identitys_policy() {
            let (_file, ids) = identities("grant");
            let (log, lines) = captured();
            let (options, _egress) = vpn_server(&ids, log);
            let (handle, _, _stop) = configured(options, alice(), BOTH).await;
            let reply = handle
                .global_request(
                    &setup_request(),
                    br#"{"Routes":["10.1.0.0/16","192.168.0.0/16"],"Mtu":1500}"#,
                )
                .await
                .unwrap();
            let GlobalRequestReply::Success(payload) = reply else {
                panic!("setup refused: {reply:?}");
            };
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&payload).unwrap(),
                serde_json::json!({"Routes": ["10.1.0.0/16"], "Mtu": 1400})
            );
            let want = format!(
                "vpn: granted routes 10.1.0.0/16 (mtu 1400) to alice (key {})",
                alice().fingerprint
            );
            let lines = lines.lock().unwrap().clone();
            assert!(lines.iter().any(|l| l.contains(&want)), "{lines:#?}");
        }

        /// 0013 §15.3: the setup reply carries `Split`, built from the identities file: the
        /// suffixes of the offerers the client reaches, with the resolvers the file binds to
        /// them; and a reload that removes the `reach` rule takes it away from the next setup.
        #[tokio::test]
        async fn setup_grants_the_split_resolvers_of_the_offerers_the_client_reaches() {
            let doc = |reach: serde_json::Value| {
                serde_json::json!({
                    "alice": {"keys": [alice().line], "vpn": {"reach": reach}},
                    "ci": {"keys": [ci().line], "vpn": {"offer": [{
                        "to": "192.168.0.0/16",
                        "domains": ["home.lan"],
                        "resolvers": ["192.168.1.1"],
                    }]}},
                })
            };
            let reaching = serde_json::json!([{"from": "ci", "to": "192.168.0.0/16"}]);
            let file = File::new("session-vpn-split", &doc(reaching));
            let ids = file.load();
            let (options, _egress) = vpn_server(&ids, crate::log::stderr());
            let (handle, _, _stop) = configured(options, alice(), BOTH).await;
            let setup = || async {
                let reply = handle
                    .global_request(&setup_request(), b"{}")
                    .await
                    .unwrap();
                let GlobalRequestReply::Success(payload) = reply else {
                    panic!("setup refused: {reply:?}");
                };
                serde_json::from_slice::<serde_json::Value>(&payload).unwrap()
            };
            assert_eq!(
                setup().await["Split"],
                serde_json::json!([{"Domain": "home.lan", "Resolvers": ["192.168.1.1"]}])
            );
            file.rewrite(
                &doc(serde_json::json!([{"from": "ci", "to": "10.9.0.0/16"}])).to_string(),
            );
            ids.reload().unwrap();
            assert!(setup().await.get("Split").is_none());
        }

        /// 0006 §8: with a VPN pool, the grant line names the addresses the client holds, so
        /// a server log maps a VPN address back to the identity and key.
        #[tokio::test]
        async fn the_grant_line_names_the_clients_addresses() {
            let file = File::new(
                "session-vpn-grant-addresses",
                &serde_json::json!({"alice": {"keys": [alice().line], "vpn": {
                    "allow": ["10.1.0.0/16"],
                    "address4": "100.99.0.7",
                    "address6": "fd00:99::7",
                }}}),
            );
            let pool = chisel_core::vpn::pool::Pool::derived("session-test")
                .with(&["100.99.0.0/16".into(), "fd00:99::/48".into()])
                .unwrap();
            let ids = Arc::new(
                Identities::load(
                    file.path(),
                    Arc::default(),
                    crate::log::stderr(),
                    Some(pool),
                )
                .unwrap(),
            );
            let (log, lines) = captured();
            let (options, _egress) = vpn_server(&ids, log);
            let (handle, _, _stop) = configured(options, alice(), BOTH).await;
            let reply = handle
                .global_request(&setup_request(), b"{}")
                .await
                .unwrap();
            assert!(matches!(reply, GlobalRequestReply::Success(_)), "{reply:?}");
            let want = format!(
                "vpn: granted routes 10.1.0.0/16 (mtu 1400) addresses 100.99.0.7, fd00:99::7 to alice (key {})",
                alice().fingerprint
            );
            let lines = lines.lock().unwrap().clone();
            assert!(lines.iter().any(|l| l.contains(&want)), "{lines:#?}");
        }

        /// §7: an identity without a `vpn` entry is refused, and the refusal logged.
        #[tokio::test]
        async fn setup_is_refused_to_an_identity_without_vpn() {
            let (_file, ids) = identities("refuse");
            let (log, lines) = captured();
            let (options, _egress) = vpn_server(&ids, log);
            let (handle, _, _stop) = configured(options, ci(), BOTH).await;
            let reply = handle
                .global_request(&setup_request(), b"{}")
                .await
                .unwrap();
            assert_eq!(
                reply,
                GlobalRequestReply::Failure(b"vpn not allowed for this user".to_vec())
            );
            let want = format!(
                "vpn: refused ci (key {}): vpn not allowed for this user",
                ci().fingerprint
            );
            let lines = lines.lock().unwrap().clone();
            assert!(lines.iter().any(|l| l.contains(&want)), "{lines:#?}");
        }

        /// Decision 0006 §8: extension features are for key identities only.
        #[tokio::test]
        async fn setup_is_refused_to_a_password_session() {
            let (_file, ids) = identities("password");
            let (options, _egress) = vpn_server(&ids, crate::log::stderr());
            let users = Arc::new(Users::default());
            let pass = password();
            users.upsert(User::allow_all("bob", &pass));
            let (mut handle, _stop) = connect_ssh(Options { users, ..options }).await;
            assert!(
                handle
                    .authenticate_password("bob", pass)
                    .await
                    .unwrap()
                    .success()
            );
            let reply = handle
                .global_request("config", &offering(r#"{"vpn":[1]}"#))
                .await
                .unwrap();
            assert_eq!(answer(reply)["Accept"], serde_json::json!({"vpn": 1}));
            let reply = handle
                .global_request(&setup_request(), b"{}")
                .await
                .unwrap();
            assert_eq!(
                reply,
                GlobalRequestReply::Failure(b"vpn not allowed for this user".to_vec())
            );
        }

        /// §2: without `vpn` agreed, its request and channel are unknown to the session.
        #[tokio::test]
        async fn without_vpn_agreed_its_request_and_channel_are_refused() {
            let (_file, ids) = identities("unagreed");
            let (options, _egress) = vpn_server(&ids, crate::log::stderr());
            let (handle, answer, _stop) = configured(options, alice(), r#"{"identity":[1]}"#).await;
            assert_eq!(answer["Accept"], serde_json::json!({"identity": 1}));
            let reply = handle
                .global_request(&setup_request(), b"{}")
                .await
                .unwrap();
            assert_eq!(reply, GlobalRequestReply::Failure(Vec::new()));
            let open = handle.channel_open_custom(packets_channel(), b"").await;
            assert!(open.is_err(), "packet channel opened: {open:?}");
        }

        /// §2.2: the packet channel opens only after a successful setup.
        #[tokio::test]
        async fn the_packet_channel_needs_a_setup_first() {
            let (_file, ids) = identities("order");
            let (options, _egress) = vpn_server(&ids, crate::log::stderr());
            let (handle, _, _stop) = configured(options, alice(), BOTH).await;
            let open = handle.channel_open_custom(packets_channel(), b"").await;
            assert!(
                open.is_err(),
                "packet channel opened before setup: {open:?}"
            );
        }

        /// 0018 §7 (B-564): the packet channel's datagram lane, on the session's own QUIC
        /// connection, is taken only while that session's packet channel is served.
        mod packet_lane {
            use super::*;
            use chisel_tunnel::flow_lanes::lane_name;
            use chisel_tunnel::quic::{OpenError, Path};
            use chisel_tunnel::quic_flows::Sent;

            /// `f`, or a failure after ten seconds: a red test fails, it never hangs.
            async fn soon<T>(f: impl std::future::Future<Output = T>) -> T {
                tokio::time::timeout(Duration::from_secs(10), f)
                    .await
                    .expect("in time")
            }

            /// Alice may open any remote, her VPN may reach 10.0.0.0/8, 2001:db8::/32 and
            /// 127.0.0.1, she has the L3 mode, and has pool addresses of both families.
            fn pooled(tag: &str) -> (File, Arc<Identities>) {
                let file = File::new(
                    &format!("session-vpn-lane-{tag}"),
                    &serde_json::json!({"alice": {"keys": [alice().line], "remotes": ["*"],
                        "vpn": {"allow": ["10.0.0.0/8", "2001:db8::/32", "127.0.0.1/32"],
                        "l3": true}}}),
                );
                let pool = chisel_core::vpn::pool::Pool::derived("session-lane-test")
                    .with(&["100.99.0.0/16".into(), "fd00:99::/48".into()])
                    .unwrap();
                let ids = Identities::load(
                    file.path(),
                    Arc::default(),
                    crate::log::stderr(),
                    Some(pool),
                );
                (file, Arc::new(ids.unwrap()))
            }

            /// What a test session holds on to.
            struct Session {
                handle: client::Handle<Client>,
                path: Path,
                lines: Arc<Mutex<Vec<String>>>,
                file: File,
                ids: Arc<Identities>,
                _stop: tokio::sync::oneshot::Sender<()>,
                _egress: TestEgress,
                _device: Option<chisel_tunnel::packet_device::DeviceEnd>,
            }

            /// Alice's session on an `--extended --vpn` server with QUIC attached, set up with
            /// `setup`; with `l3`, the server has the L3 mode on a test device and alice asks
            /// for it.
            async fn session(tag: &str, l3: bool) -> Session {
                let (file, ids) = pooled(tag);
                let (log, lines) = captured();
                let (mut options, egress) = vpn_server(&ids, log.clone());
                options.quic = Some(
                    crate::quic::Quic::start(
                        "127.0.0.1:0".parse().unwrap(),
                        String::new(),
                        false,
                        log,
                    )
                    .unwrap(),
                );
                let ext = options.extensions.as_mut().unwrap();
                ext.capabilities.push(chisel_core::quic::CAPABILITY);
                let mut device = None;
                if l3 {
                    ext.capabilities.push(vpn::l3::CAPABILITY);
                    let (at_server, end) = chisel_tunnel::packet_device::packet_device(16);
                    let own = crate::l3::OwnSource::Fixed(Vec::new());
                    options.vpn_l3 = true;
                    options.vpn_l3_hub = Some(crate::l3::Hub::start(at_server, own));
                    device = Some(end);
                }
                let offer = if l3 {
                    r#"{"identity":[1],"vpn":[1],"quic":[1],"vpn-l3":[1]}"#
                } else {
                    r#"{"identity":[1],"vpn":[1],"quic":[1]}"#
                };
                let (handle, _, stop) = configured(options, alice(), offer).await;
                let endpoint = format!("{}@{DOMAIN}", chisel_core::quic::ENDPOINT);
                // As a client does: the session publishes its path only to one that says so.
                let serves = chisel_core::quic::SERVES_STREAMS;
                let conn = attach_quic_saying(&handle, &endpoint, serves).await;
                let body: &[u8] = if l3 { br#"{"Mode":"l3"}"# } else { b"{}" };
                let reply = handle.global_request(&setup_request(), body).await.unwrap();
                let GlobalRequestReply::Success(granted) = reply else {
                    panic!("{reply:?}");
                };
                let granted = String::from_utf8(granted).unwrap();
                assert_eq!(
                    granted.contains(r#""Mode":"l3""#),
                    l3,
                    "{granted} {:#?}",
                    lines.lock().unwrap()
                );
                Session {
                    handle,
                    path: Path::new(conn),
                    lines,
                    file,
                    ids,
                    _stop: stop,
                    _egress: egress,
                    _device: device,
                }
            }

            fn no_such_lane() -> Option<OpenError> {
                Some(OpenError::Refused("no such lane for this session".into()))
            }

            /// A session that has not opened its packet channel gets no lane.
            #[tokio::test]
            async fn a_session_without_a_packet_channel_is_refused_the_lane() {
                let s = session("none", false).await;
                let lane = soon(s.path.open_lane(vpn::PACKETS)).await;
                assert_eq!(lane.err(), no_such_lane());
            }

            /// The lane is taken as soon as the channel is confirmed: a client asks for it
            /// at once, and a refusal would be final (B-564).
            #[tokio::test]
            async fn the_lane_is_taken_as_soon_as_the_channel_is_confirmed() {
                let s = session("at-once", false).await;
                let _channel = s
                    .handle
                    .channel_open_custom(packets_channel(), b"")
                    .await
                    .unwrap();
                let lane = soon(s.path.open_lane(vpn::PACKETS)).await;
                assert!(lane.is_ok(), "{:?}", lane.err());
            }

            /// Once the packet channel has closed, its slot takes no lane.
            #[tokio::test]
            async fn a_lane_is_refused_once_the_packet_channel_has_closed() {
                let s = session("closed", false).await;
                let channel = s
                    .handle
                    .channel_open_custom(packets_channel(), b"")
                    .await
                    .unwrap();
                channel.close().await.unwrap();
                soon(async {
                    while !s
                        .lines
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|l| l.contains("packet channel closed"))
                    {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await;
                let lane = soon(s.path.open_lane(vpn::PACKETS)).await;
                assert_eq!(lane.err(), no_such_lane());
            }

            /// The lane of the flow whose channel this end opened as `channel`.
            async fn flow_lane(
                s: &Session,
                channel: &russh::Channel<client::Msg>,
            ) -> Result<chisel_tunnel::quic_flows::Lane, OpenError> {
                soon(s.path.open_lane(&lane_name(channel.id().into()))).await
            }

            /// 0018 §7: a UDP remote's channel opened on SSH takes the lane named by its
            /// channel number, and its datagrams cross it both ways.
            #[tokio::test]
            async fn a_udp_remote_takes_the_lane_named_by_its_channel() {
                let s = session("udp-remote", false).await;
                let target = udp_echo_server().await;
                let channel = s
                    .handle
                    .channel_open_custom("chisel", format!("{target}/udp").as_bytes())
                    .await
                    .unwrap();
                let mut lane = flow_lane(&s, &channel).await.unwrap();
                let mut enc = chisel_tunnel::udp::Encoder::new();
                let frame = enc.encode("127.0.0.1:5", b"over the lane");
                assert_eq!(lane.send(&frame), Sent::Sent);
                let reply = soon(lane.recv()).await.unwrap();
                let packet = chisel_tunnel::udp::read_packet(&mut &reply[..]).await;
                assert_eq!(packet.unwrap().unwrap().payload, b"over the lane");
            }

            /// 0018 §7: a `vpn-udp@D` flow takes its lane the same way, judged at its
            /// admission as the channel was.
            #[tokio::test]
            async fn a_vpn_udp_flow_takes_the_lane_named_by_its_channel() {
                let s = session("vpn-udp", false).await;
                let target = udp_echo_server().await;
                let channel = s
                    .handle
                    .channel_open_custom(udp_channel(), &flow_bytes(target)[..])
                    .await
                    .unwrap();
                let mut lane = flow_lane(&s, &channel).await.unwrap();
                let frame = datagrams(&[b"over the lane"]);
                assert_eq!(lane.send(&frame), Sent::Sent);
                assert_eq!(soon(lane.recv()).await.unwrap(), frame);
            }

            /// A lane names a datagram flow of the session: the packet channel's number, or
            /// one no channel has, is no such flow.
            #[tokio::test]
            async fn a_lane_for_no_flow_of_the_session_is_refused() {
                let s = session("no-flow", false).await;
                let packets = s
                    .handle
                    .channel_open_custom(packets_channel(), b"")
                    .await
                    .unwrap();
                assert_eq!(flow_lane(&s, &packets).await.err(), no_such_lane());
                let none = soon(s.path.open_lane(&lane_name(4_000_000_000))).await;
                assert_eq!(none.err(), no_such_lane());
            }

            /// Once a flow's channel has closed, its lane is refused.
            #[tokio::test]
            async fn a_flow_lane_is_refused_once_its_channel_has_closed() {
                let s = session("flow-closed", false).await;
                let target = udp_echo_server().await;
                let channel = s
                    .handle
                    .channel_open_custom("chisel", format!("{target}/udp").as_bytes())
                    .await
                    .unwrap();
                let name = lane_name(channel.id().into());
                let open = flow_lane(&s, &channel).await;
                assert!(
                    open.is_ok(),
                    "taken while the flow is open: {:?}",
                    open.err()
                );
                channel.close().await.unwrap();
                soon(async {
                    while s.path.open_lane(&name).await.is_ok() {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await;
                assert_eq!(soon(s.path.open_lane(&name)).await.err(), no_such_lane());
            }

            /// A reload that no longer allows a `vpn-udp@D` flow closes its lane with it: the
            /// lane carries no more datagrams, and a new lane for the flow is refused (B-569,
            /// T-QUIC-10).
            #[tokio::test]
            async fn a_reload_that_revokes_a_vpn_udp_flow_closes_its_lane() {
                let s = session("vpn-udp-revoked", false).await;
                let target = udp_echo_server().await;
                let channel = s
                    .handle
                    .channel_open_custom(udp_channel(), &flow_bytes(target)[..])
                    .await
                    .unwrap();
                let name = lane_name(channel.id().into());
                let mut lane = flow_lane(&s, &channel).await.unwrap();
                let frame = datagrams(&[b"before"]);
                assert_eq!(lane.send(&frame), Sent::Sent);
                assert_eq!(soon(lane.recv()).await.unwrap(), frame);
                reload_alice(&s.file, &s.ids, Some(&["10.0.0.0/8"]));
                let closed = format!("vpn: closed udp flow to {target} for alice");
                assert!(
                    logged(&s.lines, &closed).await,
                    "{:#?}",
                    s.lines.lock().unwrap()
                );
                let after = datagrams(&[b"after"]);
                let _ = lane.send(&after);
                let echoed = tokio::time::timeout(Duration::from_millis(500), lane.recv()).await;
                assert!(
                    !matches!(echoed, Ok(Some(_))),
                    "the revoked flow's lane still carried {echoed:?}"
                );
                assert_eq!(soon(s.path.open_lane(&name)).await.err(), no_such_lane());
            }

            /// An L3 session (0019) carries its packets on its own lane and opens no packet
            /// channel, so it gets no packet channel lane.
            #[tokio::test]
            async fn an_l3_session_is_refused_the_packet_channel_lane() {
                let s = session("l3", true).await;
                let lane = soon(s.path.open_lane(vpn::PACKETS)).await;
                assert_eq!(lane.err(), no_such_lane());
            }
        }

        /// A port that is not `port` (and neither 0 nor past 65535).
        fn another_port(port: u16) -> u16 {
            if port == u16::MAX { port - 1 } else { port + 1 }
        }

        fn tcp_channel() -> String {
            vpn::wire_name(vpn::TCP, DOMAIN)
        }

        fn flow_bytes(dst: std::net::SocketAddr) -> Vec<u8> {
            flow(&dst.to_string())
        }

        fn flow(dst: &str) -> Vec<u8> {
            serde_json::json!({"Dst": dst, "Src": "100.64.0.1:40000"})
                .to_string()
                .into_bytes()
        }

        /// Alice's VPN may reach `allow`.
        fn alice_may_reach(tag: &str, allow: &[&str]) -> (File, Arc<Identities>) {
            let file = File::new(
                &format!("session-vpn-{tag}"),
                &serde_json::json!({"alice": {"keys": [alice().line], "vpn": {"allow": allow}}}),
            );
            let ids = file.load();
            (file, ids)
        }

        /// Alice's session after a successful `vpn-setup@D`.
        async fn set_up(
            options: Options,
        ) -> (client::Handle<Client>, tokio::sync::oneshot::Sender<()>) {
            let (handle, _, stop) = configured(options, alice(), BOTH).await;
            let reply = handle
                .global_request(&setup_request(), b"{}")
                .await
                .unwrap();
            assert!(matches!(reply, GlobalRequestReply::Success(_)), "{reply:?}");
            (handle, stop)
        }

        /// The code and description of a refused channel open.
        fn refusal<T: std::fmt::Debug>(opened: Result<T, russh::Error>) -> (u32, String) {
            match opened {
                Err(russh::Error::ChannelOpenFailure(f)) => match f {
                    russh::ChannelOpenFailure::Other { code, reason } => (code, reason),
                    f => (f.code(), String::new()),
                },
                other => panic!("not refused: {other:?}"),
            }
        }

        /// A listener that echoes what each connection sends.
        async fn echo_server() -> std::net::SocketAddr {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                while let Ok((mut conn, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let (mut r, mut w) = conn.split();
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                    });
                }
            });
            addr
        }

        async fn round_trip<S: AsyncReadExt + AsyncWriteExt + Unpin>(stream: &mut S, text: &[u8]) {
            stream.write_all(text).await.unwrap();
            let mut got = vec![0u8; text.len()];
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(got, text);
        }

        /// §2.3, §4: a TCP flow to a destination the policy allows is dialled, and the
        /// channel is its byte stream.
        #[tokio::test]
        async fn a_tcp_flow_within_policy_is_dialled_and_piped() {
            let target = echo_server().await;
            let (_file, ids) = alice_may_reach("tcp", &["10.0.0.0/8", "127.0.0.1/32"]);
            let (log, lines) = captured();
            let (options, _egress) = vpn_server(&ids, log);
            let (handle, _stop) = set_up(options).await;
            let channel = handle
                .channel_open_custom(tcp_channel(), &flow(&target.to_string()))
                .await
                .unwrap();
            let mut stream = channel.into_stream();
            round_trip(&mut stream, b"through the vpn").await;
            let want = format!(
                "vpn: tcp flow to {target} for alice (key {})",
                alice().fingerprint
            );
            let lines = lines.lock().unwrap().clone();
            assert!(lines.iter().any(|l| l.contains(&want)), "{lines:#?}");
        }

        /// §7: a destination outside the policy is refused as prohibited, without a dial,
        /// and the refusal is logged with the identity.
        #[tokio::test]
        async fn a_tcp_flow_outside_policy_is_refused() {
            let (_file, ids) = alice_may_reach("tcp-deny", &["10.0.0.0/8"]);
            let (log, lines) = captured();
            let (options, _egress) = vpn_server(&ids, log);
            let (handle, _stop) = set_up(options).await;
            let opened = handle
                .channel_open_custom(tcp_channel(), &flow("192.0.2.1:80"))
                .await;
            assert_eq!(
                refusal(opened),
                (1, "vpn flow to 192.0.2.1:80 not allowed".into())
            );
            let want = format!(
                "vpn: Denied tcp flow to 192.0.2.1:80 for alice (key {}) (policy)",
                alice().fingerprint
            );
            let lines = lines.lock().unwrap().clone();
            assert!(lines.iter().any(|l| l.contains(&want)), "{lines:#?}");
        }

        /// 0013 §8: a flow into a prefix some identity may offer never reaches the server's own
        /// network: it is refused at once, owned or not, and a prefix outside the offers still is
        /// dialled as before.
        #[tokio::test]
        async fn a_tcp_flow_into_an_offerable_prefix_is_not_dialled() {
            let target = echo_server().await;
            let (_file, ids) = alice_may_reach("tcp-offered", &["127.0.0.1/32"]);
            let (log, lines) = captured();
            let (mut options, _egress) = vpn_server(&ids, log);
            let offers = Arc::new(crate::vpn::Offers::new(
                std::time::Duration::from_secs(600),
                chisel_core::offers::Limits::default(),
            ));
            offers.set_reserved(vec!["127.0.0.1/32".parse().unwrap()]);
            options.vpn_offers = Some(offers);
            let (handle, _stop) = set_up(options).await;
            let opened = handle
                .channel_open_custom(tcp_channel(), &flow_bytes(target))
                .await;
            assert_eq!(
                refusal(opened),
                (
                    1,
                    format!("vpn flow to {target} not allowed: in an offered network")
                )
            );
            let lines = lines.lock().unwrap().clone();
            assert!(
                lines
                    .iter()
                    .any(|l| l.contains(&format!("Denied tcp flow to {target}"))
                        && l.contains("offered network")),
                "{lines:#?}"
            );
        }

        /// Alice may reach `allow` by the server's egress and `reach` (offerer, prefix) through
        /// the offers; `lab` offers 10.8.0.0/16 through the returned opener.
        fn alice_reaches_labs_offer(
            tag: &str,
            allow: &[&str],
            reach: &[serde_json::Value],
        ) -> (
            File,
            Arc<Identities>,
            Arc<crate::vpn::Offers>,
            Arc<crate::offer_flows::tests::Fake>,
        ) {
            let file = File::new(
                &format!("session-vpn-{tag}"),
                &serde_json::json!({"alice": {
                    "keys": [alice().line], "vpn": {"allow": allow, "reach": reach}}}),
            );
            let ids = file.load();
            let (offers, fake, attached) = crate::offer_flows::tests::offering(&[], 8);
            std::mem::forget(attached);
            (file, ids, Arc::new(offers), fake)
        }

        /// 0013 §6: a client with a `reach` rule for the offerer reaches an owned offer through
        /// the server: the flow goes to the owner, tagged with the client's identity, and the
        /// two channels are piped, TCP or UDP.
        #[tokio::test]
        async fn a_vpn_flow_into_an_owned_offer_goes_to_its_owner() {
            let (_file, _ids, fake, lines, handle, _stop) = alice_in_labs_offer("hub").await;
            let (mut stream, mut far) = hub_flow(&handle, &fake, "10.8.1.5:22").await;
            far.write_all(b"and back").await.unwrap();
            let mut back = [0u8; 8];
            stream.read_exact(&mut back).await.unwrap();
            assert_eq!(&back, b"and back");
            assert_eq!(
                *fake.opened.lock().unwrap(),
                [(
                    chisel_core::mappings::Proto::Tcp,
                    "10.8.1.5:22".parse().unwrap()
                )]
            );
            let via: Vec<_> = fake
                .origins
                .lock()
                .unwrap()
                .iter()
                .map(|o| o.as_ref().map(|o| o.via.clone()))
                .collect();
            assert_eq!(via, [Some("alice".to_string())]);
            let udp = handle
                .channel_open_custom(vpn::wire_name(vpn::UDP, DOMAIN), &flow("10.8.1.6:53"))
                .await;
            assert!(udp.is_ok(), "{udp:?}");
            let lines = lines.lock().unwrap().clone();
            assert!(
                lines.iter().any(|l| l.contains("tcp flow to 10.8.1.5:22")
                    && l.contains("alice")
                    && l.contains("lab")),
                "{lines:#?}"
            );
        }

        /// `lab` signs in by a client certificate with this DNS SAN, and offers 10.8.0.0/16.
        const LAB_DNS: &str = "lab.example.org";

        /// 0006 §11.3.2 (B-544): past the offering certificate session's `notAfter` the server
        /// routes no flow into its offers: it opens no channel to it, though the session's
        /// timer (asleep, as after a forward clock step) has not closed it.
        #[tokio::test]
        async fn an_offer_gets_no_flow_after_its_certificate_session_expires() {
            let file = File::new(
                "session-vpn-offer-expiry",
                &serde_json::json!({
                    "lab": {"certs": [{"dns": LAB_DNS}], "vpn": {"offer": [{"to": "10.8.0.0/16"}]}},
                    "alice": {"keys": [alice().line], "vpn": {
                        "allow": ["10.0.0.0/8"],
                        "reach": [{"from": "lab", "to": "10.8.0.0/16"}]}},
                }),
            );
            let ids = file.load();
            let (clock, step) = stepped();
            let (log, lines) = captured();
            let lab_options = Options {
                clock,
                ..offer_server(&ids, log.clone())
            };
            let offers = lab_options.vpn_offers.clone().unwrap();
            let (opened_tx, mut opened) = tokio::sync::mpsc::unbounded_channel();
            let (mut lab, _lab_stop) =
                connect_in_memory_cert(lab_options, hour_long_cert(LAB_DNS), ChannelLog(opened_tx))
                    .await;
            assert!(lab.authenticate_none("").await.unwrap().success());
            let offer = r#"{"identity":[2],"vpn":[1],"vpn-offer":[1]}"#;
            answer(
                lab.global_request("config", &offering(offer))
                    .await
                    .unwrap(),
            );
            let body = serde_json::json!({"Offers": [{"Net": "10.8.0.0/16"}]}).to_string();
            let reply = lab
                .global_request(&offer_request(), body.as_bytes())
                .await
                .unwrap();
            assert!(matches!(reply, GlobalRequestReply::Success(_)), "{reply:?}");
            let (mut options, _egress) = vpn_server(&ids, log);
            options.vpn_offers = Some(offers);
            let (alice, _stop) = set_up(options).await;
            let first = alice
                .channel_open_custom(tcp_channel(), &flow("10.8.1.5:22"))
                .await;
            assert!(first.is_ok(), "{first:?}");
            tokio::time::timeout(Duration::from_secs(5), opened.recv())
                .await
                .expect("a flow before notAfter");
            step.store(PAST_NOT_AFTER, Ordering::Relaxed);
            let _second = alice
                .channel_open_custom(tcp_channel(), &flow("10.8.1.5:22"))
                .await;
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert!(opened.try_recv().is_err(), "a flow opened past notAfter");
            assert!(!lab.is_closed());
            assert!(
                lines
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|l| l.contains("the client certificate has expired")),
                "{:?}",
                lines.lock().unwrap()
            );
        }

        /// 0013 §6: an owned offer wins over egress: without a `reach` rule the flow is
        /// refused `prohibited`, even where `allow` covers it, and the owner is never asked.
        #[tokio::test]
        async fn an_owned_offer_wins_over_the_clients_own_egress_allow() {
            for (tag, reach) in [
                ("hub-none", vec![]),
                (
                    "hub-other",
                    vec![serde_json::json!({"from": "other", "to": "10.8.0.0/16"})],
                ),
            ] {
                let (_file, ids, offers, fake) =
                    alice_reaches_labs_offer(tag, &["10.0.0.0/8"], &reach);
                let (options, _egress) = vpn_server(&ids, crate::log::stderr());
                let options = Options {
                    vpn_offers: Some(offers),
                    ..options
                };
                let (handle, _stop) = set_up(options).await;
                let opened = handle
                    .channel_open_custom(tcp_channel(), &flow("10.8.1.5:22"))
                    .await;
                assert_eq!(
                    refusal(opened),
                    (1, "vpn flow to 10.8.1.5:22 not allowed".into()),
                    "{tag}"
                );
                assert!(fake.opened.lock().unwrap().is_empty(), "{tag}");
            }
        }

        /// §7, crs-10g.7: loopback and link-local (cloud metadata) are refused under
        /// `0.0.0.0/0` before any dial; a prefix within them must name them.
        #[tokio::test]
        async fn internal_destinations_need_a_prefix_that_names_them() {
            let target = echo_server().await;
            let (_file, ids) = alice_may_reach("tcp-internal", &["0.0.0.0/0", "::/0"]);
            let (options, _egress) = vpn_server(&ids, crate::log::stderr());
            let (handle, _stop) = set_up(options).await;
            for dst in [
                target.to_string(),
                "169.254.169.254:80".into(),
                "[::1]:22".into(),
            ] {
                let opened = handle.channel_open_custom(tcp_channel(), &flow(&dst)).await;
                assert_eq!(
                    refusal(opened),
                    (1, format!("vpn flow to {dst} not allowed"))
                );
            }
        }

        /// §7: an `allow` entry that names ports and a protocol limits `vpn-tcp@D` to them:
        /// the right port is dialled, any other port or the other protocol is refused.
        #[tokio::test]
        async fn a_tcp_flow_is_limited_to_the_ports_and_protocol_of_its_entry() {
            let target = echo_server().await;
            let port = target.port();
            let other = another_port(port);
            let (_file, ids) = alice_may_reach(
                "tcp-ports",
                &[
                    &format!("127.0.0.1/32:{port}/tcp"),
                    "10.0.0.0/8:443/udp",
                    "192.0.2.0/24:80",
                ],
            );
            let (options, _egress) = vpn_server(&ids, crate::log::stderr());
            let (handle, _stop) = set_up(options).await;
            let channel = handle
                .channel_open_custom(tcp_channel(), &flow(&target.to_string()))
                .await
                .unwrap();
            round_trip(&mut channel.into_stream(), b"on the listed port").await;
            for dst in [
                format!("127.0.0.1:{other}"),
                "10.0.0.5:443".to_owned(),
                "192.0.2.1:8080".to_owned(),
            ] {
                let opened = handle.channel_open_custom(tcp_channel(), &flow(&dst)).await;
                assert_eq!(
                    refusal(opened),
                    (1, format!("vpn flow to {dst} not allowed"))
                );
            }
        }

        /// §2.3, §4: a failed dial is the open failure the `chisel` channel sends, so the
        /// client can answer the SYN with a RST.
        #[tokio::test]
        async fn a_tcp_flow_to_a_closed_port_fails_to_connect() {
            let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let dst = closed.local_addr().unwrap().to_string();
            drop(closed);
            let (_file, ids) = alice_may_reach("tcp-closed", &["127.0.0.1/32"]);
            let (options, _egress) = vpn_server(&ids, crate::log::stderr());
            let (handle, _stop) = set_up(options).await;
            let opened = handle.channel_open_custom(tcp_channel(), &flow(&dst)).await;
            // The OS's own refusal, in Go's wording for this platform (`connect:` on POSIX,
            // `connectex:` on Windows).
            let refused = std::net::TcpStream::connect(&dst).unwrap_err();
            assert_eq!(
                refusal(opened),
                (2, chisel_tunnel::tcp::dial_error_text(&dst, &refused))
            );
        }

        /// §2.4: flows open only after a successful setup, and with a well-formed open.
        #[tokio::test]
        async fn a_tcp_flow_needs_a_setup_and_a_well_formed_open() {
            let (_file, ids) = alice_may_reach("tcp-order", &["10.0.0.0/8"]);
            let (options, _egress) = vpn_server(&ids, crate::log::stderr());
            let (handle, _, _stop) = configured(options, alice(), BOTH).await;
            let opened = handle
                .channel_open_custom(tcp_channel(), &flow("10.0.0.5:443"))
                .await;
            assert_eq!(refusal(opened), (1, "vpn not set up".into()));
            let reply = handle
                .global_request(&setup_request(), b"{}")
                .await
                .unwrap();
            assert!(matches!(reply, GlobalRequestReply::Success(_)), "{reply:?}");
            for bad in [&b"10.0.0.5:443"[..], br#"{"Dst":"example.com:443"}"#] {
                let (code, reason) = refusal(handle.channel_open_custom(tcp_channel(), bad).await);
                assert_eq!(code, 1);
                assert!(reason.starts_with("invalid vpn flow: "), "{reason}");
            }
        }

        /// §7: a reload refuses new flows the narrowed policy does not allow (it also closes
        /// the established ones, `a_reload_closes_the_tcp_flows_…`).
        #[tokio::test]
        async fn a_reload_applies_to_new_flows() {
            let target = echo_server().await;
            let (file, ids) = alice_may_reach("tcp-reload", &["127.0.0.1/32"]);
            let (options, _egress) = vpn_server(&ids, crate::log::stderr());
            let (handle, _stop) = set_up(options).await;
            let channel = handle
                .channel_open_custom(tcp_channel(), &flow(&target.to_string()))
                .await
                .unwrap();
            let mut established = channel.into_stream();
            round_trip(&mut established, b"up").await;
            reload_alice(&file, &ids, Some(&["10.0.0.0/8"]));
            let opened = handle
                .channel_open_custom(tcp_channel(), &flow(&target.to_string()))
                .await;
            assert_eq!(refusal(opened).0, 1);
        }

        fn udp_channel() -> String {
            vpn::wire_name(vpn::UDP, DOMAIN)
        }

        /// A UDP socket that echoes every datagram to its sender.
        async fn udp_echo_server() -> std::net::SocketAddr {
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = socket.local_addr().unwrap();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                while let Ok((n, from)) = socket.recv_from(&mut buf).await {
                    let _ = socket.send_to(&buf[..n], from).await;
                }
            });
            addr
        }

        fn datagrams(list: &[&[u8]]) -> Vec<u8> {
            let mut out = Vec::new();
            for d in list {
                vpn::encode_datagram(d, &mut out);
            }
            out
        }

        /// The next datagram on a `vpn-udp@D` channel, within five seconds.
        async fn next_datagram<S: AsyncReadExt + Unpin>(stream: &mut S) -> Vec<u8> {
            tokio::time::timeout(Duration::from_secs(5), async {
                let mut len = [0u8; 2];
                stream.read_exact(&mut len).await.unwrap();
                let mut payload = vec![0u8; usize::from(u16::from_be_bytes(len))];
                stream.read_exact(&mut payload).await.unwrap();
                payload
            })
            .await
            .expect("a datagram within 5s")
        }

        /// A VPN server whose UDP flows have `udp` limits.
        fn with_udp(options: Options, udp: Limits) -> Options {
            Options { udp, ..options }
        }

        /// §2.3, §4: a UDP flow within policy carries length-framed datagrams both ways
        /// through a connected socket, and is logged with the identity.
        #[tokio::test]
        async fn a_udp_flow_within_policy_carries_datagrams() {
            let target = udp_echo_server().await;
            let (_file, ids) = alice_may_reach("udp", &["127.0.0.1/32"]);
            let (log, lines) = captured();
            let (options, _egress) = vpn_server(&ids, log);
            let (handle, _stop) = set_up(options).await;
            let mut stream = open_udp(&handle, target).await;
            stream
                .write_all(&datagrams(&[b"first", b"second"]))
                .await
                .unwrap();
            assert_eq!(next_datagram(&mut stream).await, b"first");
            assert_eq!(next_datagram(&mut stream).await, b"second");
            let want = format!(
                "vpn: udp flow to {target} for alice (key {})",
                alice().fingerprint
            );
            let lines = lines.lock().unwrap().clone();
            assert!(lines.iter().any(|l| l.contains(&want)), "{lines:#?}");
        }

        /// §7: a UDP flow is limited by the entry's ports and protocol as a TCP flow is: a
        /// `/tcp` entry never opens a UDP flow, and another port is refused.
        #[tokio::test]
        async fn a_udp_flow_is_limited_to_the_ports_and_protocol_of_its_entry() {
            let target = udp_echo_server().await;
            let port = target.port();
            let other = another_port(port);
            let (_file, ids) = alice_may_reach(
                "udp-ports",
                &[
                    &format!("127.0.0.1/32:{port}/udp"),
                    &format!("127.0.0.2/32:{port}/tcp"),
                ],
            );
            let (options, _egress) = vpn_server(&ids, crate::log::stderr());
            let (handle, _stop) = set_up(options).await;
            let mut stream = open_udp(&handle, target).await;
            stream.write_all(&datagrams(&[b"listed"])).await.unwrap();
            assert_eq!(next_datagram(&mut stream).await, b"listed");
            for dst in [format!("127.0.0.1:{other}"), format!("127.0.0.2:{port}")] {
                let opened = handle.channel_open_custom(udp_channel(), &flow(&dst)).await;
                assert_eq!(
                    refusal(opened),
                    (1, format!("vpn flow to {dst} not allowed"))
                );
            }
        }

        /// Alice's identities file, rewritten to allow `allow` (an empty list of identities
        /// when `None`), and reloaded the way the file watcher does.
        fn reload_alice(file: &File, ids: &Identities, allow: Option<&[&str]>) {
            let json = match allow {
                Some(allow) => serde_json::json!(
                    {"alice": {"keys": [alice().line], "vpn": {"allow": allow}}}
                ),
                None => serde_json::json!({}),
            };
            file.rewrite(&json.to_string());
            ids.reload().unwrap();
        }

        /// Alice's `vpn-udp@D` flow to `dst`, open.
        async fn open_udp(
            handle: &client::Handle<Client>,
            dst: std::net::SocketAddr,
        ) -> russh::ChannelStream<russh::client::Msg> {
            handle
                .channel_open_custom(udp_channel(), &flow_bytes(dst))
                .await
                .unwrap()
                .into_stream()
        }

        /// Alice's `vpn-tcp@D` flow to `dst`, open.
        async fn open_tcp(
            handle: &client::Handle<Client>,
            dst: std::net::SocketAddr,
        ) -> russh::ChannelStream<russh::client::Msg> {
            handle
                .channel_open_custom(tcp_channel(), &flow_bytes(dst))
                .await
                .unwrap()
                .into_stream()
        }

        /// Whether `stream` ends (EOF or an error) within a few seconds.
        async fn ends<S: AsyncReadExt + Unpin>(stream: &mut S) -> bool {
            let mut byte = [0u8; 1];
            matches!(
                tokio::time::timeout(Duration::from_secs(5), stream.read(&mut byte)).await,
                Ok(Ok(0) | Err(_))
            )
        }

        async fn logged(lines: &Arc<Mutex<Vec<String>>>, want: &str) -> bool {
            for _ in 0..100 {
                if lines.lock().unwrap().iter().any(|l| l.contains(want)) {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            false
        }

        /// Crs-wwxa.21: a reload that narrows `allow` closes the established TCP flows it no
        /// longer allows, names them in the log, and leaves the flows it still allows.
        #[tokio::test]
        async fn a_reload_closes_the_tcp_flows_the_new_policy_no_longer_allows() {
            let (kept, dropped) = (echo_server().await, echo_server().await);
            let (file, ids) = alice_may_reach("reload-tcp", &["127.0.0.1/32"]);
            let (log, lines) = captured();
            let (options, _egress) = vpn_server(&ids, log);
            let (handle, _stop) = set_up(options).await;
            let open = |dst| open_tcp(&handle, dst);
            let mut kept_stream = open(kept).await;
            let mut dropped_stream = open(dropped).await;
            round_trip(&mut kept_stream, b"before").await;
            round_trip(&mut dropped_stream, b"before").await;
            let only_kept = format!("127.0.0.1/32:{}/tcp", kept.port());
            reload_alice(&file, &ids, Some(&[&only_kept]));
            assert!(
                ends(&mut dropped_stream).await,
                "the narrowed flow stayed open"
            );
            let want = format!(
                "vpn: closed tcp flow to {dropped} for alice (key {}): no longer allowed by its policy (identities reload)",
                alice().fingerprint
            );
            assert!(logged(&lines, &want).await, "{:#?}", lines.lock().unwrap());
            round_trip(&mut kept_stream, b"after").await;
            let all = lines.lock().unwrap().clone();
            assert!(
                !all.iter()
                    .any(|l| l.contains(&format!("closed tcp flow to {kept}"))),
                "{all:#?}"
            );
        }

        /// 0013 §10 with crs-wwxa.21: a reload of the global policy that adds a deny for an
        /// established flow's destination closes that flow too, though `allow` still covers it.
        #[tokio::test]
        async fn a_reload_closes_the_flows_a_new_global_deny_covers() {
            let (kept, denied) = (echo_server().await, echo_server().await);
            let (file, _) = alice_may_reach("reload-deny", &["127.0.0.1/32"]);
            let policy = File::policy("reload-deny-global", "{}");
            let ids = file.load_with_policy(&policy);
            let (log, lines) = captured();
            let (options, _egress) = vpn_server(&ids, log);
            let (handle, _stop) = set_up(options).await;
            let open = |dst| open_tcp(&handle, dst);
            let mut kept_stream = open(kept).await;
            let mut denied_stream = open(denied).await;
            round_trip(&mut kept_stream, b"before").await;
            round_trip(&mut denied_stream, b"before").await;
            policy.rewrite(&format!(r#"{{"deny": ["127.0.0.1:{}"]}}"#, denied.port()));
            ids.reload().unwrap();
            assert!(
                ends(&mut denied_stream).await,
                "the denied flow stayed open"
            );
            let want = format!("vpn: closed tcp flow to {denied} for alice");
            assert!(logged(&lines, &want).await, "{:#?}", lines.lock().unwrap());
            round_trip(&mut kept_stream, b"after").await;
        }

        #[tokio::test]
        async fn a_reload_closes_the_udp_flows_the_new_policy_no_longer_allows() {
            let (kept, dropped) = (udp_echo_server().await, udp_echo_server().await);
            let (file, ids) = alice_may_reach("reload-udp", &["127.0.0.1/32"]);
            let (log, lines) = captured();
            let (options, _egress) = vpn_server(&ids, log);
            let (handle, _stop) = set_up(options).await;
            let open = |dst| open_udp(&handle, dst);
            let mut kept_stream = open(kept).await;
            let mut dropped_stream = open(dropped).await;
            for stream in [&mut kept_stream, &mut dropped_stream] {
                stream.write_all(&datagrams(&[b"before"])).await.unwrap();
                assert_eq!(next_datagram(stream).await, b"before");
            }
            let only_kept = format!("127.0.0.1/32:{}/udp", kept.port());
            reload_alice(&file, &ids, Some(&[&only_kept]));
            assert!(
                ends(&mut dropped_stream).await,
                "the narrowed flow stayed open"
            );
            let want = format!(
                "vpn: closed udp flow to {dropped} for alice (key {}): no longer allowed by its policy (identities reload)",
                alice().fingerprint
            );
            assert!(logged(&lines, &want).await, "{:#?}", lines.lock().unwrap());
            kept_stream
                .write_all(&datagrams(&[b"after"]))
                .await
                .unwrap();
            assert_eq!(next_datagram(&mut kept_stream).await, b"after");
        }

        /// A reload that still allows a flow, even a wider one, leaves it alone.
        #[tokio::test]
        async fn a_reload_that_still_allows_a_flow_leaves_it_open() {
            let target = echo_server().await;
            let (file, ids) = alice_may_reach("reload-keep", &["127.0.0.1/32"]);
            let (options, _egress) = vpn_server(&ids, crate::log::stderr());
            let (handle, _stop) = set_up(options).await;
            let mut stream = handle
                .channel_open_custom(tcp_channel(), &flow_bytes(target))
                .await
                .unwrap()
                .into_stream();
            reload_alice(&file, &ids, Some(&["10.0.0.0/8", "127.0.0.1/32"]));
            tokio::time::sleep(Duration::from_millis(200)).await;
            round_trip(&mut stream, b"still open").await;
        }

        /// 0006 §5: removing the identity closes its session, and so its flows.
        #[tokio::test]
        async fn removing_the_identity_closes_its_flows() {
            let target = echo_server().await;
            let (file, ids) = alice_may_reach("reload-remove", &["127.0.0.1/32"]);
            let (log, lines) = captured();
            let (options, _egress) = vpn_server(&ids, log);
            let (handle, _stop) = set_up(options).await;
            let mut stream = handle
                .channel_open_custom(tcp_channel(), &flow_bytes(target))
                .await
                .unwrap()
                .into_stream();
            round_trip(&mut stream, b"before").await;
            reload_alice(&file, &ids, None);
            assert!(ends(&mut stream).await, "the flow outlived its identity");
            let want = format!(
                "key {} for identity alice was revoked; closing",
                alice().fingerprint
            );
            assert!(logged(&lines, &want).await, "{:#?}", lines.lock().unwrap());
        }

        /// Alice's identities file rewritten with `vpn` as her entry, and reloaded the way the
        /// file watcher does.
        fn reload_alices_vpn(file: &File, ids: &Identities, vpn: serde_json::Value) {
            let json = serde_json::json!({"alice": {"keys": [alice().line], "vpn": vpn}});
            file.rewrite(&json.to_string());
            ids.reload().unwrap();
        }

        /// The owner's end of the next flow the fake owner is asked to open.
        async fn owners_end(fake: &crate::offer_flows::tests::Fake) -> tokio::io::DuplexStream {
            loop {
                if let Some(far) = fake.far.lock().unwrap().pop() {
                    return far;
                }
                tokio::task::yield_now().await;
            }
        }

        /// A hub flow to `dst`: alice's end of it, and the owner's, once open and carrying.
        async fn hub_flow(
            handle: &client::Handle<Client>,
            fake: &crate::offer_flows::tests::Fake,
            dst: &str,
        ) -> (
            russh::ChannelStream<russh::client::Msg>,
            tokio::io::DuplexStream,
        ) {
            let mut near = handle
                .channel_open_custom(tcp_channel(), &flow(dst))
                .await
                .unwrap()
                .into_stream();
            near.write_all(b"ping").await.unwrap();
            let mut far = owners_end(fake).await;
            let mut got = [0u8; 4];
            far.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"ping");
            (near, far)
        }

        /// Alice's hub flows into `lab`'s 10.8.0.0/16 by `reach`, on a server that logs to the
        /// returned lines.
        async fn alice_in_labs_offer(
            tag: &str,
        ) -> (
            File,
            Arc<Identities>,
            Arc<crate::offer_flows::tests::Fake>,
            Arc<Mutex<Vec<String>>>,
            client::Handle<Client>,
            tokio::sync::oneshot::Sender<()>,
        ) {
            let (file, ids, offers, fake) = alice_reaches_labs_offer(
                tag,
                &["10.0.0.0/8"],
                &[serde_json::json!({"from": "lab", "to": "10.8.0.0/16"})],
            );
            let (log, lines) = captured();
            let (mut options, _egress) = vpn_server(&ids, log);
            options.vpn_offers = Some(offers);
            let (handle, stop) = set_up(options).await;
            (file, ids, fake, lines, handle, stop)
        }

        /// The log line of a hub flow to `dst` that a reload closed.
        fn hub_closed(dst: &str) -> String {
            format!(
                "vpn: closed tcp flow to {dst} for alice (key {}) via lab: no longer allowed by its policy (identities reload)",
                alice().fingerprint
            )
        }

        /// Crs-2hc2, 0013 §6: a reload that removes the `reach` rule closes the hub flow it
        /// admitted, though `allow` still covers the destination (an owned offer is never
        /// egress), and logs it once with the owner.
        #[tokio::test]
        async fn a_reload_that_removes_the_reach_rule_closes_the_hub_flow() {
            let (file, ids, fake, lines, handle, _stop) = alice_in_labs_offer("hub-unreach").await;
            let (mut near, mut far) = hub_flow(&handle, &fake, "10.8.1.5:22").await;
            reload_alices_vpn(&file, &ids, serde_json::json!({"allow": ["10.0.0.0/8"]}));
            assert!(ends(&mut near).await, "the hub flow stayed open");
            assert!(ends(&mut far).await, "the owner's end stayed open");
            let want = hub_closed("10.8.1.5:22");
            assert!(logged(&lines, &want).await, "{:#?}", lines.lock().unwrap());
            let all = lines.lock().unwrap().clone();
            assert_eq!(
                all.iter().filter(|l| l.contains(&want)).count(),
                1,
                "{all:#?}"
            );
        }

        /// Crs-2hc2: a reload that narrows the `reach` rule closes only the hub flows now
        /// outside it.
        #[tokio::test]
        async fn a_reload_that_narrows_the_reach_rule_closes_only_the_flows_outside_it() {
            let (file, ids, fake, lines, handle, _stop) = alice_in_labs_offer("hub-narrow").await;
            let (mut kept, mut kept_far) = hub_flow(&handle, &fake, "10.8.1.5:22").await;
            let (mut dropped, _dropped_far) = hub_flow(&handle, &fake, "10.8.2.5:22").await;
            reload_alices_vpn(
                &file,
                &ids,
                serde_json::json!({"allow": ["10.0.0.0/8"],
                    "reach": [{"from": "lab", "to": "10.8.1.0/24"}]}),
            );
            assert!(
                ends(&mut dropped).await,
                "the narrowed hub flow stayed open"
            );
            assert!(
                logged(&lines, &hub_closed("10.8.2.5:22")).await,
                "{:#?}",
                lines.lock().unwrap()
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
            kept.write_all(b"still").await.unwrap();
            let mut got = [0u8; 5];
            kept_far.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"still");
            let all = lines.lock().unwrap().clone();
            assert!(
                !all.iter()
                    .any(|l| l.contains("closed tcp flow to 10.8.1.5:22")),
                "{all:#?}"
            );
        }

        /// Crs-2hc2: a reload that adds a `deny` covering a hub flow closes it, and names the
        /// rule.
        #[tokio::test]
        async fn a_reload_that_adds_a_deny_closes_the_hub_flow() {
            let (file, ids, fake, lines, handle, _stop) = alice_in_labs_offer("hub-deny").await;
            let (mut near, _far) = hub_flow(&handle, &fake, "10.8.1.5:22").await;
            reload_alices_vpn(
                &file,
                &ids,
                serde_json::json!({"allow": ["10.0.0.0/8"],
                    "reach": [{"from": "lab", "to": "10.8.0.0/16"}],
                    "deny": ["10.8.1.5/32"]}),
            );
            assert!(ends(&mut near).await, "the denied hub flow stayed open");
            let want = format!("{}: deny[0]", hub_closed("10.8.1.5:22"));
            assert!(logged(&lines, &want).await, "{:#?}", lines.lock().unwrap());
        }

        /// Crs-2hc2: a reload that still lets the `reach` rule admit a hub flow leaves it up,
        /// even when it takes away the `allow` that covered the same prefix: hub flows are
        /// judged by `reach`, never by `allow`.
        #[tokio::test]
        async fn a_reload_that_still_reaches_a_hub_flow_leaves_it_open() {
            let (file, ids, fake, lines, handle, _stop) = alice_in_labs_offer("hub-keep").await;
            let (mut near, mut far) = hub_flow(&handle, &fake, "10.8.1.5:22").await;
            reload_alices_vpn(
                &file,
                &ids,
                serde_json::json!({"allow": ["192.0.2.0/24"],
                    "reach": [{"from": "lab", "to": "10.8.0.0/16"}]}),
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
            near.write_all(b"still").await.unwrap();
            let mut got = [0u8; 5];
            far.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"still");
            let all = lines.lock().unwrap().clone();
            assert!(
                !all.iter().any(|l| l.contains("closed tcp flow")),
                "{all:#?}"
            );
        }

        /// Crs-2hc2: ending the consumer's session ends its hub flows at the owner too, and a
        /// reload after that closes (and logs) nothing.
        #[tokio::test]
        async fn ending_the_session_ends_its_hub_flows() {
            let (file, ids, fake, lines, handle, stop) = alice_in_labs_offer("hub-end").await;
            let (near, mut far) = hub_flow(&handle, &fake, "10.8.1.5:22").await;
            drop(near);
            handle
                .disconnect(russh::Disconnect::ByApplication, "", "en")
                .await
                .unwrap();
            drop((handle, stop));
            assert!(ends(&mut far).await, "the owner's end outlived the session");
            reload_alices_vpn(&file, &ids, serde_json::json!({"allow": ["10.0.0.0/8"]}));
            tokio::time::sleep(Duration::from_millis(200)).await;
            let all = lines.lock().unwrap().clone();
            assert!(
                !all.iter().any(|l| l.contains("closed tcp flow")),
                "{all:#?}"
            );
        }

        /// [`alice_in_labs_offer`] under the global policy file `global` (0013 §10), which the
        /// test may rewrite and reload.
        async fn alice_in_labs_offer_under(
            tag: &str,
            global: &str,
        ) -> (
            File,
            File,
            Arc<Identities>,
            Arc<crate::offer_flows::tests::Fake>,
            Arc<Mutex<Vec<String>>>,
            client::Handle<Client>,
            tokio::sync::oneshot::Sender<()>,
        ) {
            let file = File::new(
                &format!("session-vpn-{tag}"),
                &serde_json::json!({"alice": {"keys": [alice().line], "vpn": {
                    "allow": ["10.0.0.0/8"],
                    "reach": [{"from": "lab", "to": "10.8.0.0/16"}]}}}),
            );
            let policy = File::policy(&format!("session-vpn-{tag}-global"), global);
            let ids = file.load_with_policy(&policy);
            let (offers, fake, attached) = crate::offer_flows::tests::offering(&[], 8);
            std::mem::forget(attached);
            let (log, lines) = captured();
            let (mut options, _egress) = vpn_server(&ids, log);
            options.vpn_offers = Some(Arc::new(offers));
            let (handle, stop) = set_up(options).await;
            (file, policy, ids, fake, lines, handle, stop)
        }

        /// Crs-fu28, 0013 §10 (T-RVPN-10): a global deny that matches the consumer refuses a
        /// hub flow, as it refuses the same destination by egress; the owner is never asked.
        #[tokio::test]
        async fn a_global_deny_refuses_a_new_hub_flow() {
            let (_file, _policy, _ids, fake, lines, handle, _stop) = alice_in_labs_offer_under(
                "hub-global-deny",
                r#"{"deny": [{"from": "alice", "to": "10.8.1.5/32"}]}"#,
            )
            .await;
            let opened = handle
                .channel_open_custom(tcp_channel(), &flow("10.8.1.5:22"))
                .await;
            assert_eq!(
                refusal(opened),
                (1, "vpn flow to 10.8.1.5:22 not allowed".into())
            );
            assert!(fake.opened.lock().unwrap().is_empty());
            let want = "Denied tcp flow to 10.8.1.5:22 for alice";
            assert!(logged(&lines, want).await, "{:#?}", lines.lock().unwrap());
            assert!(
                lines
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|l| l.contains("global deny[0]")),
                "{:#?}",
                lines.lock().unwrap()
            );
        }

        /// Crs-fu28: a reload that adds a global deny closes a live hub flow it covers, and
        /// names the global rule.
        #[tokio::test]
        async fn a_reload_that_adds_a_global_deny_closes_the_hub_flow() {
            let (_file, policy, ids, fake, lines, handle, _stop) =
                alice_in_labs_offer_under("hub-global-reload", "{}").await;
            let (mut near, _far) = hub_flow(&handle, &fake, "10.8.1.5:22").await;
            policy.rewrite(r#"{"deny": ["10.8.1.5/32"]}"#);
            ids.reload().unwrap();
            assert!(
                ends(&mut near).await,
                "the globally denied hub flow stayed open"
            );
            let want = format!("{}: global deny[0]", hub_closed("10.8.1.5:22"));
            assert!(logged(&lines, &want).await, "{:#?}", lines.lock().unwrap());
        }

        /// Crs-fu28: a global deny's `from` names the consumer, never the owner: one that
        /// matches only the owner leaves the hub flow alone.
        #[tokio::test]
        async fn a_global_deny_from_the_owner_does_not_refuse_the_consumer() {
            let (_file, _policy, _ids, fake, _lines, handle, _stop) = alice_in_labs_offer_under(
                "hub-global-owner",
                r#"{"deny": [{"from": "lab", "to": "10.8.0.0/16"}]}"#,
            )
            .await;
            let (mut near, mut far) = hub_flow(&handle, &fake, "10.8.1.5:22").await;
            round_trip_via(&mut near, &mut far, b"carried").await;
        }

        /// Crs-fu28, 0013 §10 step 4: a global allow list gates hub flows as it gates egress,
        /// matched against the consumer: a flow outside it is refused, one inside it routed.
        #[tokio::test]
        async fn a_global_allow_list_gates_hub_flows_by_the_consumer() {
            let (_file, _policy, _ids, fake, _lines, handle, _stop) = alice_in_labs_offer_under(
                "hub-global-allow",
                r#"{"allow": [{"from": "alice", "to": "10.8.1.0/24"}]}"#,
            )
            .await;
            let outside = handle
                .channel_open_custom(tcp_channel(), &flow("10.8.2.5:22"))
                .await;
            assert_eq!(
                refusal(outside),
                (1, "vpn flow to 10.8.2.5:22 not allowed".into())
            );
            assert!(fake.opened.lock().unwrap().is_empty());
            let (mut near, mut far) = hub_flow(&handle, &fake, "10.8.1.5:22").await;
            round_trip_via(&mut near, &mut far, b"inside").await;
        }

        /// That `want` is logged, and, a moment later, still exactly once: a late duplicate,
        /// from a sweep or a re-check that closed the flow again, would show by then.
        async fn logged_once(lines: &Arc<Mutex<Vec<String>>>, want: &str) {
            assert!(logged(lines, want).await, "{:#?}", lines.lock().unwrap());
            tokio::time::sleep(Duration::from_millis(200)).await;
            let all = lines.lock().unwrap().clone();
            assert_eq!(
                all.iter().filter(|l| l.contains(want)).count(),
                1,
                "{all:#?}"
            );
        }

        /// Crs-93d9: open a flow with `open` while its destination `dst` is held at `stage`
        /// (its registration, or its dial), run `reload` while it waits there, and let it go on
        /// only once the reload's sweep has logged `swept` (a witness flow it closed): the
        /// reload lands between the flow's policy read and that stage.
        async fn admitted_across_a_reload<S>(
            lines: &Arc<Mutex<Vec<String>>>,
            stage: crate::vpn::gate::Stage,
            dst: std::net::SocketAddr,
            swept: &str,
            open: impl std::future::Future<Output = S>,
            reload: impl FnOnce(),
        ) -> S {
            let mut gate = crate::vpn::gate::hold(dst, stage);
            let steps = async move {
                gate.reached().await;
                reload();
                assert!(logged(lines, swept).await, "{:#?}", lines.lock().unwrap());
                gate.release();
            };
            tokio::join!(open, steps).0
        }

        /// Crs-93d9: an egress flow whose policy was read before a reload, but that
        /// registers after the reload's sweep, is still closed when the new policy refuses
        /// it, and logged once.
        #[tokio::test]
        async fn a_reload_during_an_egress_flows_admission_closes_it() {
            let (witness, late) = (echo_server().await, echo_server().await);
            let (file, ids) = alice_may_reach("race-egress", &["127.0.0.1/32"]);
            let (log, lines) = captured();
            let (options, _egress) = vpn_server(&ids, log);
            let (handle, _stop) = set_up(options).await;
            let mut witness_stream = open_tcp(&handle, witness).await;
            round_trip(&mut witness_stream, b"before").await;
            let mut stream = admitted_across_a_reload(
                &lines,
                Stage::Register,
                late,
                &format!("closed tcp flow to {witness} for alice"),
                open_tcp(&handle, late),
                || reload_alice(&file, &ids, Some(&["10.0.0.0/8"])),
            )
            .await;
            assert!(ends(&mut stream).await, "the late egress flow stayed open");
            logged_once(&lines, &format!("vpn: closed tcp flow to {late} for alice")).await;
        }

        /// A listener that accepts and drops every connection, and how many it has accepted.
        async fn counting_listener() -> (std::net::SocketAddr, Arc<AtomicUsize>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let accepted = Arc::new(AtomicUsize::new(0));
            let count = accepted.clone();
            tokio::spawn(async move {
                while listener.accept().await.is_ok() {
                    count.fetch_add(1, Ordering::SeqCst);
                }
            });
            (addr, accepted)
        }

        /// Crs-93d9, review of PR 480: an egress TCP flow that a reload refuses after its
        /// policy read but before its dial is refused and never connects to the destination
        /// the reload just forbade, and the refusal is logged once.
        #[tokio::test]
        async fn a_reload_before_an_egress_flows_dial_refuses_it_unconnected() {
            let witness = echo_server().await;
            let (late, accepted) = counting_listener().await;
            let (file, ids) = alice_may_reach("race-egress-dial", &["127.0.0.1/32"]);
            let (log, lines) = captured();
            let (options, _egress) = vpn_server(&ids, log);
            let (handle, _stop) = set_up(options).await;
            let mut witness_stream = open_tcp(&handle, witness).await;
            round_trip(&mut witness_stream, b"before").await;
            let opened = admitted_across_a_reload(
                &lines,
                Stage::Dial,
                late,
                &format!("closed tcp flow to {witness} for alice"),
                handle.channel_open_custom(tcp_channel(), &flow_bytes(late)),
                || reload_alice(&file, &ids, Some(&["10.0.0.0/8"])),
            )
            .await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert_eq!(
                accepted.load(Ordering::SeqCst),
                0,
                "the refused flow connected to its destination"
            );
            assert_eq!(
                refusal(opened),
                (1, format!("vpn flow to {late} not allowed"))
            );
            let want = format!(
                "vpn: Denied tcp flow to {late} for alice (key {}) (identities reload): ",
                alice().fingerprint
            );
            logged_once(&lines, &want).await;
        }

        /// Crs-93d9: the same interleaving for a UDP egress flow.
        #[tokio::test]
        async fn a_reload_during_a_udp_flows_admission_closes_it() {
            let (witness, late) = (udp_echo_server().await, udp_echo_server().await);
            let (file, ids) = alice_may_reach("race-udp", &["127.0.0.1/32"]);
            let (log, lines) = captured();
            let (options, _egress) = vpn_server(&ids, log);
            let (handle, _stop) = set_up(options).await;
            let open = |dst| open_udp(&handle, dst);
            let mut witness_stream = open(witness).await;
            witness_stream
                .write_all(&datagrams(&[b"before"]))
                .await
                .unwrap();
            assert_eq!(next_datagram(&mut witness_stream).await, b"before");
            let mut stream = admitted_across_a_reload(
                &lines,
                Stage::Register,
                late,
                &format!("closed udp flow to {witness} for alice"),
                open(late),
                || reload_alice(&file, &ids, Some(&["10.0.0.0/8"])),
            )
            .await;
            assert!(ends(&mut stream).await, "the late udp flow stayed open");
            logged_once(&lines, &format!("vpn: closed udp flow to {late} for alice")).await;
        }

        /// Crs-93d9: an egress flow admitted across a reload that still allows it survives.
        #[tokio::test]
        async fn a_reload_during_an_egress_flows_admission_that_allows_it_leaves_it_open() {
            let (witness, late) = (echo_server().await, echo_server().await);
            let (file, ids) = alice_may_reach("race-egress-keep", &["127.0.0.1/32"]);
            let (log, lines) = captured();
            let (options, _egress) = vpn_server(&ids, log);
            let (handle, _stop) = set_up(options).await;
            let mut witness_stream = open_tcp(&handle, witness).await;
            round_trip(&mut witness_stream, b"before").await;
            let only_late = format!("127.0.0.1/32:{}/tcp", late.port());
            let mut stream = admitted_across_a_reload(
                &lines,
                Stage::Register,
                late,
                &format!("closed tcp flow to {witness} for alice"),
                open_tcp(&handle, late),
                || reload_alice(&file, &ids, Some(&[&only_late])),
            )
            .await;
            round_trip(&mut stream, b"still allowed").await;
            let all = lines.lock().unwrap().clone();
            assert!(
                !all.iter()
                    .any(|l| l.contains(&format!("closed tcp flow to {late}"))),
                "{all:#?}"
            );
        }

        /// Crs-93d9: a hub flow whose reach was decided before a reload, but that registers
        /// after the reload's sweep, is still closed when the new policy refuses it, and
        /// logged once with its owner.
        #[tokio::test]
        async fn a_reload_during_a_hub_flows_admission_closes_it() {
            let (file, ids, fake, lines, handle, _stop) = alice_in_labs_offer("race-hub").await;
            let (_witness, _witness_far) = hub_flow(&handle, &fake, "10.8.1.5:9301").await;
            let late: std::net::SocketAddr = "10.8.2.5:9302".parse().unwrap();
            let mut near = admitted_across_a_reload(
                &lines,
                Stage::Register,
                late,
                &hub_closed("10.8.1.5:9301"),
                open_tcp(&handle, late),
                || reload_alices_vpn(&file, &ids, serde_json::json!({"allow": ["10.0.0.0/8"]})),
            )
            .await;
            assert!(ends(&mut near).await, "the late hub flow stayed open");
            logged_once(&lines, &hub_closed("10.8.2.5:9302")).await;
        }

        /// Crs-93d9: a hub flow admitted across a reload that still reaches it survives.
        #[tokio::test]
        async fn a_reload_during_a_hub_flows_admission_that_reaches_it_leaves_it_open() {
            let (file, ids, fake, lines, handle, _stop) =
                alice_in_labs_offer("race-hub-keep").await;
            let (_witness, _witness_far) = hub_flow(&handle, &fake, "10.8.1.5:9303").await;
            let late: std::net::SocketAddr = "10.8.2.5:9304".parse().unwrap();
            let mut near = admitted_across_a_reload(
                &lines,
                Stage::Register,
                late,
                &hub_closed("10.8.1.5:9303"),
                open_tcp(&handle, late),
                || {
                    reload_alices_vpn(
                        &file,
                        &ids,
                        serde_json::json!({"allow": ["10.0.0.0/8"],
                            "reach": [{"from": "lab", "to": "10.8.2.0/24"}]}),
                    )
                },
            )
            .await;
            let mut far = owners_end(&fake).await;
            round_trip_via(&mut near, &mut far, b"still reached").await;
            let all = lines.lock().unwrap().clone();
            assert!(
                !all.iter()
                    .any(|l| l.contains("closed tcp flow to 10.8.2.5:9304")),
                "{all:#?}"
            );
        }

        /// Write `text` at `near` and read it at `far`.
        async fn round_trip_via<A, B>(near: &mut A, far: &mut B, text: &[u8])
        where
            A: AsyncWriteExt + Unpin,
            B: AsyncReadExt + Unpin,
        {
            near.write_all(text).await.unwrap();
            let mut got = vec![0u8; text.len()];
            far.read_exact(&mut got).await.unwrap();
            assert_eq!(got, text);
        }

        /// §7: the same policy check as TCP flows, logged as a UDP flow.
        #[tokio::test]
        async fn a_udp_flow_outside_policy_is_refused() {
            let (_file, ids) = alice_may_reach("udp-deny", &["10.0.0.0/8", "0.0.0.0/0"]);
            let (log, lines) = captured();
            let (options, _egress) = vpn_server(&ids, log);
            let (handle, _stop) = set_up(options).await;
            for dst in ["169.254.169.254:53", "127.0.0.1:53"] {
                let opened = handle.channel_open_custom(udp_channel(), &flow(dst)).await;
                assert_eq!(
                    refusal(opened),
                    (1, format!("vpn flow to {dst} not allowed"))
                );
            }
            let want = format!(
                "vpn: Denied udp flow to 169.254.169.254:53 for alice (key {}) (policy)",
                alice().fingerprint
            );
            let lines = lines.lock().unwrap().clone();
            assert!(lines.iter().any(|l| l.contains(&want)), "{lines:#?}");
        }

        /// §2.3: a datagram over `CHISEL_UDP_MAX_SIZE` is dropped, and the flow goes on.
        #[tokio::test]
        async fn an_oversized_datagram_is_dropped_and_the_flow_goes_on() {
            let target = udp_echo_server().await;
            let (_file, ids) = alice_may_reach("udp-size", &["127.0.0.1/32"]);
            let (options, _egress) = vpn_server(&ids, crate::log::stderr());
            let udp = Limits {
                max_size: 8,
                ..Limits::default()
            };
            let (handle, _stop) = set_up(with_udp(options, udp)).await;
            let mut stream = open_udp(&handle, target).await;
            stream
                .write_all(&datagrams(&[b"too long!", b"fits"]))
                .await
                .unwrap();
            assert_eq!(next_datagram(&mut stream).await, b"fits");
        }

        /// §1, B-163: a flow with no traffic for `CHISEL_UDP_DEADLINE` closes, and its counts
        /// are logged.
        #[tokio::test]
        async fn an_idle_udp_flow_closes_after_the_deadline() {
            let target = udp_echo_server().await;
            let (_file, ids) = alice_may_reach("udp-idle", &["127.0.0.1/32"]);
            let (log, lines) = captured();
            let (options, _egress) = vpn_server(&ids, log);
            let udp = Limits {
                deadline: Duration::from_millis(300),
                ..Limits::default()
            };
            let (handle, _stop) = set_up(with_udp(options, udp)).await;
            let mut stream = open_udp(&handle, target).await;
            stream.write_all(&datagrams(&[b"ping"])).await.unwrap();
            assert_eq!(next_datagram(&mut stream).await, b"ping");
            let mut rest = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest))
                .await
                .expect("the idle flow closes")
                .unwrap();
            assert!(rest.is_empty(), "{rest:?}");
            let want = format!("vpn: udp flow to {target} closed (sent 1, received 1, dropped 0)");
            let lines = lines.lock().unwrap().clone();
            assert!(lines.iter().any(|l| l.contains(&want)), "{lines:#?}");
        }

        /// §4: at most `CHISEL_UDP_MAX_CONNS` UDP flows per session; one more is refused as
        /// a resource shortage.
        #[tokio::test]
        async fn udp_flows_are_capped_per_session() {
            let target = udp_echo_server().await;
            let (_file, ids) = alice_may_reach("udp-cap", &["127.0.0.1/32"]);
            let (options, _egress) = vpn_server(&ids, crate::log::stderr());
            let udp = Limits {
                max_conns: 1,
                ..Limits::default()
            };
            let (handle, _stop) = set_up(with_udp(options, udp)).await;
            let open = flow(&target.to_string());
            let _first = handle
                .channel_open_custom(udp_channel(), &open)
                .await
                .unwrap();
            let (code, reason) = refusal(handle.channel_open_custom(udp_channel(), &open).await);
            assert_eq!(code, 4);
            assert!(reason.contains("CHISEL_UDP_MAX_CONNS"), "{reason}");
        }

        /// §4: when the client disconnects with its packet channel still open, the session
        /// is dropped, and the packet channel's closing counts are still logged.
        #[tokio::test]
        async fn a_disconnect_logs_the_packet_channels_closing_counts() {
            let (_file, ids) = identities("close-counts");
            let (log, lines) = captured();
            let (options, mut egress) = vpn_server(&ids, log);
            let (handle, _, _stop) = configured(options, alice(), BOTH).await;
            let reply = handle
                .global_request(&setup_request(), b"{}")
                .await
                .unwrap();
            assert!(matches!(reply, GlobalRequestReply::Success(_)), "{reply:?}");
            let channel = handle
                .channel_open_custom(packets_channel(), b"")
                .await
                .unwrap();
            let mut stream = channel.into_stream();
            let ping = ipv4(ICMP, [10, 0, 0, 5]);
            stream
                .write_all(&frames(&[ipv4(ICMP, [8, 8, 8, 8]), ping.clone()]))
                .await
                .unwrap();
            assert_eq!(egress.next().await, Some(ping));
            // The channel stays open: it is the session that goes away.
            handle
                .disconnect(russh::Disconnect::ByApplication, "", "en")
                .await
                .unwrap();
            let want = "vpn: packet channel closed (sent 1, received 0, dropped 1)";
            for _ in 0..100 {
                if lines.lock().unwrap().iter().any(|l| l.contains(want)) {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            panic!("no closing counts logged: {:#?}", lines.lock().unwrap());
        }

        /// §2.2, §7: after setup, packets within policy reach the egress, its packets reach
        /// the client, and there is one packet channel per session.
        #[tokio::test]
        async fn packets_flow_between_client_and_egress() {
            let (_file, ids) = identities("flow");
            let (options, mut egress) = vpn_server(&ids, crate::log::stderr());
            let (handle, _, _stop) = configured(options, alice(), BOTH).await;
            let reply = handle
                .global_request(&setup_request(), b"{}")
                .await
                .unwrap();
            assert!(matches!(reply, GlobalRequestReply::Success(_)), "{reply:?}");
            let channel = handle
                .channel_open_custom(packets_channel(), b"")
                .await
                .unwrap();
            let mut stream = channel.into_stream();
            let ping = ipv4(ICMP, [10, 0, 0, 5]);
            stream
                .write_all(&frames(&[ipv4(ICMP, [8, 8, 8, 8]), ping.clone()]))
                .await
                .unwrap();
            assert_eq!(egress.next().await, Some(ping));
            let pong = ipv4(ICMP, [100, 64, 0, 1]);
            egress.answer.send(pong.clone()).await.unwrap();
            let mut got = vec![0u8; 4 + pong.len()];
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(got, frames(&[pong]));
            let second = handle.channel_open_custom(packets_channel(), b"").await;
            assert!(
                second.is_err(),
                "a second packet channel opened: {second:?}"
            );
        }

        /// 0013 §8, crs-ibks: with offers on, a ping into an offerable prefix is dropped at the
        /// session's packet channel, inside the allow or not; one to another allowed address
        /// still reaches the egress.
        #[tokio::test]
        async fn a_ping_into_an_offerable_prefix_never_reaches_the_egress() {
            let (_file, ids) = identities("offered-ping");
            let (mut options, mut egress) = vpn_server(&ids, crate::log::stderr());
            let offers = Arc::new(crate::vpn::Offers::new(
                Duration::from_secs(600),
                chisel_core::offers::Limits::default(),
            ));
            offers.set_reserved(vec!["10.8.0.0/16".parse().unwrap()]);
            options.vpn_offers = Some(offers);
            let (handle, _, _stop) = configured(options, alice(), BOTH).await;
            handle
                .global_request(&setup_request(), b"{}")
                .await
                .unwrap();
            let channel = handle
                .channel_open_custom(packets_channel(), b"")
                .await
                .unwrap();
            let mut stream = channel.into_stream();
            let ping = ipv4(ICMP, [10, 0, 0, 5]);
            stream
                .write_all(&frames(&[ipv4(ICMP, [10, 8, 0, 5]), ping.clone()]))
                .await
                .unwrap();
            assert_eq!(egress.next().await, Some(ping));
        }
    }
}
