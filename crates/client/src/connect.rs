//! One client session: WebSocket, SSH, `config` handshake, then local listeners.

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant};

use chisel_core::BUILD_VERSION;
use chisel_core::config::Config;
use chisel_core::extensions::{Extensions, Negotiation, Offer, Outcome, read_answer};
use chisel_core::keys::{
    FingerprintMatch, fingerprint_sha256, legacy_md5_notice, verify_fingerprint,
};
use chisel_core::remote::{Remote, decode_remote};
use chisel_core::users::parse_auth;
use chisel_tunnel::ssh::prohibited;
use chisel_tunnel::stats::{
    ConnCount, Counted, Traffic, Unopened, copy_one_way, pipe_remote, pipe_remote_with,
};
use chisel_tunnel::tcp::OpErrors;
use chisel_tunnel::{ws_upgrade, ws_upgrade_tls_with};

use crate::negotiated::Negotiated;
use russh::client::{self, ChannelOpenHandle, Handle, Msg};
use russh::keys::PublicKeyOrCertificate;
use russh::{Channel, ChannelStream, GlobalRequestReply};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinSet;

use crate::log::{debug, info};
use crate::mappings::Mappings;
use crate::proxy::Proxy;
use crate::quic::State as QuicState;
use crate::retry::{Backoff, Retry, exhausted};
use crate::reverse::{self, Exit, Target};
use crate::server_url::ServerUrl;
use crate::status::{HostKey, HostKeySlot, Publisher, Status};
use crate::vpn::Vpn;
use chisel_core::duration::format_duration;
use chisel_core::log::Logger;
use chisel_tunnel::quic::{Duplex, open_over};

/// Go's tunnel `connStats`: numbers the connections the server opens to this client (`R:`).
pub(crate) static CONNS: ConnCount = ConnCount::new();

/// Why the host key was refused, shared with the caller since russh only reports "unknown key".
type Rejection = Arc<Mutex<Option<String>>>;

/// Why the session ended, when it was not a clean close; set by russh's `disconnected` callback.
type Cause = Arc<Mutex<Option<String>>>;

/// Resolves when the session ends, with the reason if it was not a clean close; and the key
/// exchanges the connection agreed.
type Ended = (oneshot::Receiver<()>, Cause, Negotiated);

/// The SSH key exchange the handshake agreed, set by russh's `kex_done` callback.
type Kex = Arc<Mutex<Option<String>>>;
/// The `SHA256:` fingerprint of the host key the handshake reached, once it has.
pub(crate) type Reached = Arc<Mutex<Option<String>>>;

/// The current connection's key exchanges: `None` while (re)connecting.
pub(crate) type Agreement = Mutex<Option<Negotiated>>;

/// Why a handshake failed, for the report: russh's own text, and with `--require-pq` a note
/// when no common key exchange is the reason, since that is the switch doing its job.
fn refusal_text(error: &russh::Error, require_pq: bool) -> String {
    let text = error.to_string();
    match error {
        russh::Error::NoCommonAlgo {
            kind: russh::AlgorithmKind::Kex,
            ..
        } if require_pq => {
            format!("{text} (--require-pq: the server offers no post-quantum key exchange)")
        }
        _ => text,
    }
}

/// Go's `ssh.NewClientConn` failure text (`client_connect.go:108-120`).
fn handshake_failed(cause: impl std::fmt::Display) -> String {
    format!("ssh: handshake failed: {cause}")
}

/// [`handshake_failed`], also logged the way Go's `connectionOnce` does before it returns it.
fn log_handshake_failed(log: &Logger, cause: impl std::fmt::Display) -> String {
    let text = handshake_failed(cause);
    info!(log, "{text}");
    text
}

/// The text Go logs for a session that ended with `err`, or `None` when Go sees a plain
/// `io.EOF` (a clean close, which it does not report).
fn disconnect_cause(err: &russh::Error) -> Option<String> {
    match err {
        russh::Error::Disconnect | russh::Error::HUP => None,
        russh::Error::IO(e) => io_cause(e),
        other => Some(other.to_string()),
    }
}

/// Go's wording for an I/O failure found anywhere in `err`'s source chain: the OS text as
/// Go's errno prints it on this platform (`connection reset by peer`; on Windows
/// `An existing connection was forcibly closed by the remote host.`).
fn io_cause(err: &(dyn std::error::Error + 'static)) -> Option<String> {
    let mut cur = Some(err);
    while let Some(e) = cur {
        // A failed call on the server connection: Go's `*net.OpError`, with both ends.
        if let Some(op) = e.downcast_ref::<chisel_tunnel::tcp::OpError>() {
            return Some(op.to_string());
        }
        let io = e.downcast_ref::<std::io::Error>();
        // An `io::Error::other(inner)` wrapper only names its cause through `get_ref`.
        if let Some(inner) = io.and_then(std::io::Error::get_ref) {
            cur = Some(inner);
            continue;
        }
        if let Some(io) = io {
            if io.kind() == std::io::ErrorKind::UnexpectedEof {
                return None;
            }
            return Some(chisel_core::errno::go_errno_text(io));
        }
        cur = e.source();
    }
    Some(err.to_string())
}

pub(crate) struct Handler {
    fingerprint: String,
    rejection: Rejection,
    /// Where the presented host key goes, for [`crate::Client::host_key`]; `None` on a jump hop.
    host_key: Option<HostKeySlot>,
    /// Where the host key's fingerprint goes, for a caller that checks it itself.
    reached: Option<Reached>,
    /// What this client does for the server's `chisel` channels.
    exit: Exit,
    /// Why the session ended, for the retry loop's `Connection error` line.
    cause: Cause,
    /// The key exchange the handshake agreed, read once the session is up.
    kex: Kex,
    /// Whether the key exchange is logged as an info line (extension mode) or a debug one.
    announce: bool,
    /// The client handle's logger; the handler runs on russh's own task.
    log: Logger,
    /// Dropped with the handler, i.e. when russh's session task ends, however it ends.
    _closed: oneshot::Sender<()>,
    /// The dynamic mappings, whose reverse connections the server opens (decision 0011).
    mappings: Option<Arc<Mappings>>,
    /// The VPN, whose offers the server opens flows into (decision 0013).
    vpn: Option<Arc<Vpn>>,
    /// The agreed extensions of the extension API (decision 0016); `None`: none enabled.
    #[cfg(feature = "ext")]
    ext: Option<watch::Receiver<crate::ext::Gate>>,
}

impl Handler {
    /// The extensions that own the SSH name `wire`, once the session has agreed them. Only a
    /// `<name>@<domain>` can be theirs.
    #[cfg(feature = "ext")]
    async fn extensions_for(&mut self, wire: &str) -> Option<Arc<chisel_core::ext::Session>> {
        if !wire.contains('@') {
            return None;
        }
        crate::ext::agreed(self.ext.as_mut()?).await
    }
}

impl client::Handler for Handler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let blob = host_key_blob(key).map_err(|_| russh::Error::UnknownKey)?;
        if let (Some(reached), PublicKeyOrCertificate::PublicKey { key, .. }) = (&self.reached, key)
        {
            *reached.lock().unwrap() = Some(chisel_core::identities::fingerprint(key));
        }
        if let Some(notice) = legacy_md5_notice(&self.fingerprint, &blob) {
            info!(self.log, "{notice}");
        }
        let verdict = verify_fingerprint(&self.fingerprint, &blob);
        if let Some(slot) = &self.host_key {
            *slot.lock().unwrap() = Some(HostKey {
                fingerprint: fingerprint_sha256(&blob),
                accepted: verdict.is_ok(),
            });
        }
        match verdict {
            Ok(matched) => {
                log_match(&self.log, &blob, &matched);
                Ok(true)
            }
            Err(msg) => {
                *self.rejection.lock().unwrap() = Some(msg);
                Ok(false)
            }
        }
    }

    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &russh::Names,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        // The initial exchange only: a rekey keeps the connection's first record.
        let mut slot = self.kex.lock().unwrap();
        if slot.is_none() {
            let name = names.kex.as_ref().to_owned();
            if self.announce {
                info!(self.log, "SSH key exchange: {name}");
            } else {
                debug!(self.log, "SSH key exchange: {name}");
            }
            *slot = Some(name);
        }
        Ok(())
    }

    async fn disconnected(
        &mut self,
        reason: client::DisconnectReason<Self::Error>,
    ) -> Result<(), Self::Error> {
        match reason {
            client::DisconnectReason::ReceivedDisconnect(_) => Ok(()),
            client::DisconnectReason::Error(e) => {
                *self.cause.lock().unwrap() = disconnect_cause(&e);
                Err(e)
            }
        }
    }

    /// The server's keepalive `ping` is answered with `pong`, as Go's tunnel does on both
    /// sides (`handleSSHRequests`, `tunnel_out_ssh.go:18-27`). Other requests are logged and
    /// refused.
    async fn global_request_unknown(
        &mut self,
        name: &str,
        _data: &[u8],
        _session: &mut client::Session,
    ) -> Result<GlobalRequestReply, Self::Error> {
        if name == "ping" {
            return Ok(GlobalRequestReply::Success(b"pong".to_vec()));
        }
        #[cfg(feature = "ext")]
        if let Some(ext) = self.extensions_for(name).await
            && let Some(reply) = ext.request(name, _data).await
        {
            return Ok(reply);
        }
        debug!(self.log, "tun: Unknown request: {name}");
        Ok(GlobalRequestReply::Failure(Vec::new()))
    }

    /// A reverse tunnel connection: the server opens a `chisel` channel whose extra data is the
    /// target, and we dial it (Go `handleSSHChannel`, `tunnel_out_ssh.go`).
    async fn server_channel_open_custom(
        &mut self,
        channel: Channel<Msg>,
        typ: &str,
        data: &[u8],
        reply: ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        // A flow into an offered network (decision 0013 §4); another `vpn-` channel is never a
        // `chisel` target.
        if let Some(vpn) = self.vpn.as_ref().filter(|v| v.claims(typ)) {
            let (vpn, typ, data) = (vpn.clone(), typ.to_owned(), data.to_vec());
            let dial_timeout = self.exit.dial_timeout;
            tokio::spawn(async move {
                vpn.serve_incoming(&typ, channel, &data, reply, dial_timeout)
                    .await;
            });
            return Ok(());
        }
        // A reverse mapping's connection names its mapping, whose target this client chose
        // (decision 0011 §4).
        if let Some(mappings) = self.mappings.as_ref().filter(|m| m.is_conn(typ)) {
            let Some(target) = mappings.reverse_target(typ, data) else {
                debug!(self.log, "tun: Denied connection for no reverse mapping");
                reply.reject(prohibited("no such reverse mapping")).await;
                return Ok(());
            };
            if target.udp {
                tokio::spawn(reverse::serve_udp_flow(
                    self.log.clone(),
                    channel,
                    reply,
                    target.addr,
                ));
                return Ok(());
            }
            tokio::spawn(reverse::serve(
                self.log.clone(),
                channel,
                reply,
                target.addr,
                Some(target.traffic),
                self.exit.dial_timeout,
            ));
            return Ok(());
        }
        #[cfg(feature = "ext")]
        if let Some(ext) = self.extensions_for(typ).await
            && ext.owns(typ)
        {
            let Some(admitted) = ext.admit(typ, data) else {
                reply
                    .reject(russh::ChannelOpenFailure::ResourceShortage)
                    .await;
                return Ok(());
            };
            reply.accept().await;
            tokio::spawn(admitted.run(channel.into_stream()));
            return Ok(());
        }
        let target = String::from_utf8_lossy(data).into_owned();
        match self.exit.judge(&target) {
            Err(text) => {
                reply.reject(prohibited(text)).await;
                return Ok(());
            }
            Ok(kind @ (Target::Socks | Target::SocksUdp)) => {
                reply.accept().await;
                let stream = channel.into_stream();
                if kind == Target::SocksUdp {
                    let limits = chisel_tunnel::socks_udp_limits();
                    tokio::spawn(async move {
                        let _ = chisel_tunnel::serve_socks_udp(stream, limits).await;
                    });
                } else {
                    tokio::spawn(async move {
                        let _ = chisel_tunnel::serve_socks(stream).await;
                    });
                }
                return Ok(());
            }
            Ok(Target::Tcp(_) | Target::Udp(_)) => {}
        }
        let traffic = self
            .mappings
            .as_ref()
            .and_then(|m| m.reverse_static_traffic(&target));
        tokio::spawn(reverse::serve(
            self.log.clone(),
            channel,
            reply,
            target,
            traffic,
            self.exit.dial_timeout,
        ));
        Ok(())
    }
}

/// The SSH wire-format blob Go's `ssh.PublicKey.Marshal` would hash.
fn host_key_blob(key: &PublicKeyOrCertificate) -> Result<Vec<u8>, russh::keys::ssh_key::Error> {
    match key {
        PublicKeyOrCertificate::PublicKey { key, .. } => key.to_bytes(),
        PublicKeyOrCertificate::Certificate(cert) => cert.to_bytes(),
    }
}

/// Go's log line for an accepted SHA-256 fingerprint. The legacy MD5 notice is logged earlier,
/// before verifying, so it also appears on a mismatch.
fn log_match(log: &Logger, blob: &[u8], matched: &FingerprintMatch) {
    if matches!(matched, FingerprintMatch::Sha256) {
        info!(log, "Fingerprint {}", fingerprint_sha256(blob));
    }
}

/// The `--auth` / `$AUTH` credentials as (user, password); empty when unset or without a colon.
pub fn credentials(auth: Option<&str>) -> (String, String) {
    parse_auth(auth.unwrap_or_default())
}

/// How the client identifies itself and checks the server.
#[derive(Debug, Clone, Copy)]
pub struct Options<'a> {
    /// The client handle's logger.
    pub log: &'a Logger,
    /// `--auth` / `$AUTH` as `user:pass`.
    pub auth: Option<&'a str>,
    /// `--identity`: the client key, tried before the password (decision 0006 §4).
    pub identity: Option<&'a crate::reload::Reloaded<russh::keys::PrivateKey>>,
    /// `--tls-cert` is set: try SSH `none` first, which a server that binds the certificate to
    /// an identity accepts (decision 0006 §11.2).
    pub cert_login: bool,
    /// Sign in by this key and its OpenSSH certificate only: a node enrolling by its fleet CA
    /// certificate (decision 0015 §14.3).
    pub certified: Option<(
        &'a Arc<russh::keys::PrivateKey>,
        &'a russh::keys::Certificate,
    )>,
    /// Where the host key's fingerprint goes once the handshake reaches it.
    pub reached: Option<&'a Reached>,
    /// `--fingerprint`; empty accepts any host key.
    pub fingerprint: &'a str,
    /// The handshake settings for `wss://` servers.
    pub tls: Option<&'a crate::reload::Reloaded<rustls::ClientConfig>>,
    /// `--header` values sent on the WebSocket upgrade request.
    pub headers: &'a [(String, String)],
    /// TLS server name from `--sni` / `--hostname`; defaults to the server's host.
    pub server_name: Option<&'a str>,
    /// `--proxy`: where to tunnel the connection to the server through.
    pub proxy: Option<&'a Proxy>,
    /// `$CHISEL_WS_TIMEOUT`: bounds dial + TLS + WebSocket upgrade (Go `HandshakeTimeout`).
    /// `None` leaves the handshake unbounded.
    pub ws_timeout: Option<Duration>,
    /// `$CHISEL_WS_BUFF_SIZE`: WebSocket read and write buffer size; 0 keeps the default.
    pub ws_buff_size: usize,
    /// `$CHISEL_SSH_WAIT`: how long a local connection waits for the tunnel before it is dropped.
    pub ssh_wait: Duration,
    /// `$CHISEL_DIAL_TIMEOUT`: how long dialling a reverse remote's target may take (Go's
    /// exit side, `tunnel_out_ssh.go:69`).
    pub dial_timeout: Duration,
    /// `--keepalive`: how often to ping the server; zero disables pings.
    pub keepalive: Duration,
    /// `$CHISEL_PING_TIMEOUT`: how long a ping may stay unanswered; the keepalive interval when unset.
    pub ping_timeout: Option<Duration>,
    /// `--extended`: what this client offers (decision 0005); `None` offers nothing.
    pub extensions: Option<&'a Negotiation>,
    /// Where each connection's agreed extensions go, for [`crate::Client::extensions`].
    pub agreed: Option<&'a Agreed>,
    /// Where each connection's agreed key exchanges go, for [`crate::Client::negotiated`].
    pub negotiated: Option<&'a Agreement>,
    /// `--require-pq`: offer only the hybrid post-quantum SSH key exchange.
    pub require_pq: bool,
    /// `--quic`: ask for the QUIC data path (decision 0008, amendment 1).
    pub quic: bool,
    /// Where the attached QUIC connection goes, for new tunnels; `None` on a jump hop.
    pub quic_link: Option<&'a crate::quic::Link>,
    /// VPN mode (decision 0007); `None` on a jump hop.
    pub vpn: Option<&'a Arc<Vpn>>,
    /// The client's dynamic mappings (decision 0011); `None` on a jump hop.
    pub mappings: Option<&'a Arc<Mappings>>,
    /// Where the client's status goes (decision 0010 §4); `None` on a jump hop.
    pub status: Option<&'a Publisher>,
    /// Where the host key the server presents goes, for [`crate::Client::host_key`]; `None` on
    /// a jump hop.
    pub host_key: Option<&'a HostKeySlot>,
    /// The enabled extensions of the extension API (decision 0016); `None`: none.
    #[cfg(feature = "ext")]
    pub(crate) ext: Option<&'a Arc<chisel_core::ext::Host>>,
    /// Where this connection's agreed extensions go, for its handler.
    #[cfg(feature = "ext")]
    pub(crate) ext_gate: Option<&'a watch::Receiver<crate::ext::Gate>>,
}

impl Default for Options<'_> {
    fn default() -> Self {
        Options {
            log: crate::log::stderr(),
            auth: None,
            identity: None,
            cert_login: false,
            certified: None,
            reached: None,
            fingerprint: "",
            tls: None,
            headers: &[],
            server_name: None,
            proxy: None,
            ws_timeout: None,
            ws_buff_size: 0,
            ssh_wait: Duration::ZERO,
            dial_timeout: Duration::from_secs(30),
            keepalive: Duration::ZERO,
            ping_timeout: None,
            extensions: None,
            agreed: None,
            negotiated: None,
            #[cfg(feature = "ext")]
            ext: None,
            #[cfg(feature = "ext")]
            ext_gate: None,
            require_pq: false,
            quic: false,
            quic_link: None,
            vpn: None,
            mappings: None,
            status: None,
            host_key: None,
        }
    }
}

/// A session that ran for at least this long resets the backoff (Go: `connected`).
const STABLE_AFTER: Duration = Duration::from_secs(5);

/// How one session ended.
struct SessionEnd {
    /// It stayed up long enough to count as a successful connection.
    stable: bool,
    /// Why it could not be established; `None` for a disconnect after connecting.
    error: Option<String>,
}

/// A jump hop of a chain (decision 0012): its server and how to connect to it.
pub struct Jump<'a> {
    /// The hop's server.
    pub server: ServerUrl,
    /// How to authenticate to it and check it.
    pub opts: Options<'a>,
}

/// Go's `connectionLoop`: runs sessions, retrying with backoff until the retries run out. A
/// shutdown, even mid-connect or mid-backoff, ends the client cleanly, and dropping the loop
/// drops the session's listeners and SSH connection. With a `chain`, each jump hop runs its own
/// loop, and each next hop connects through the hop before it (decision 0012 §2).
pub async fn run(
    chain: &[Jump<'_>],
    server: ServerUrl,
    remotes: Vec<Remote>,
    opts: Options<'_>,
    retry: Retry,
    live: &Live,
    shutdown: impl Future<Output = ()>,
) -> Result<(), Failure> {
    // Go binds the local listeners before connecting (`tunnel.BindRemotes`); a connection made
    // while the tunnel is down waits for it. Every way out awaits `listeners.shutdown()`, so no
    // local port is still bound once `run` returns.
    let log = opts.log;
    let slot = live.subscribe();
    let quic = opts
        .quic_link
        .map_or_else(|| watch::channel(QuicState::Down).1, |l| l.subscribe());
    let mut listeners = JoinSet::new();
    let traffic = |i: usize| opts.mappings.and_then(|m| m.static_traffic(i));
    if let Err(e) = bind_remotes(
        log,
        &remotes,
        &slot,
        &quic,
        opts.ssh_wait,
        traffic,
        &mut listeners,
    )
    .await
    {
        listeners.shutdown().await;
        return Err(Failure::Listen(e));
    }
    // Go's `BindRemotes` only runs, and so only logs, when there are inbound remotes.
    let bound = !listeners.is_empty();
    if bound {
        debug!(log, "tun: Bound proxies");
    }
    tokio::select! {
        result = chain_loops(chain, &server, &remotes, opts, retry, live) => {
            listeners.shutdown().await;
            result
        }
        () = shutdown => {
            if bound {
                listeners.shutdown().await;
                debug!(log, "tun: Unbound proxies");
            }
            info!(log, "Cancelled");
            Ok(())
        }
    }
}

/// One loop per hop, jump hops first, each dialling through the one before it; the last hop
/// carries `remotes` and publishes its session on `live`. Ends when any hop gives up.
async fn chain_loops(
    chain: &[Jump<'_>],
    server: &ServerUrl,
    remotes: &[Remote],
    opts: Options<'_>,
    retry: Retry,
    live: &Live,
) -> Result<(), Failure> {
    // Every hop in order, the last one being `server`; hop k+1 runs through hop k.
    let servers: Vec<&ServerUrl> = chain.iter().map(|j| &j.server).chain([server]).collect();
    if !chain.is_empty() {
        let names: Vec<&str> = servers.iter().map(|s| s.host_port.as_str()).collect();
        info!(opts.log, "Chain: {}", names.join(" -> "));
    }
    let jump_lives: Vec<Live> = chain.iter().map(|_| watch::Sender::new(None)).collect();
    let lives: Vec<&Live> = jump_lives.iter().chain([live]).collect();
    // Each jump hop declares the hop after it (decision 0012 §2).
    let declared: Vec<Vec<Remote>> = servers[1..].iter().map(|next| jump_remotes(next)).collect();
    let mut loops: Vec<HopLoop<'_>> = Vec::with_capacity(servers.len());
    for (i, hop_server) in servers.iter().enumerate() {
        let (hop_remotes, hop_opts) = match chain.get(i) {
            Some(jump) => (declared[i].as_slice(), jump.opts),
            None => (remotes, opts),
        };
        let via = i.checked_sub(1).map(|prev| Via {
            hop: i,
            slot: lives[prev].subscribe(),
        });
        loops.push(Box::pin(retry_loop(
            hop_server,
            hop_remotes,
            hop_opts,
            retry,
            lives[i],
            via,
        )));
    }
    first_failure(loops).await
}

/// What a jump hop sends in `config`: `stdio:<next hop>`, the existing syntax for "one
/// connection to that destination, nothing listening". Its server then checks the jump against
/// the user's ACL at `config` time and logs it in its `Open` line; the client never serves it.
pub(crate) fn jump_remotes(next: &ServerUrl) -> Vec<Remote> {
    decode_remote(&format!("stdio:{}", next.host_port))
        .into_iter()
        .collect()
}

/// The hop a later hop connects through: its number in the chain and its live session.
struct Via {
    hop: usize,
    slot: Slot,
}

impl Via {
    /// The hop's live session as the carrier of one attempt, waiting for it, without a time
    /// limit, while it is down.
    async fn carrier(&self, log: &Logger) -> Carrier {
        let mut slot = self.slot.clone();
        let down = slot.borrow().is_none();
        if down {
            info!(log, "Waiting for hop#{}", self.hop);
        }
        let up = slot
            .wait_for(Option::is_some)
            .await
            .map(|live| live.clone());
        match up {
            Ok(Some(session)) => Carrier {
                hop: self.hop,
                session,
                slot: self.slot.clone(),
            },
            // The chain is shutting down: its loops are about to be dropped.
            _ => std::future::pending().await,
        }
    }
}

/// A hop's retry loop, boxed so that a chain of any length runs in one task.
type HopLoop<'a> = Pin<Box<dyn Future<Output = Result<(), Failure>> + Send + 'a>>;

/// Polls every loop and returns the first one to end: retry loops only end by giving up.
async fn first_failure(mut loops: Vec<HopLoop<'_>>) -> Result<(), Failure> {
    std::future::poll_fn(|cx| {
        for l in &mut loops {
            if let Poll::Ready(result) = l.as_mut().poll(cx) {
                return Poll::Ready(result);
            }
        }
        Poll::Pending
    })
    .await
}

async fn retry_loop(
    server: &ServerUrl,
    remotes: &[Remote],
    opts: Options<'_>,
    retry: Retry,
    live: &Live,
    via: Option<Via>,
) -> Result<(), Failure> {
    let log = opts.log;
    let mut backoff = Backoff::new(retry.min_interval, retry.max_interval);
    loop {
        publish(opts.status, Status::Connecting);
        // Waiting for the hop this one runs through is not an attempt (decision 0012 §5).
        let carrier = match &via {
            Some(v) => Some(v.carrier(log).await),
            None => None,
        };
        let end = run_session(server, remotes, opts, live, carrier.as_ref()).await;
        if end.stable {
            backoff.reset();
        }
        if carrier.as_ref().is_some_and(|c| !c.alive()) {
            // The hop it ran through went away first: that hop retries, this one follows.
            continue;
        }
        let attempt = backoff.attempt();
        if let Some(err) = &end.error {
            if attempt > 0 {
                info!(
                    log,
                    "Connection error: {err} (Attempt: {attempt}/{})",
                    retry.max_label()
                );
            } else {
                info!(log, "Connection error: {err}");
            }
        }
        if exhausted(attempt, retry.max_count) {
            info!(log, "Give up");
            return Err(Failure::GaveUp);
        }
        let delay = backoff.next_delay();
        info!(log, "Retrying in {}...", format_duration(delay));
        publish(
            opts.status,
            Status::Retrying {
                attempt: backoff.attempt(),
                next: Instant::now() + delay,
            },
        );
        match &carrier {
            None => chisel_core::signal::sleep_or_hangup(delay).await,
            // A change of the hop it runs through ends the wait early.
            Some(c) => {
                tokio::select! {
                    () = chisel_core::signal::sleep_or_hangup(delay) => {}
                    () = c.gone() => {}
                }
            }
        }
    }
}

/// Publish `status` where the client's status goes, if this hop has one.
fn publish(to: Option<&Publisher>, status: Status) {
    if let Some(to) = to {
        to.set(status);
    }
}

/// One session: connect (over TCP, or through the previous hop's session `via`), handshake,
/// serve the listeners, and return when the SSH connection ends, or when the hop it runs
/// through does. The listeners die with the session.
async fn run_session(
    server: &ServerUrl,
    remotes: &[Remote],
    opts: Options<'_>,
    live: &Live,
    via: Option<&Carrier>,
) -> SessionEnd {
    let log = opts.log;
    match (via, opts.proxy) {
        (Some(v), _) => info!(log, "Connecting to {} via hop#{}", server.to_url(), v.hop),
        (None, Some(p)) => info!(
            log,
            "Connecting to {} via {}",
            server.to_url(),
            p.redacted()
        ),
        (None, None) => info!(log, "Connecting to {}", server.to_url()),
    }
    let fail = |error: String| SessionEnd {
        stable: false,
        error: Some(error),
    };
    // Go's dial of a URL with credentials fails before it connects (gorilla/websocket's
    // errMalformedURL), on every attempt, so the retry loop runs out as it does there.
    if server.userinfo {
        return fail("malformed ws or wss URL".to_string());
    }
    let serves = Serves::of(remotes);
    // Opened once the server has answered the offer, and closed however the session ends.
    #[cfg(feature = "ext")]
    let (gate, gated) = watch::channel(crate::ext::Gate::Pending);
    #[cfg(feature = "ext")]
    let opts = Options {
        ext_gate: opts.ext.map(|_| &gated),
        ..opts
    };
    let connected = match via {
        None => connect_session(server, opts, serves, dial_tcp(server, opts)).await,
        Some(c) => connect_session(server, opts, serves, c.dial(&server.host_port)).await,
    };
    let (session, (mut closed, cause, negotiated)) = match connected {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let session = Arc::new(session);
    // However this future ends, even dropped by a shutdown, the session goes with it (Go's
    // `defer sshConn.Close()`): its other handles live on in `live` and in the tasks below.
    let mut ending = Ending {
        session: session.clone(),
        live,
        tasks: Vec::new(),
        #[cfg(feature = "ext")]
        gate: &gate,
    };
    let t0 = Instant::now();
    debug!(log, "Sending config");
    #[cfg(feature = "ext")]
    let offering = opts
        .ext
        .map(|host| crate::ext::Offering::new(host, &session, log));
    #[cfg(feature = "ext")]
    let ours = offering
        .as_ref()
        .zip(opts.extensions)
        .map(|(offering, ours)| offering.offer(ours));
    let offered = opts
        .extensions
        .map(|n| (n.clone(), Offer::of(&n.capabilities)));
    #[cfg(feature = "ext")]
    let offered = ours.or(offered);
    let sent = offered.as_ref().map(|(ours, offer)| (ours, offer));
    let agreed = match send_config(&session, remotes, sent, log).await {
        Ok(agreed) => agreed,
        Err(e) => return fail(e),
    };
    #[cfg(feature = "ext")]
    if let Some(offering) = offering {
        let post_quantum = negotiated.post_quantum();
        let tasks = offering.open(&agreed, post_quantum, &gate);
        ending.tasks.extend(tasks);
    }
    let set_agreed = |e: Option<Extensions>| {
        if let Some(slot) = opts.agreed {
            *slot.lock().unwrap() = e;
        }
    };
    // Decision 0008, amendment 1: the QUIC data path, asked for once `quic` is agreed.
    let asks_quic = opts.quic && agreed.version(chisel_core::quic::CAPABILITY.name).is_some();
    // Said before the connection is announced, so a tunnel opened at once knows to wait.
    if let Some(link) = opts.quic_link {
        link.send_replace(if asks_quic {
            QuicState::Pending
        } else {
            QuicState::Down
        });
    }
    // Decision 0007 §2.4: the VPN is set up once `config` succeeded, beside the remotes. After
    // the QUIC state above, which decision 0019 §3 has it read before asking for the L3 mode.
    let vpn = opts.vpn.map(|v| {
        let quic = opts.quic_link.map(|l| l.subscribe());
        tokio::spawn(v.clone().run(session.clone(), agreed.clone(), quic))
    });
    ending.tasks.extend(vpn.as_ref().map(|t| t.abort_handle()));
    let quic = asks_quic.then(|| {
        let exit = Exit {
            log: log.clone(),
            outbound: serves.outbound,
            socks: serves.socks,
            dial_timeout: opts.dial_timeout,
        };
        tokio::spawn(crate::quic::run(
            session.clone(),
            agreed.clone(),
            server.host().to_owned(),
            opts.require_pq,
            log.clone(),
            opts.quic_link.cloned(),
            exit,
        ))
    });
    ending.tasks.extend(quic.as_ref().map(|t| t.abort_handle()));
    if let Some(m) = opts.mappings {
        m.connected(&agreed);
    }
    set_agreed(Some(agreed));
    // Cleared however this function ends, a shutdown that drops it included.
    let _negotiated = opts.negotiated.map(|slot| {
        *slot.lock().unwrap() = Some(negotiated);
        ClearOnDrop(slot)
    });
    let latency = t0.elapsed();
    info!(log, "Connected (Latency {latency:?})");
    debug!(log, "tun: SSH connected");
    // Dynamic mappings come back before the connection is announced (decision 0011 §9).
    let poller = match opts.mappings {
        Some(m) => {
            m.re_add(&session).await;
            let (m, session) = (m.clone(), session.clone());
            Some(tokio::spawn(async move { m.poll(&session).await }))
        }
        None => None,
    };
    ending
        .tasks
        .extend(poller.as_ref().map(|t| t.abort_handle()));
    let pinger = (!opts.keepalive.is_zero()).then(|| {
        let timeout = opts.ping_timeout.unwrap_or(opts.keepalive);
        tokio::spawn(keep_alive(
            log.clone(),
            session.clone(),
            opts.keepalive,
            timeout,
        ))
    });
    ending
        .tasks
        .extend(pinger.as_ref().map(|t| t.abort_handle()));
    live.send_replace(Some(session.clone()));
    publish(opts.status, Status::Connected { latency });
    // `closed` resolves (as an error) when russh drops the handler, however the session ended.
    // A session inside a channel of a hop that went away never sees its transport end, so it
    // is closed when that hop is gone.
    match via {
        None => {
            let _ = closed.await;
        }
        Some(c) => {
            tokio::select! {
                _ = &mut closed => {}
                () = c.gone() => {
                    debug!(log, "hop#{} went away", c.hop);
                    let _ = session
                        .disconnect(russh::Disconnect::ByApplication, "", "en")
                        .await;
                    let _ = closed.await;
                }
            }
        }
    }
    live.send_replace(None);
    set_agreed(None);
    if let Some(v) = opts.vpn {
        v.disconnected();
    }
    if let Some(m) = opts.mappings {
        m.disconnected();
    }
    drop(ending);
    debug!(log, "tun: SSH disconnected");
    info!(log, "Disconnected");
    SessionEnd {
        stable: t0.elapsed() > STABLE_AFTER,
        error: cause.lock().unwrap().take(),
    }
}

/// What ends with a session, however `run_session` ends: its tasks stop, it leaves `live`,
/// and the SSH connection is closed (a no-op when it already ended).
struct Ending<'a> {
    session: Arc<Session>,
    live: &'a Live,
    tasks: Vec<tokio::task::AbortHandle>,
    /// The extensions end with the session.
    #[cfg(feature = "ext")]
    gate: &'a watch::Sender<crate::ext::Gate>,
}

impl Drop for Ending<'_> {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        #[cfg(feature = "ext")]
        self.gate.send_replace(crate::ext::Gate::Closed);
        self.live.send_replace(None);
        if self.session.is_closed() {
            return;
        }
        // A runtime that is going away takes the connection with it.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let session = self.session.clone();
            runtime.spawn(async move {
                let _ = session
                    .disconnect(russh::Disconnect::ByApplication, "", "en")
                    .await;
            });
        }
    }
}

/// Why [`run`] stopped short of a shutdown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// A local listener could not be bound; Go's message.
    Listen(String),
    /// The retries ran out.
    GaveUp,
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::Listen(m) => f.write_str(m),
            Failure::GaveUp => f.write_str("connection attempts exhausted"),
        }
    }
}

/// The current connection's agreed extensions: `None` while (re)connecting.
pub(crate) type Agreed = Mutex<Option<Extensions>>;

/// The current SSH connection: `None` while (re)connecting.
pub(crate) type Live = watch::Sender<Option<Arc<Session>>>;

/// One SSH connection to the server.
pub(crate) type Session = Handle<Handler>;
pub(crate) type Slot = watch::Receiver<Option<Arc<Handle<Handler>>>>;

/// Go's `getSSH`: the SSH connection, waiting up to `wait` for one to come up.
pub(crate) async fn session_for(slot: &mut Slot, wait: Duration) -> Option<Arc<Handle<Handler>>> {
    let up = tokio::time::timeout(wait, slot.wait_for(Option::is_some))
        .await
        .ok()?
        .ok()?;
    up.clone()
}

/// Bind every local listener of the non-reverse remotes and start serving them; they outlive
/// individual SSH connections.
/// `traffic` gives the counters of each remote, by its place in `remotes`.
async fn bind_remotes(
    log: &Logger,
    remotes: &[Remote],
    slot: &Slot,
    quic: &QuicSlot,
    wait: Duration,
    traffic: impl Fn(usize) -> Option<Arc<Traffic>>,
    listeners: &mut JoinSet<()>,
) -> Result<(), String> {
    for (i, remote) in remotes.iter().enumerate().filter(|(_, r)| !r.reverse) {
        if remote.stdio {
            listeners.spawn(serve_stdio(
                log.clone(),
                slot.clone(),
                quic.clone(),
                wait,
                remote.to_string(),
                remote.remote(),
            ));
        } else if remote.local_proto == "udp" {
            let socket = chisel_tunnel::listen::udp(&remote.local())
                .await
                .map_err(|e| format!("listen: {e}"))?;
            log_listening(log, remote);
            listeners.spawn(serve_udp(
                log.clone(),
                slot.clone(),
                quic.clone(),
                wait,
                socket,
                remote.remote(),
            ));
        } else {
            let listener = chisel_tunnel::listen::tcp(&remote.local())
                .await
                .map_err(|e| {
                    // Go's `Proxy.Errorf("tcp: %s", err)`, prefixed with the client's logger.
                    format!(
                        "client: tun: proxy#{remote}: tcp: {}",
                        listen_error(&remote.local(), &e)
                    )
                })?;
            log_listening(log, remote);
            if remote.udpsocks {
                listeners.spawn(serve_udpsocks(
                    log.clone(),
                    slot.clone(),
                    quic.clone(),
                    wait,
                    listener,
                    remote.to_string(),
                ));
                continue;
            }
            listeners.spawn(serve_remote(
                log.clone(),
                slot.clone(),
                quic.clone(),
                wait,
                listener,
                remote.to_string(),
                remote.remote(),
                traffic(i),
            ));
        }
    }
    Ok(())
}

/// Go's `Proxy.listen` info line, logged once a proxy's listener is up.
fn log_listening(log: &Logger, remote: &Remote) {
    info!(log, "tun: proxy#{remote}: Listening");
}

/// Go's `keepAliveLoop`: ping the server, and close the connection on the first failed ping.
async fn keep_alive(
    log: Logger,
    session: Arc<Handle<Handler>>,
    interval: Duration,
    timeout: Duration,
) {
    let ping = || async {
        chisel_core::keepalive::check_pong(
            session
                .global_request("ping", b"")
                .await
                .map(|(GlobalRequestReply::Success(p) | GlobalRequestReply::Failure(p))| p),
        )
    };
    let why = chisel_core::keepalive::run(interval, timeout, ping).await;
    debug!(log, "tun: ping failed: {why}");
    let _ = session
        .disconnect(russh::Disconnect::ByApplication, "", "en")
        .await;
}

/// Go's `net.Listen` error text, e.g. `listen tcp 0.0.0.0:80: bind: address already in use`.
pub(crate) fn listen_error(addr: &str, e: &std::io::Error) -> String {
    let reason = match e.kind() {
        std::io::ErrorKind::AddrInUse => "address already in use".to_string(),
        std::io::ErrorKind::PermissionDenied => "permission denied".to_string(),
        _ => e.to_string(),
    };
    format!("listen tcp {addr}: bind: {reason}")
}

/// One request on a session of its own, which sends no `config`: an enrolment (decision 0015
/// §16). `Err` is why the session could not be made, or the server's refusal.
pub(crate) async fn once(
    server: &ServerUrl,
    opts: Options<'_>,
    request: &str,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let (session, _ended) =
        connect_session(server, opts, Serves::of(&[]), dial_tcp(server, opts)).await?;
    let reply = session
        .global_request(request, payload)
        .await
        .map_err(|e| e.to_string());
    let _ = session
        .disconnect(russh::Disconnect::ByApplication, "", "en")
        .await;
    match reply? {
        GlobalRequestReply::Success(answer) => Ok(answer),
        GlobalRequestReply::Failure(why) => Err(String::from_utf8_lossy(&why).into_owned()),
    }
}

/// The TCP connection to the server, directly or through `--proxy`, its errors worded as Go's.
pub(crate) async fn dial_tcp(
    server: &ServerUrl,
    opts: Options<'_>,
) -> Result<OpErrors<TcpStream>, String> {
    let tcp = Proxy::dial(opts.proxy, &server.host_port)
        .await
        .map_err(|e| e.to_string())?;
    OpErrors::over(tcp).map_err(|e| e.to_string())
}

/// A session that serves nothing for the server (no `R:` remotes), over the stream `dial`
/// yields: the fleet admin's session to a node or to a hop on its way (crs-rdqf.6.2). The
/// host key is checked against `opts.fingerprint` in the handshake, before authentication.
pub(crate) async fn bare_session<S>(
    server: &ServerUrl,
    opts: Options<'_>,
    dial: impl Future<Output = Result<S, String>>,
) -> Result<Session, SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (session, _ended) = session_over(server, opts, Serves::of(&[]), dial).await?;
    Ok(session)
}

/// The live session of the hop a later hop runs through, while that later hop uses it.
struct Carrier {
    /// The carrying hop's number in the chain.
    hop: usize,
    session: Arc<Handle<Handler>>,
    slot: Slot,
}

impl Carrier {
    /// A `chisel` channel to `target` on the carrying session, as the next hop's transport
    /// (decision 0012 §2): the same request a forward remote makes for each connection.
    async fn dial(&self, target: &str) -> Result<ChannelStream<Msg>, String> {
        self.session
            .channel_open_custom("chisel", target.as_bytes())
            .await
            .map(Channel::into_stream)
            .map_err(|e| {
                format!(
                    "through hop#{}: {}",
                    self.hop,
                    chisel_tunnel::open_error_text(&e)
                )
            })
    }

    /// The carrying session is still the hop's live one.
    fn alive(&self) -> bool {
        let live = self.slot.borrow();
        live.as_ref()
            .is_some_and(|s| Arc::ptr_eq(s, &self.session) && !s.is_closed())
    }

    /// Resolves once the carrying session is no longer the hop's live one.
    async fn gone(&self) {
        let mut slot = self.slot.clone();
        let session = self.session.clone();
        let _ = slot
            .wait_for(|s| !s.as_ref().is_some_and(|s| Arc::ptr_eq(s, &session)))
            .await;
    }
}

/// WebSocket upgrade, SSH handshake and [`authenticate`], over the
/// stream `dial` yields: a TCP connection to the server, or any other byte stream that reaches
/// it. `$CHISEL_WS_TIMEOUT` bounds the dial and the upgrade together, as Go's
/// `HandshakeTimeout` does.
async fn connect_session<S>(
    server: &ServerUrl,
    opts: Options<'_>,
    serves: Serves,
    dial: impl Future<Output = Result<S, String>>,
) -> Result<(Handle<Handler>, Ended), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    Ok(session_over(server, opts, serves, dial).await?)
}

/// [`connect_session`], saying whether a failure was the host key's.
async fn session_over<S>(
    server: &ServerUrl,
    opts: Options<'_>,
    serves: Serves,
    dial: impl Future<Output = Result<S, String>>,
) -> Result<(Handle<Handler>, Ended), SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match opts.tls.map(|live| live.current()) {
        Some(config) => {
            let group = Mutex::new(None);
            let ws = within(opts.ws_timeout, async {
                let stream = dial.await?;
                let name =
                    ServerName::try_from(opts.server_name.unwrap_or(server.host()).to_string())
                        .map_err(|e| e.to_string())?;
                ws_upgrade_tls_with(
                    stream,
                    &server.host_port,
                    name,
                    config.clone(),
                    &server.path,
                    opts.headers,
                    opts.ws_buff_size,
                    |tls| {
                        *group.lock().unwrap() = tls
                            .negotiated_key_exchange_group()
                            .map(|g| chisel_core::tls::group_label(g.name()).to_owned());
                    },
                )
                .await
                .map_err(|e| e.to_string())
            })
            .await?;
            let group = group.into_inner().unwrap();
            if let Some(group) = &group {
                announce(opts, format_args!("TLS key exchange group: {group}"));
            }
            ssh_session(ws, opts, serves, group).await
        }
        None => {
            let ws = within(opts.ws_timeout, async {
                let stream = dial.await?;
                ws_upgrade(
                    stream,
                    &server.host_port,
                    &server.path,
                    opts.headers,
                    opts.ws_buff_size,
                )
                .await
                .map_err(|e| e.to_string())
            })
            .await?;
            ssh_session(ws, opts, serves, None).await
        }
    }
}

/// Empties the connection's [`Agreement`] when dropped.
struct ClearOnDrop<'a>(&'a Agreement);

impl Drop for ClearOnDrop<'_> {
    fn drop(&mut self) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// Logs what a connection negotiated: an info line in extension mode, where the client may
/// say more than Go's, and a debug line in plain mode, which stays Go's output byte for byte.
fn announce(opts: Options<'_>, line: std::fmt::Arguments<'_>) {
    if opts.extensions.is_some() {
        info!(opts.log, "{line}");
    } else {
        debug!(opts.log, "{line}");
    }
}

/// Go's `Dialer.HandshakeTimeout`: fails with Go's "i/o timeout" when `limit` passes first.
async fn within<T>(
    limit: Option<Duration>,
    fut: impl Future<Output = Result<T, String>>,
) -> Result<T, String> {
    match limit {
        Some(d) => tokio::time::timeout(d, fut)
            .await
            .unwrap_or_else(|_| Err("i/o timeout".into())),
        None => fut.await,
    }
}

/// What the server may ask this client to do (Go's `Config.Outbound` and `Config.Socks`).
#[derive(Clone, Copy)]
struct Serves {
    /// Go's `Config.Outbound`: only a client with `R:` remotes dials targets for the server.
    outbound: bool,
    /// Go's `Config.Socks`: serve SOCKS5, only with `R:` and a socks remote.
    socks: bool,
}

impl Serves {
    fn exit(&self, log: Logger, dial_timeout: Duration) -> Exit {
        Exit {
            log,
            outbound: self.outbound,
            socks: self.socks,
            dial_timeout,
        }
    }

    fn of(remotes: &[Remote]) -> Self {
        let outbound = remotes.iter().any(|r| r.reverse);
        Serves {
            outbound,
            socks: outbound && remotes.iter().any(|r| r.socks),
        }
    }
}

/// Why a session could not be made, telling a refused host key apart from everything else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SessionError {
    /// The server's host key is not the pinned one: nothing was sent.
    HostKey(String),
    /// Anything else: the dial, the upgrade, the handshake or the sign-in.
    Other(String),
}

impl From<String> for SessionError {
    fn from(text: String) -> SessionError {
        SessionError::Other(text)
    }
}

impl From<SessionError> for String {
    fn from(error: SessionError) -> String {
        match error {
            SessionError::HostKey(text) | SessionError::Other(text) => text,
        }
    }
}

/// SSH handshake and [`authenticate`], over an upgraded WebSocket.
async fn ssh_session<S>(
    ws: S,
    opts: Options<'_>,
    serves: Serves,
    tls_group: Option<String>,
) -> Result<(Handle<Handler>, Ended), SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let log = opts.log;
    debug!(log, "Handshaking...");
    let rejection = Rejection::default();
    let (closed_tx, closed) = oneshot::channel();
    let cause = Cause::default();
    let kex = Kex::default();
    let handler = Handler {
        log: log.clone(),
        cause: cause.clone(),
        kex: kex.clone(),
        announce: opts.extensions.is_some(),
        fingerprint: opts.fingerprint.to_string(),
        rejection: rejection.clone(),
        host_key: opts.host_key.cloned(),
        reached: opts.reached.cloned(),
        exit: serves.exit(log.clone(), opts.dial_timeout),
        mappings: opts.mappings.cloned(),
        vpn: opts.vpn.cloned(),
        #[cfg(feature = "ext")]
        ext: opts.ext_gate.cloned(),
        _closed: closed_tx,
    };
    let mut session = client::connect_stream(Arc::new(ssh_config(opts.require_pq)), ws, handler)
        .await
        .map_err(|e| match rejection.lock().unwrap().take() {
            // Only the host-key check sets it: the key is not the one `--fingerprint` pins.
            Some(refused) => SessionError::HostKey(log_handshake_failed(log, refused)),
            None => {
                SessionError::Other(log_handshake_failed(log, refusal_text(&e, opts.require_pq)))
            }
        })?;
    authenticate(&mut session, opts).await?;
    let negotiated = Negotiated {
        ssh_kex: kex.lock().unwrap().take().unwrap_or_default(),
        tls_group,
    };
    Ok((session, (closed, cause, negotiated)))
}

/// Whether a refused client key may fall back to the `--auth` password, or why not. Only a
/// pinned `--fingerprint` proves the server is not an impostor that refused the key to collect
/// the password (threat T-ID-2, crs-wwxa.16).
fn password_fallback(opts: &Options<'_>) -> Result<(), &'static str> {
    if opts.auth.is_none() {
        return Err("server does not accept client keys, and no --auth password is set");
    }
    if opts.fingerprint.is_empty() {
        return Err(
            "server does not accept the client key, and not sending the --auth password to a \
             server that is not pinned: set --fingerprint to allow the fallback",
        );
    }
    Ok(())
}

/// Authenticates `session`: by the client key first when there is one (decision 0006 §4),
/// then by the `--auth` password, as Go does.
async fn authenticate(session: &mut Handle<Handler>, opts: Options<'_>) -> Result<(), String> {
    let log = opts.log;
    let (user, pass) = credentials(opts.auth);
    if let Some((key, certificate)) = opts.certified {
        let result = session
            .authenticate_openssh_cert(user, key.clone(), certificate.clone())
            .await
            .map_err(|e| log_handshake_failed(log, e))?;
        if !result.success() {
            return Err(log_handshake_failed(
                log,
                "the server refused the certificate",
            ));
        }
        return Ok(());
    }
    if opts.cert_login {
        // The certificate is already proven by TLS; a server that binds it says yes to `none`.
        // Otherwise (Go, or a certificate no identity lists) this is the refusal a Go client's
        // first attempt gets, and the key and password below proceed as before. A partial
        // success asks for the key too.
        let result = session
            .authenticate_none(user.clone())
            .await
            .map_err(|e| log_handshake_failed(log, e))?;
        if result.success() {
            return Ok(());
        }
    }
    if let Some(key) = opts.identity {
        let key = russh::keys::PrivateKeyWithHashAlg::new(key.current(), None);
        let result = session
            .authenticate_publickey(user.clone(), key)
            .await
            .map_err(|e| log_handshake_failed(log, e))?;
        if result.success() {
            return Ok(());
        }
        if let Err(why) = password_fallback(&opts) {
            return Err(log_handshake_failed(log, why));
        }
        info!(
            log,
            "Server did not accept the client key (Go chisel, chisel-rs without \
             --extended/--identities, or key not authorised): using password"
        );
    }
    let result = session
        .authenticate_password(user, pass)
        .await
        .map_err(|e| log_handshake_failed(log, e))?;
    if !result.success() {
        info!(log, "Authentication failed");
        let text = handshake_failed(
            "ssh: unable to authenticate, attempted methods [none password], no supported methods remain",
        );
        debug!(log, "{text}");
        return Err(text);
    }
    Ok(())
}

/// What bound a session, for the `Authenticated as identity` line: `key SHA256:…`,
/// `certificate SHA256:…`, or both.
fn credentials_text(key: &str, certificate_sha256: Option<&str>) -> String {
    let key = (!key.is_empty()).then(|| format!("key {key}"));
    let bound = certificate_sha256.map(|c| format!("certificate {c}"));
    [key, bound]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(", ")
}

/// The chisel `config` handshake, with the extension offer when `extensions` is set; the
/// server's refusal text becomes the error. Returns what was agreed (empty: plain chisel).
pub(crate) async fn send_config(
    session: &Handle<Handler>,
    remotes: &[Remote],
    offered: Option<(&Negotiation, &Offer)>,
    log: &Logger,
) -> Result<Extensions, String> {
    let cfg = Config {
        version: BUILD_VERSION.into(),
        remotes: remotes.to_vec(),
    }
    .encode_with(offered.map(|(_, offer)| offer));
    let reply = session
        .global_request("config", cfg.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    read_reply(reply, offered, log)
}

/// The `config` reply (decision 0005 §2-§3). Without an offer it is Go's: any payload is an
/// error (`client/client_connect.go:135-137`). With one, the payload is the server's answer,
/// logged once per connection; an answer that cannot be trusted leaves plain mode on.
fn read_reply(
    reply: GlobalRequestReply,
    offered: Option<(&Negotiation, &Offer)>,
    log: &Logger,
) -> Result<Extensions, String> {
    let payload = match reply {
        GlobalRequestReply::Failure(msg) => return Err(String::from_utf8_lossy(&msg).into_owned()),
        GlobalRequestReply::Success(payload) => payload,
    };
    let Some((ours, offer)) = offered else {
        return if payload.is_empty() {
            Ok(Extensions::default())
        } else {
            Err(String::from_utf8_lossy(&payload).into_owned())
        };
    };
    let pinned = ours.domain.as_deref();
    let agreed = match read_answer(&payload, offer, &ours.capabilities, pinned) {
        Outcome::NotNegotiated => {
            info!(
                log,
                "Server did not negotiate extensions (Go chisel, or chisel-rs without --extended): compatible mode"
            );
            return Ok(Extensions::default());
        }
        Outcome::Malformed => {
            info!(log, "Ignoring malformed extension reply: compatible mode");
            return Ok(Extensions::default());
        }
        Outcome::Agreed(agreed) => agreed,
        Outcome::DomainMismatch {
            extensions,
            answered,
        } => {
            info!(
                log,
                "Server's extension domain ({}) is not --extension-domain ({}): extensions with wire names are off",
                answered.as_deref().unwrap_or("none"),
                pinned.unwrap_or_default()
            );
            extensions
        }
    };
    if agreed.is_empty() {
        info!(log, "Server accepted no extensions: compatible mode");
    } else {
        info!(log, "Extensions: {agreed}");
    }
    if let Some(identity) = agreed.identity() {
        info!(
            log,
            "Authenticated as identity {} ({})",
            identity.name,
            credentials_text(&identity.key, agreed.certificate_sha256())
        );
    }
    Ok(agreed)
}

/// A `stdio:` remote: this process's stdin/stdout are the one local connection (Go `runStdio`).
/// Like Go, it never gives up: each pass that finds no tunnel in time, fails to open the channel,
/// or sees the channel end starts the next one (`share/tunnel/tunnel_in_proxy.go:113-123`). Each
/// pass is the proxy's next `conn#N`, logged as a listening proxy's connections are.
async fn serve_stdio(
    log: Logger,
    slot: Slot,
    quic: QuicSlot,
    wait: Duration,
    name: String,
    dest: String,
) {
    let mut count = 0;
    repeat_forever(|| {
        let mut slot = slot.clone();
        let mut quic = quic.clone();
        let dest = dest.clone();
        let log = log.clone();
        count += 1;
        let name = format!("{name}: conn#{count}");
        async move {
            let open = async {
                // A stdio connection opens as soon as there is a session, before QUIC can
                // have attached; unlike a socket's, it would never move to it.
                settle(&mut slot, &mut quic, wait).await;
                open_tunnel(&mut slot, &quic, wait, &dest, &log).await
            };
            pipe_remote_with(
                open,
                pipe_stdio,
                |line| debug!(log, "tun: proxy#{name}: {line}"),
                |line| info!(log, "tun: proxy#{name}: {line}"),
            )
            .await;
        }
    })
    .await;
}

/// One stdio pass: relays stdin/stdout through `chan` until the channel's output ends, and
/// returns the bytes (sent, received). Nothing can reach stdout after that, so unlike a socket
/// the pass does not wait for stdin to hit EOF (Go's `Pipe` ends it with the next stdin byte,
/// whose write fails on the closed channel).
async fn pipe_stdio(chan: Box<dyn Duplex>) -> (u64, u64) {
    let (mut from_chan, mut to_chan) = tokio::io::split(chan);
    let mut to_chan = Counted::new(&mut to_chan);
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let upstream = async {
        let _ = copy_one_way(&mut stdin, &mut to_chan).await;
        let _ = to_chan.shutdown().await;
        std::future::pending::<()>().await;
    };
    let downstream = copy_one_way(&mut from_chan, &mut stdout);
    let received = tokio::select! {
        _ = upstream => 0,
        copied = downstream => copied.unwrap_or(0),
    };
    let _ = stdout.flush().await;
    (to_chan.written(), received)
}

/// Once there is a session, waits for the QUIC path it asked for to attach or fail.
async fn settle(slot: &mut Slot, quic: &mut QuicSlot, wait: Duration) {
    if session_for(slot, wait).await.is_none() {
        return;
    }
    let settled = quic.wait_for(|state| !matches!(state, QuicState::Pending));
    let _ = tokio::time::timeout(crate::quic::DEADLINE, settled).await;
}

/// Runs `pass` back to back for ever, yielding between passes so a pass that returns at once
/// (stdin at EOF) cannot starve the other tasks.
async fn repeat_forever<F, Fut>(mut pass: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    loop {
        pass().await;
        tokio::task::yield_now().await;
    }
}

/// Forwards local datagrams through a `chisel` channel whose destination is `dest/udp`.
async fn serve_udp(
    log: Logger,
    slot: Slot,
    quic: QuicSlot,
    wait: Duration,
    socket: UdpSocket,
    dest: String,
) {
    let limits = chisel_tunnel::udp::Limits::from_env(&|k| std::env::var(k).ok());
    let dest = format!("{dest}/udp");
    let result = chisel_tunnel::udp::listen(socket, limits, || async {
        open_tunnel(&mut slot.clone(), &quic, wait, &dest, &log)
            .await
            .map_err(|e| match e {
                Unopened::NoTunnel => std::io::Error::other("no SSH connection"),
                Unopened::Refused(text) => std::io::Error::other(text),
            })
    })
    .await;
    if let Err(e) = result {
        debug!(log, "tun: udp listener stopped: {e}");
    }
}

/// A `udpsocks` remote: SOCKS5 on the TCP listener, with `UDP ASSOCIATE` relayed on a UDP socket
/// bound to the same port (Go `newSocksProxy`, `socks_proxy.go:37-54`). A UDP bind failure keeps
/// TCP SOCKS available.
async fn serve_udpsocks(
    log: Logger,
    slot: Slot,
    quic: QuicSlot,
    wait: Duration,
    listener: TcpListener,
    name: String,
) {
    let for_lines = log.clone();
    let lines: chisel_tunnel::Log =
        Arc::new(move |line| info!(for_lines, "tun: proxy#{name}: {line}"));
    chisel_tunnel::serve_udpsocks(listener, lines, move |dest| {
        let (mut slot, quic, log) = (slot.clone(), quic.clone(), log.clone());
        async move { open_socks(&mut slot, &quic, wait, dest, &log).await }
    })
    .await;
}

/// One of a `udpsocks` connection's tunnels, `socks` or a SOCKS UDP association: over the
/// attached QUIC connection when there is one, else a `chisel` channel, as for
/// [`open_tunnel`].
async fn open_socks(
    slot: &mut Slot,
    quic: &QuicSlot,
    wait: Duration,
    dest: &str,
    log: &Logger,
) -> Result<Box<dyn Duplex>, chisel_tunnel::OpenFailure> {
    let path = quic.borrow().path();
    if let Some(opened) = open_over(path, dest).await {
        return opened.map_err(|text| chisel_tunnel::OpenFailure {
            kind: chisel_tunnel::OpenKind::Prohibited,
            text: Some(text),
        });
    }
    let session = session_for(slot, wait)
        .await
        .ok_or_else(chisel_tunnel::OpenFailure::no_tunnel)?;
    let chan = session
        .channel_open_custom("chisel", dest.as_bytes())
        .await
        .map_err(chisel_tunnel::OpenFailure::from)?;
    Ok(crate::lanes::channel_stream(chan, dest, quic, log))
}

/// Accepts local connections and tunnels each through a `chisel` channel, dropping a
/// connection that finds no tunnel within `wait`.
#[allow(clippy::too_many_arguments)]
async fn serve_remote(
    log: Logger,
    slot: Slot,
    quic: QuicSlot,
    wait: Duration,
    listener: TcpListener,
    name: String,
    dest: String,
    traffic: Option<Arc<Traffic>>,
) {
    let accept = || chisel_tunnel::tcp::accept(&listener);
    serve_accepted(log, accept, slot, quic, wait, name, dest, traffic).await;
}

/// [`serve_remote`]'s loop over any source of accepted connections, each counted on
/// `traffic` when there is one.
#[allow(clippy::too_many_arguments)]
async fn serve_accepted<A, F>(
    log: Logger,
    mut accept: A,
    slot: Slot,
    quic: QuicSlot,
    wait: Duration,
    name: String,
    dest: String,
    traffic: Option<Arc<Traffic>>,
) where
    A: FnMut() -> F,
    F: Future<Output = std::io::Result<TcpStream>>,
{
    let mut count = 0;
    loop {
        // Go's `runTCP`: log the error and stop serving this proxy rather than retry.
        let conn = match accept().await {
            Ok(conn) => conn,
            Err(e) => {
                info!(log, "tun: proxy#{name}: Accept error: {e}");
                return;
            }
        };
        let mut slot = slot.clone();
        let quic = quic.clone();
        let dest = dest.clone();
        count += 1;
        let name = format!("{name}: conn#{count}");
        let log = log.clone();
        let traffic = traffic.clone();
        tokio::spawn(async move {
            let open = open_tunnel(&mut slot, &quic, wait, &dest, &log);
            pipe_remote(
                conn,
                open,
                traffic.as_deref(),
                |line| debug!(log, "tun: proxy#{name}: {line}"),
                |line| info!(log, "tun: proxy#{name}: {line}"),
            )
            .await;
        });
    }
}

/// The attached QUIC connection, if any (decision 0008 §5).
pub(crate) type QuicSlot = watch::Receiver<QuicState>;

/// A new tunnel to `dest`, or UDP flow when it ends in `/udp`: on the attached QUIC connection
/// when there is one ([`open_over`]), else a `chisel` channel, which a UDP flow then gives a
/// datagram lane once QUIC attaches (0018 §7). An exit side that refuses is final, as it is
/// over SSH.
async fn open_tunnel(
    slot: &mut Slot,
    quic: &QuicSlot,
    wait: Duration,
    dest: &str,
    log: &Logger,
) -> Result<Box<dyn Duplex>, Unopened> {
    let path = quic.borrow().path();
    if let Some(opened) = open_over(path, dest).await {
        return opened.map_err(Unopened::Refused);
    }
    let channel = open_channel(slot, wait, dest).await?;
    Ok(crate::lanes::channel_stream(channel, dest, quic, log))
}

/// A proxy connection's `chisel` channel to `dest`: Go's `pipeRemote` waits up to `wait` for the
/// tunnel (`getSSH`), then opens the channel; either failure is what Go logs for it.
async fn open_channel(
    slot: &mut Slot,
    wait: Duration,
    dest: &str,
) -> Result<Channel<Msg>, Unopened> {
    let session = session_for(slot, wait).await.ok_or(Unopened::NoTunnel)?;
    session
        .channel_open_custom("chisel", dest.as_bytes())
        .await
        .map_err(|e| Unopened::Refused(chisel_tunnel::open_error_text(&e)))
}

/// The SSH client settings: Go's cipher order (see [`chisel_tunnel::ssh::preferred`]), and
/// with `require_pq` only the hybrid post-quantum key exchange.
fn ssh_config(require_pq: bool) -> client::Config {
    client::Config {
        preferred: chisel_tunnel::ssh::preferred_for(require_pq),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chisel_core::extensions::Capability;

    /// The client uses the shared SSH preferences in full (Go's cipher order, which the
    /// negotiated cipher follows, no compression, the pinned lists of `chisel_tunnel::ssh`).
    #[test]
    fn ssh_client_uses_the_shared_preferences() {
        assert_eq!(
            format!("{:?}", ssh_config(false).preferred),
            format!("{:?}", chisel_tunnel::ssh::preferred())
        );
        assert_eq!(
            format!("{:?}", ssh_config(true).preferred),
            format!("{:?}", chisel_tunnel::ssh::preferred_pq())
        );
    }

    /// An address every dial to fails at once, on every OS: port 0, which no process can
    /// listen on (crs-izc). A bound socket that is not listening would do on Linux only:
    /// macOS drops the SYN instead of refusing it (crs-bb55).
    const REFUSED_ADDR: &str = "127.0.0.1:0";

    /// A server URL every dial to fails at once.
    fn refused_server() -> ServerUrl {
        crate::server_url::parse_server_url(REFUSED_ADDR).unwrap()
    }

    /// A server that accepts TCP connections but never answers the upgrade, and its URL. It
    /// stops accepting when the listener is dropped.
    async fn silent_server() -> (TcpListener, ServerUrl) {
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url =
            crate::server_url::parse_server_url(&silent.local_addr().unwrap().to_string()).unwrap();
        (silent, url)
    }

    const UNLIMITED: Retry = Retry {
        max_count: -1,
        min_interval: Duration::from_millis(10),
        max_interval: Duration::from_millis(20),
    };

    /// Go's `runTCP` stops serving a proxy whose `Accept` fails; looping on the error would
    /// busy-spin (EMFILE fails again at once) instead.
    #[tokio::test]
    async fn accept_error_ends_the_proxy_instead_of_spinning() {
        let (_live, slot) = watch::channel(None);
        // Yields first so a spinning loop cannot starve the timeout that reports it.
        let fails = || async {
            tokio::task::yield_now().await;
            Err(std::io::Error::other("too many open files"))
        };
        let served = serve_accepted(
            crate::log::stderr().clone(),
            fails,
            slot,
            watch::channel(QuicState::Down).1,
            Duration::ZERO,
            "p".into(),
            "d".into(),
            None,
        );
        tokio::time::timeout(Duration::from_millis(200), served)
            .await
            .expect("serve loop kept spinning after an accept error");
    }

    /// Decision 0008 §5: when QUIC itself fails (the connection is closed), the tunnel is
    /// opened over SSH instead: here there is no SSH session either, so the fall-through shows
    /// as "no tunnel" and not as a refusal.
    #[tokio::test]
    async fn a_tunnel_falls_back_to_ssh_when_the_quic_connection_is_closed() {
        let (_listener, conn) = attached_connection(None).await;
        conn.close(0u32.into(), b"gone");
        let (_quic_tx, quic) = watch::channel(QuicState::Up(chisel_tunnel::quic::Path::new(conn)));
        let (_live, mut slot) = watch::channel(None);
        let log = crate::log::stderr();
        let opened = open_tunnel(&mut slot, &quic, Duration::ZERO, "x:1", log).await;
        assert!(matches!(opened, Err(Unopened::NoTunnel)));
    }

    /// A QUIC connection attached to a fresh listener, whose exit side is `tunnels`.
    async fn attached_connection(
        tunnels: Option<chisel_tunnel::quic::TunnelHandler>,
    ) -> (
        chisel_tunnel::quic::Listener,
        chisel_tunnel::quic::Connection,
    ) {
        let (listener, mut events) = chisel_tunnel::quic::Listener::bind_with(
            "127.0.0.1:0".parse().unwrap(),
            chisel_tunnel::quic::Settings::default(),
            tunnels,
        )
        .unwrap();
        let token = listener.issue(1);
        let conn = chisel_tunnel::quic::connect(
            listener.local_addr(),
            &listener.cert_sha256(),
            &token,
            false,
        )
        .await
        .unwrap();
        let _attached = events.recv().await;
        (listener, conn)
    }

    /// What `open_socks` gives for a QUIC refusal of `text`, with no SSH session to fall back to.
    async fn refused_socks(dest: &str, text: &'static str) -> chisel_tunnel::OpenFailure {
        let refuse: chisel_tunnel::quic::TunnelHandler = Arc::new(move |_, incoming| {
            tokio::spawn(incoming.refuse(text));
        });
        let (_listener, conn) = attached_connection(Some(refuse)).await;
        let path = chisel_tunnel::quic::Path::new(conn);
        let (_quic_tx, quic) = watch::channel(QuicState::Up(path));
        let (_live, mut slot) = watch::channel(None);
        open_socks(&mut slot, &quic, Duration::ZERO, dest, crate::log::stderr())
            .await
            .err()
            .unwrap()
    }

    /// A v0.4.0 server takes `udp` flows over QUIC but not SOCKS associations, and says so:
    /// that one goes to SSH. Any other refusal is final, as an SSH `Prohibited` is.
    #[tokio::test]
    async fn a_server_that_cannot_associate_over_quic_gets_an_ssh_channel_instead() {
        let dest = chisel_tunnel::SOCKS_UDP_DESTINATION;
        assert_eq!(
            refused_socks(dest, "not available over quic").await,
            chisel_tunnel::OpenFailure::no_tunnel()
        );
        for dest in [dest, chisel_tunnel::SOCKS_DESTINATION] {
            assert_eq!(
                refused_socks(dest, "access denied").await,
                chisel_tunnel::OpenFailure {
                    kind: chisel_tunnel::OpenKind::Prohibited,
                    text: Some("access denied".into()),
                }
            );
        }
    }

    /// Go's `runStdio` starts another pass whenever one ends, so a stdio remote outlives
    /// a closed channel (or no tunnel in time).
    #[tokio::test]
    async fn stdio_passes_repeat_after_each_one_ends() {
        let passes = std::sync::atomic::AtomicUsize::new(0);
        let result = tokio::time::timeout(
            Duration::from_millis(200),
            repeat_forever(|| async {
                passes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }),
        )
        .await;
        assert!(result.is_err(), "the loop must only end when cancelled");
        assert!(passes.load(std::sync::atomic::Ordering::SeqCst) > 3);
    }

    /// With the server gone every attempt fails; unlimited retries keep going until shutdown.
    #[tokio::test]
    async fn unlimited_retries_run_until_shutdown() {
        let server = refused_server();
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            run(
                &[],
                server,
                Vec::new(),
                Options::default(),
                UNLIMITED,
                &watch::channel(None).0,
                async {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                },
            ),
        )
        .await
        .expect("retry loop ignored the shutdown");
        assert_eq!(result, Ok(()));
    }

    /// With N retries the client makes N+1 attempts, then gives up with an error.
    #[tokio::test]
    async fn gives_up_after_max_retry_count() {
        let server = refused_server();
        let retry = Retry {
            max_count: 2,
            ..UNLIMITED
        };
        let result = run(
            &[],
            server,
            Vec::new(),
            Options::default(),
            retry,
            &watch::channel(None).0,
            std::future::pending(),
        )
        .await;
        assert_eq!(result, Err(Failure::GaveUp));
    }

    /// Go logs "Cancelled" and returns nil when its context is cancelled, even mid-connect:
    /// a server that never answers the upgrade must not hold the client up.
    #[tokio::test]
    async fn shutdown_while_connecting_is_a_clean_exit() {
        let (_silent, server) = silent_server().await;
        let opts = Options::default();
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            run(
                &[],
                server,
                Vec::new(),
                opts,
                UNLIMITED,
                &watch::channel(None).0,
                async {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                },
            ),
        )
        .await
        .expect("client ignored the shutdown");
        assert_eq!(result, Ok(()));
    }

    /// Go's `Dialer.HandshakeTimeout`: a server that accepts but never answers the upgrade fails
    /// the attempt once the timeout passes (B-157).
    #[tokio::test]
    async fn stalled_upgrade_fails_after_ws_timeout() {
        let (_silent, server) = silent_server().await;
        let opts = Options {
            ws_timeout: Some(Duration::from_millis(200)),
            ..Options::default()
        };
        let serves = Serves::of(&[]);
        let result = tokio::time::timeout(
            Duration::from_secs(3),
            connect_session(&server, opts, serves, dial_tcp(&server, opts)),
        )
        .await
        .expect("upgrade ignored the WebSocket timeout");
        assert!(result.is_err());
    }

    /// An embedded plain server on `port` ("0": any).
    async fn embedded(seed: &str, port: &str) -> chisel_server::Server {
        let mut config = chisel_server::Config::default();
        config.key_seed = seed.into();
        let server = chisel_server::Server::new(config).unwrap();
        server.start("127.0.0.1", port).await.unwrap();
        server
    }

    fn url_of(server: &chisel_server::Server) -> ServerUrl {
        let addr = server.local_addr().unwrap();
        crate::server_url::parse_server_url(&addr.to_string()).unwrap()
    }

    /// A TCP relay from `port` ("0": any) to `to`. Dropping the returned set drops the
    /// listener and every relayed connection, as a network outage would; a server's `close`
    /// would not, since it keeps its WebSocket sessions, like Go's `http.Server.Close`.
    async fn relay(port: u16, to: std::net::SocketAddr) -> (u16, JoinSet<()>) {
        let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut set = JoinSet::new();
        set.spawn(async move {
            let mut conns = JoinSet::new();
            while let Ok((mut from, _)) = listener.accept().await {
                conns.spawn(async move {
                    if let Ok(mut to) = TcpStream::connect(to).await {
                        let _ = tokio::io::copy_bidirectional(&mut from, &mut to).await;
                    }
                });
            }
        });
        (port, set)
    }

    /// Decision 0012 §5: while a jump hop is down, the hop behind it waits for it instead of
    /// spending attempts on it (here for far longer than `ssh_wait`), and follows it back up.
    #[tokio::test]
    async fn a_later_hop_waits_for_a_jump_hop_that_is_down() {
        let a = embedded("chain-wait-a", "0").await;
        let a_addr = a.local_addr().unwrap();
        let (a_port, link) = relay(0, a_addr).await;
        let b = embedded("chain-wait-b", "0").await;
        let lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink_lines = lines.clone();
        let sink = chisel_core::log::LogSink::new(move |r: &chisel_core::log::Record<'_>| {
            sink_lines.lock().unwrap().push(r.line());
        });
        let log = Logger::new("client", false, Some(sink));
        let hop_log = log.fork("hop#1");
        let opts = Options {
            log: &log,
            ssh_wait: Duration::from_millis(100),
            ..Options::default()
        };
        let jump = Jump {
            server: crate::server_url::parse_server_url(&format!("127.0.0.1:{a_port}")).unwrap(),
            opts: Options {
                log: &hop_log,
                ..opts
            },
        };
        let live: Live = watch::Sender::new(None);
        let mut up = live.subscribe();
        let retry = Retry {
            max_count: -1,
            min_interval: Duration::from_millis(50),
            max_interval: Duration::from_millis(100),
        };
        let chain = [jump];
        let running = run(
            &chain,
            url_of(&b),
            Vec::new(),
            opts,
            retry,
            &live,
            std::future::pending(),
        );
        let outage = async {
            timeout_ok("first up", up.wait_for(Option::is_some)).await;
            drop(link);
            timeout_ok("down", up.wait_for(Option::is_none)).await;
            tokio::time::sleep(Duration::from_secs(1)).await;
            let _back = relay(a_port, a_addr).await;
            timeout_ok("back up", up.wait_for(Option::is_some)).await;
        };
        tokio::select! {
            result = running => panic!("the chain stopped: {result:?}"),
            () = outage => {}
        }
        let lines = lines.lock().unwrap();
        let spent: Vec<_> = lines
            .iter()
            .filter(|l| !l.starts_with("client: hop#1") && l.contains("Connection error"))
            .collect();
        assert!(spent.is_empty(), "the last hop spent attempts: {spent:#?}");
    }

    /// Awaits a watch condition, failing the test after 5 s with `what` was awaited.
    async fn timeout_ok<T, E: std::fmt::Debug>(what: &str, f: impl Future<Output = Result<T, E>>) {
        tokio::time::timeout(Duration::from_secs(5), f)
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for the last hop: {what}"))
            .unwrap();
    }

    /// A session runs over any byte stream, not only a TCP socket to the server URL: here an
    /// in-memory duplex whose far end is relayed to an embedded server, while the URL itself
    /// refuses every dial. A chained hop's transport is an SSH channel (decision 0012 §2).
    #[tokio::test]
    async fn a_session_runs_over_a_non_tcp_stream() {
        let embedded = embedded_server("").await;
        let addr = embedded.local_addr().unwrap();
        let (near, mut far) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut tcp = TcpStream::connect(addr).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut far, &mut tcp).await;
        });
        let server = refused_server();
        let (session, _ended) = tokio::time::timeout(
            Duration::from_secs(5),
            connect_session(&server, Options::default(), Serves::of(&[]), async {
                Ok(near)
            }),
        )
        .await
        .expect("handshake over the duplex stream stalled")
        .expect("handshake over the duplex stream failed");
        send_config(&session, &[], None, crate::log::stderr())
            .await
            .expect("config over the duplex stream refused");
    }

    /// A logger whose lines are collected.
    fn captured() -> (Logger, Arc<Mutex<Vec<String>>>) {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = lines.clone();
        let log = Logger::new(
            "client",
            false,
            Some(chisel_core::log::LogSink::new(move |r| {
                sink.lock().unwrap().push(r.line());
            })),
        );
        (log, lines)
    }

    /// Stand-in capability until extensions exist.
    const AUTH: Capability = Capability {
        name: "auth",
        versions: &[1, 2],
        wire_names: false,
    };

    /// A client implementing `capability`, with no pinned domain, and its offer.
    fn offering(capability: Capability) -> (Negotiation, Offer) {
        let ours = Negotiation {
            capabilities: vec![capability],
            domain: None,
        };
        let offer = Offer::of(&ours.capabilities);
        (ours, offer)
    }

    fn ok(payload: &[u8]) -> GlobalRequestReply {
        GlobalRequestReply::Success(payload.to_vec())
    }

    /// Go's client reads any payload of a `config` success as an error
    /// (`client/client_connect.go:135-137`), so a client that sent no offer does too
    /// (decision 0005 §2).
    #[test]
    fn without_an_offer_a_reply_payload_is_an_error_like_go() {
        let (log, lines) = captured();
        assert_eq!(read_reply(ok(b""), None, &log), Ok(Extensions::default()));
        assert_eq!(
            read_reply(ok(b"surprise"), None, &log),
            Err("surprise".to_string())
        );
        assert!(lines.lock().unwrap().is_empty());
    }

    /// A refusal is the same with or without an offer.
    #[test]
    fn a_refusal_is_an_error_with_or_without_an_offer() {
        let (log, _) = captured();
        let (ours, offer) = offering(AUTH);
        let denied = || GlobalRequestReply::Failure(b"access denied".to_vec());
        assert_eq!(
            read_reply(denied(), None, &log),
            Err("access denied".to_string())
        );
        assert_eq!(
            read_reply(denied(), Some((&ours, &offer)), &log),
            Err("access denied".to_string())
        );
    }

    /// Decision 0005 §2-§3: with an offer, the payload is the answer; a malformed one leaves
    /// plain mode on, with a warning.
    #[test]
    fn with_an_offer_the_payload_is_the_answer() {
        let (ours, offer) = offering(AUTH);
        let (log, lines) = captured();
        let agreed = read_reply(
            ok(br#"{"ChiselRsExtensions":{"V":1,"Accept":{"auth":2}}}"#),
            Some((&ours, &offer)),
            &log,
        )
        .unwrap();
        assert_eq!(agreed.version("auth"), Some(2));
        let malformed = read_reply(ok(b"{oops"), Some((&ours, &offer)), &log).unwrap();
        assert!(malformed.is_empty());
        assert_eq!(
            *lines.lock().unwrap(),
            [
                "client: Extensions: auth/2",
                "client: Ignoring malformed extension reply: compatible mode",
            ]
        );
    }

    /// Decision 0006 §5: after `config` the client logs the identity the server bound.
    #[test]
    fn the_bound_identity_is_logged() {
        let (ours, offer) = offering(chisel_core::identities::CAPABILITY);
        let (log, lines) = captured();
        read_reply(
            ok(br#"{"ChiselRsExtensions":{"V":1,"Accept":{"identity":1},"Data":{"identity":{"Name":"alice","Key":"SHA256:abc"}}}}"#),
            Some((&ours, &offer)),
            &log,
        )
        .unwrap();
        assert_eq!(
            *lines.lock().unwrap(),
            [
                "client: Extensions: identity/1",
                "client: Authenticated as identity alice (key SHA256:abc)",
            ]
        );
    }

    /// A password session (the server leaves `identity` out) logs no identity line.
    #[test]
    fn a_password_session_logs_no_identity() {
        let (ours, offer) = offering(chisel_core::identities::CAPABILITY);
        let (log, lines) = captured();
        read_reply(
            ok(br#"{"ChiselRsExtensions":{"V":1,"Accept":{}}}"#),
            Some((&ours, &offer)),
            &log,
        )
        .unwrap();
        assert_eq!(
            *lines.lock().unwrap(),
            ["client: Server accepted no extensions: compatible mode"]
        );
    }

    #[test]
    fn credentials_split_at_the_first_colon() {
        assert_eq!(credentials(Some("foo:bar")), ("foo".into(), "bar".into()));
        assert_eq!(credentials(Some("a:b:c")), ("a".into(), "b:c".into()));
    }

    // errno 104 is ECONNRESET on Linux only; other platforms word (and number) it differently.
    #[cfg(target_os = "linux")]
    #[test]
    fn reset_connections_read_like_go() {
        let reset = std::io::Error::from_raw_os_error(104); // ECONNRESET on Linux
        let wrapped = russh::Error::IO(std::io::Error::other(reset));
        assert_eq!(
            disconnect_cause(&wrapped).as_deref(),
            Some("connection reset by peer")
        );
    }

    /// A failed call on the server connection is worded as Go's `*net.OpError` for it, with
    /// both ends (`read tcp <local>-><server>: read: connection reset by peer`).
    #[tokio::test]
    async fn connection_errors_name_the_call_and_both_ends() {
        use tokio::io::AsyncReadExt;
        let local: std::net::SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let peer: std::net::SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let mut failing = chisel_tunnel::tcp::OpErrors::new(Resetting, local, peer);
        let err = failing.read(&mut [0; 8]).await.unwrap_err();
        let want = err.get_ref().unwrap().to_string();
        assert!(
            want.starts_with(&format!("read tcp {local}->{peer}: ")),
            "{want}"
        );
        let wrapped = russh::Error::IO(std::io::Error::other(err));
        assert_eq!(disconnect_cause(&wrapped).as_deref(), Some(want.as_str()));
    }

    /// Every read fails with an OS-level connection reset.
    struct Resetting;

    impl tokio::io::AsyncRead for Resetting {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Err(std::io::Error::from_raw_os_error(104)))
        }
    }

    impl tokio::io::AsyncWrite for Resetting {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(0))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn clean_closes_are_not_errors() {
        assert_eq!(disconnect_cause(&russh::Error::Disconnect), None);
        let eof = std::io::Error::from(std::io::ErrorKind::UnexpectedEof);
        assert_eq!(disconnect_cause(&russh::Error::IO(eof)), None);
    }

    #[test]
    fn credentials_are_empty_without_auth_or_colon() {
        assert_eq!(credentials(None), (String::new(), String::new()));
        assert_eq!(credentials(Some("nocolon")), (String::new(), String::new()));
    }

    /// An embedded plain chisel-rs server with `--auth` set to `auth` (empty: none). Like Go,
    /// it does not accept client keys.
    async fn embedded_server(auth: &str) -> chisel_server::Server {
        let mut config = chisel_server::Config::default();
        config.key_seed = "client-connect-test".into();
        config.auth = auth.into();
        let server = chisel_server::Server::new(config).unwrap();
        server.start("127.0.0.1", "0").await.unwrap();
        server
    }

    /// A logger whose lines are collected, and the collected lines.
    fn recording_log() -> (Logger, Arc<Mutex<Vec<String>>>) {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = lines.clone();
        let log = Logger::new(
            "client",
            true,
            Some(chisel_core::log::LogSink::new(move |r| {
                sink.lock().unwrap().push(r.line());
            })),
        );
        (log, lines)
    }

    /// The test-only ed25519 client key.
    fn test_identity() -> crate::reload::Reloaded<russh::keys::PrivateKey> {
        let log = Logger::new("client", false, None);
        crate::reload::Reloaded::fixed("identity key", Arc::new(chisel_test_keys::ed25519()), log)
    }

    /// `alice:<a password made up for this test>`.
    fn alice() -> String {
        format!("alice:{}", chisel_test_keys::password())
    }

    /// The SSH handshake and authentication with `opts`, against `server` over TCP.
    async fn authenticate(
        server: &chisel_server::Server,
        opts: Options<'_>,
    ) -> Result<(Handle<Handler>, Ended), String> {
        let addr = server.local_addr().unwrap();
        let url = crate::server_url::parse_server_url(&addr.to_string()).unwrap();
        tokio::time::timeout(
            Duration::from_secs(10),
            connect_session(&url, opts, Serves::of(&[]), dial_tcp(&url, opts)),
        )
        .await
        .expect("authentication stalled")
    }

    const FALLBACK_LINE: &str = "client: Server did not accept the client key (Go chisel, \
chisel-rs without --extended/--identities, or key not authorised): using password";

    /// Decision 0006 §4: a server that refuses the key (Go, or chisel-rs without
    /// `--identities`) gets the `--auth` password next, and the fallback is logged.
    #[tokio::test]
    async fn a_refused_key_falls_back_to_the_auth_password() {
        let auth = alice();
        let server = embedded_server(&auth).await;
        let (log, lines) = recording_log();
        let identity = test_identity();
        let opts = Options {
            log: &log,
            auth: Some(&auth),
            identity: Some(&identity),
            fingerprint: server.fingerprint(),
            ..Options::default()
        };
        let (session, _ended) = authenticate(&server, opts).await.expect("fallback failed");
        send_config(&session, &[], None, &log)
            .await
            .expect("config refused");
        assert!(
            lines.lock().unwrap().iter().any(|l| l == FALLBACK_LINE),
            "{:?}",
            lines.lock().unwrap()
        );
    }

    /// crs-wwxa.16: the fallback needs a pinned `--fingerprint`. Unpinned, the server is
    /// unproven, so the password is not sent (it is right, so connecting would prove it was)
    /// and the error says how to allow the fallback.
    #[tokio::test]
    async fn a_refused_key_without_a_pinned_fingerprint_does_not_send_the_password() {
        let auth = alice();
        let server = embedded_server(&auth).await;
        let (log, lines) = recording_log();
        let identity = test_identity();
        let opts = Options {
            log: &log,
            auth: Some(&auth),
            identity: Some(&identity),
            ..Options::default()
        };
        let err = authenticate(&server, opts).await.err().expect("connected");
        assert!(
            err.contains("not sending the --auth password") && err.contains("--fingerprint"),
            "{err}"
        );
        assert!(
            !lines.lock().unwrap().iter().any(|l| l == FALLBACK_LINE),
            "{:?}",
            lines.lock().unwrap()
        );
    }

    /// Decision 0006 §4: with no `--auth` to fall back on, a refused key fails with the reason.
    #[tokio::test]
    async fn a_refused_key_without_auth_fails_with_the_reason() {
        let server = embedded_server("").await;
        let (log, _lines) = recording_log();
        let identity = test_identity();
        let opts = Options {
            log: &log,
            identity: Some(&identity),
            ..Options::default()
        };
        let err = authenticate(&server, opts).await.err().expect("connected");
        assert!(
            err.contains("server does not accept client keys, and no --auth password is set"),
            "{err}"
        );
    }

    /// A wrong `--auth` password after the fallback fails as a plain password failure does.
    #[tokio::test]
    async fn a_wrong_password_after_the_fallback_fails_as_before() {
        let server = embedded_server(&alice()).await;
        let (log, _lines) = recording_log();
        let identity = test_identity();
        let wrong = alice();
        let opts = Options {
            log: &log,
            auth: Some(&wrong),
            identity: Some(&identity),
            fingerprint: server.fingerprint(),
            ..Options::default()
        };
        let err = authenticate(&server, opts).await.err().expect("connected");
        assert!(
            err.starts_with("ssh: handshake failed: ssh: unable to authenticate"),
            "{err}"
        );
    }

    /// Without an identity nothing changes: password only, and no fallback line.
    #[tokio::test]
    async fn without_an_identity_the_password_is_used_alone() {
        let auth = alice();
        let server = embedded_server(&auth).await;
        let (log, lines) = recording_log();
        let opts = Options {
            log: &log,
            auth: Some(&auth),
            ..Options::default()
        };
        let (session, _ended) = authenticate(&server, opts).await.expect("password failed");
        send_config(&session, &[], None, &log)
            .await
            .expect("config refused");
        assert!(
            !lines
                .lock()
                .unwrap()
                .iter()
                .any(|l| l.contains("client key")),
            "{:?}",
            lines.lock().unwrap()
        );
    }
}
