//! The QUIC data path's transport (decision 0008, amendment 1): a self-signed listener whose
//! certificate the peer pins by hash, and the attach stream that ties a QUIC connection to
//! the SSH session whose token it presents, then tunnels as streams (0008 §5): a header with
//! the destination, the exit side's answer byte, then raw bytes. Either end opens them: the
//! client for its forward remotes, the server for reverse ones. UDP flows ride datagrams.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chisel_core::quic::{
    ALPN, Refusal, STATUS_ATTACHED, STATUS_REFUSED, TOKEN_LEN, TokenStore, cert_sha256,
    decode_attach,
};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, SignatureScheme};
use tokio::sync::{Semaphore, mpsc};

use crate::quic_flows::Lane;

/// The QUIC connection type, for the crates that hold one.
pub use quinn::Connection;

/// The server name sent in the handshake. Trust comes from the pin, not the name.
const SERVER_NAME: &str = "chisel";

/// Application error codes on a closed connection or stream.
const CODE_REFUSED: u32 = 1;

/// How many connections may be mid-handshake or unattached at once (0008 §9).
const MAX_UNATTACHED: usize = 64;

/// How many streams an attached peer may hold open: one per tunnel or UDP flow. Before the
/// attach only the transport's few are allowed.
const ATTACHED_STREAMS: u32 = 4096;

/// quinn's keepalive and idle timeout (0008 §6): NAT mappings stay open, a dead path is noticed.
const KEEP_ALIVE: Duration = Duration::from_secs(15);
const MAX_IDLE: Duration = Duration::from_secs(60);

/// What a [`Listener`] is told to do.
#[derive(Debug, Clone, Copy)]
pub struct Settings {
    /// `--require-pq`: only the hybrid post-quantum TLS groups (amendment 1, A2).
    pub require_pq: bool,
    /// How long a connection may take to attach after its handshake (0008 §4).
    pub attach_deadline: Duration,
    /// How long a token stays valid (0008 §3).
    pub token_lifetime: Duration,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            require_pq: false,
            attach_deadline: chisel_core::quic::ATTACH_DEADLINE,
            token_lifetime: chisel_core::quic::TOKEN_LIFETIME,
        }
    }
}

/// A QUIC connection tied to an SSH session.
#[derive(Debug)]
pub struct Attached {
    /// The session the token was issued for.
    pub session: u32,
    /// The peer's address.
    pub remote: SocketAddr,
    /// The connection and its datagram router; closing it ends the QUIC path.
    pub path: Path,
}

/// What happened on the listener.
#[derive(Debug)]
pub enum Event {
    /// A connection presented a valid token.
    Attached(Attached),
    /// A connection was refused: a wrong, used or expired token, a bad attach, or no attach in time.
    Refused { remote: SocketAddr, why: String },
}

/// A tunnel's byte stream over QUIC, once opened and answered.
pub type TunnelStream = tokio::io::Join<quinn::RecvStream, quinn::SendStream>;

/// A tunnel the peer asked for: its destination, not yet answered (decision 0008 §5).
pub struct Incoming {
    /// The destination, as the `chisel` channel's extra data carries it.
    pub dest: String,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    /// The connection's datagram router, for UDP flows.
    mux: crate::quic_flows::FlowMux,
}

/// The tunnel header's size limit: a destination is a short `host:port[/udp]` string.
const MAX_DEST: usize = 2048;

/// How long the peer may take to send a tunnel header.
const HEADER_DEADLINE: Duration = Duration::from_secs(10);

/// The exit side's answer byte after the header: yes, or no followed by the reason.
const TUNNEL_OK: u8 = 0;
const TUNNEL_REFUSED: u8 = 1;

/// The destination of a lane's setup stream: this, then the lane's name. No `host:port`
/// begins with it.
const LANE_PREFIX: &str = "lane/";

/// How long a lane's setup may wait for the exit side's answer: as long as the QUIC attach
/// itself may take (0008 §6).
pub const LANE_DEADLINE: Duration = Duration::from_secs(3);

/// The longest refusal text sent back.
const MAX_REASON: usize = 1024;

impl Incoming {
    /// Answers yes: the stream is then a plain byte pipe.
    pub async fn accept(mut self) -> Result<TunnelStream, String> {
        self.send
            .write_all(&[TUNNEL_OK])
            .await
            .map_err(|e| format!("quic tunnel: {e}"))?;
        Ok(tokio::io::join(self.recv, self.send))
    }

    /// Answers yes to a UDP flow: the answer carries the flow's id, and the flow's packets
    /// then travel as datagrams on this connection (0008 §5).
    pub async fn accept_flow(mut self) -> Result<crate::quic_flows::FlowStream, String> {
        let (id, mut flow) = self.mux.register_new();
        self.answer_id(id).await?;
        flow.bind_setup(self.send, self.recv);
        Ok(flow)
    }

    /// The name of the packet lane asked for, when the setup stream asks for one.
    pub fn lane_name(&self) -> Option<&str> {
        self.dest.strip_prefix(LANE_PREFIX)
    }

    /// Answers yes to a lane: as [`Incoming::accept_flow`], for packets.
    pub async fn accept_lane(mut self) -> Result<Lane, String> {
        let (id, mut lane) = self.mux.register_new_lane();
        self.answer_id(id).await?;
        lane.bind_setup(self.send, self.recv);
        Ok(lane)
    }

    /// The yes of a datagram flow: the answer byte and the flow's id.
    async fn answer_id(&mut self, id: u32) -> Result<(), String> {
        let mut answer = vec![TUNNEL_OK];
        answer.extend_from_slice(&id.to_be_bytes());
        self.send
            .write_all(&answer)
            .await
            .map_err(|e| format!("quic tunnel: {e}"))
    }

    /// Answers no, with the text the entry side logs as `Stream error: <text>`.
    pub async fn refuse(mut self, text: &str) {
        let text = &text.as_bytes()[..text.len().min(MAX_REASON)];
        let mut answer = vec![TUNNEL_REFUSED];
        answer.extend_from_slice(&(text.len() as u16).to_be_bytes());
        answer.extend_from_slice(text);
        let _ = self.send.write_all(&answer).await;
        let _ = self.send.finish();
        let _ = tokio::time::timeout(Duration::from_secs(1), self.send.stopped()).await;
    }
}

/// Serves the tunnels an attached session's peer opens.
pub type TunnelHandler = Arc<dyn Fn(u32, Incoming) + Send + Sync>;

/// Why a tunnel could not be opened over QUIC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenError {
    /// The exit side refused, with its text: the same refusal the SSH path would give.
    Refused(String),
    /// QUIC itself failed (closed connection, reset stream): the caller uses the SSH path.
    Transport(String),
}

impl OpenError {
    fn transport(e: impl std::fmt::Display) -> OpenError {
        OpenError::Transport(e.to_string())
    }
}

/// Opens a tunnel to `dest` over an attached connection and waits for the exit side's answer.
pub async fn open_tunnel(conn: &quinn::Connection, dest: &str) -> Result<TunnelStream, OpenError> {
    let (send, mut recv) = open_request(conn, dest)
        .await
        .map_err(OpenError::transport)?;
    read_answer(&mut recv).await?;
    Ok(tokio::io::join(recv, send))
}

/// An attached connection with its datagram router: what an entry side opens tunnels over.
#[derive(Clone, Debug)]
pub struct Path {
    pub conn: quinn::Connection,
    mux: crate::quic_flows::FlowMux,
}

impl Path {
    /// Starts routing the connection's datagrams.
    pub fn new(conn: quinn::Connection) -> Path {
        let mux = crate::quic_flows::FlowMux::start(conn.clone());
        Path { conn, mux }
    }

    /// A TCP-like tunnel to `dest` (see [`open_tunnel`]).
    pub async fn open_tunnel(&self, dest: &str) -> Result<TunnelStream, OpenError> {
        open_tunnel(&self.conn, dest).await
    }

    /// A UDP flow to `dest`, which ends in `/udp` (see [`open_flow`]).
    pub async fn open_flow(&self, dest: &str) -> Result<crate::quic_flows::FlowStream, OpenError> {
        open_flow(&self.conn, &self.mux, dest).await
    }

    /// Opens the packet lane `name` and waits for the exit side's answer, for at most
    /// [`LANE_DEADLINE`]: an exit side that never answers is a transport error, so the caller
    /// moves on, where a refusal would be final.
    pub async fn open_lane(&self, name: &str) -> Result<Lane, OpenError> {
        let dest = format!("{LANE_PREFIX}{name}");
        let setup = open_datagram_setup(&self.conn, &dest);
        let (send, recv, id) = tokio::time::timeout(LANE_DEADLINE, setup)
            .await
            .map_err(|_| OpenError::Transport("timed out".into()))??;
        let mut lane = self.mux.register_lane(id);
        lane.bind_setup(send, recv);
        Ok(lane)
    }

    /// The largest packet a lane of this path can carry, once path-MTU discovery has had up
    /// to `limit` to settle (decision 0019 §2): quinn starts at 1200-byte packets and raises
    /// them, so the first answer is not the path's. `None` without datagrams.
    pub async fn settle_budget(&self, limit: Duration) -> Option<usize> {
        /// How often the budget is looked at.
        const TICK: Duration = Duration::from_millis(10);
        /// The least time it must hold to count as settled.
        const QUIET: Duration = Duration::from_millis(200);
        let start = tokio::time::Instant::now();
        let mut budget = self.conn.max_datagram_size()?;
        let mut held_since = start;
        while start.elapsed() < limit {
            // A probe is answered after a round trip, so wait for two.
            let quiet = QUIET.max(self.conn.rtt() * 2);
            let enough = budget >= crate::l3::MIN_MTU + crate::quic_flows::ID_LEN;
            if enough && held_since.elapsed() >= quiet {
                break;
            }
            tokio::time::sleep(TICK).await;
            let now = self.conn.max_datagram_size()?;
            if now != budget {
                (budget, held_since) = (now, tokio::time::Instant::now());
            }
        }
        budget.checked_sub(crate::quic_flows::ID_LEN)
    }

    /// Serves the tunnels and flows the peer opens, until the connection ends.
    pub async fn serve(&self, serve: impl Fn(Incoming)) {
        while let Some(incoming) = next_tunnel(&self.conn, &self.mux).await {
            serve(incoming);
        }
    }

    /// The stream to `dest` that this kind of destination takes: a SOCKS UDP association, a
    /// UDP flow for `…/udp`, else a tunnel.
    async fn open(&self, dest: &str) -> Result<Box<dyn Duplex>, OpenError> {
        Ok(if dest == crate::socks_udp::UDP_DESTINATION {
            Box::new(self.open_socks_udp().await?)
        } else if dest.ends_with("/udp") {
            Box::new(self.open_flow(dest).await?)
        } else {
            Box::new(self.open_tunnel(dest).await?)
        })
    }

    /// A SOCKS UDP association: a flow carrying the `socks-udp-v1` frames, one per datagram.
    /// The exit side's yes stands for its `READY` marker, which is handed out first here, so
    /// the entry side reads the flow as it reads the channel.
    pub async fn open_socks_udp(
        &self,
    ) -> Result<crate::Prefixed<crate::quic_flows::FlowStream>, OpenError> {
        let flow = self.open_flow(crate::socks_udp::UDP_DESTINATION).await?;
        Ok(crate::Prefixed::with_prefix(
            crate::socks_udp::READY.to_vec(),
            flow,
        ))
    }
}

/// One tunnel's byte stream, over QUIC or an SSH channel.
pub trait Duplex: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Duplex for T {}

/// The refusal of a v0.4.0 server, which takes streams and UDP flows over QUIC but not SOCKS
/// UDP associations.
const NOT_OVER_QUIC: &str = "not available over quic";

/// Opens `dest` over `path`. `None` says to use an SSH channel instead: there is no path, or
/// QUIC itself failed (a closed connection, a reset stream). An exit side that refused is
/// final, as it is over SSH: `Err` with its text.
pub async fn open_over(path: Option<Path>, dest: &str) -> Option<Result<Box<dyn Duplex>, String>> {
    match path?.open(dest).await {
        Ok(stream) => Some(Ok(stream)),
        Err(OpenError::Refused(text)) if text != NOT_OVER_QUIC => Some(Err(text)),
        Err(_) => None,
    }
}

/// Opens a stream and sends the tunnel header for `dest`.
async fn open_request(
    conn: &quinn::Connection,
    dest: &str,
) -> Result<(quinn::SendStream, quinn::RecvStream), io::Error> {
    let (mut send, recv) = conn.open_bi().await.map_err(io::Error::other)?;
    let mut header = (dest.len() as u16).to_be_bytes().to_vec();
    header.extend_from_slice(dest.as_bytes());
    send.write_all(&header).await.map_err(io::Error::other)?;
    Ok((send, recv))
}

/// Reads the exit side's answer: `Ok` on yes, `Refused` with its text on no.
async fn read_answer(recv: &mut quinn::RecvStream) -> Result<(), OpenError> {
    let mut status = [0u8; 1];
    recv.read_exact(&mut status)
        .await
        .map_err(OpenError::transport)?;
    if status[0] == TUNNEL_OK {
        return Ok(());
    }
    let mut len = [0u8; 2];
    recv.read_exact(&mut len)
        .await
        .map_err(OpenError::transport)?;
    let mut text = vec![0u8; usize::from(u16::from_be_bytes(len)).min(MAX_REASON)];
    recv.read_exact(&mut text)
        .await
        .map_err(OpenError::transport)?;
    Err(OpenError::Refused(
        String::from_utf8_lossy(&text).into_owned(),
    ))
}

/// Opens a UDP flow to `dest` (ending in `/udp`, or a SOCKS UDP association) over an attached connection: the exit side's
/// answer, then datagrams through `mux`. `Transport` also when the path carries no datagrams.
pub async fn open_flow(
    conn: &quinn::Connection,
    mux: &crate::quic_flows::FlowMux,
    dest: &str,
) -> Result<crate::quic_flows::FlowStream, OpenError> {
    let (send, recv, id) = open_datagram_setup(conn, dest).await?;
    let mut flow = mux.register(id);
    flow.bind_setup(send, recv);
    Ok(flow)
}

/// The setup of a datagram flow or lane: the header for `dest`, the exit side's yes, and the
/// id it chose.
async fn open_datagram_setup(
    conn: &quinn::Connection,
    dest: &str,
) -> Result<(quinn::SendStream, quinn::RecvStream, u32), OpenError> {
    if conn.max_datagram_size().is_none() {
        return Err(OpenError::Transport("datagrams are not available".into()));
    }
    let (send, mut recv) = open_request(conn, dest)
        .await
        .map_err(OpenError::transport)?;
    read_answer(&mut recv).await?;
    let mut id = [0u8; crate::quic_flows::ID_LEN];
    recv.read_exact(&mut id)
        .await
        .map_err(OpenError::transport)?;
    Ok((send, recv, u32::from_be_bytes(id)))
}

/// Reads the next tunnel header off `conn`; a stream with a bad or late header is reset.
async fn next_tunnel(
    conn: &quinn::Connection,
    mux: &crate::quic_flows::FlowMux,
) -> Option<Incoming> {
    loop {
        let (send, mut recv) = conn.accept_bi().await.ok()?;
        let header = tokio::time::timeout(HEADER_DEADLINE, async {
            let mut len = [0u8; 2];
            recv.read_exact(&mut len).await.ok()?;
            let len = usize::from(u16::from_be_bytes(len));
            if len == 0 || len > MAX_DEST {
                return None;
            }
            let mut dest = vec![0u8; len];
            recv.read_exact(&mut dest).await.ok()?;
            String::from_utf8(dest).ok()
        })
        .await;
        match header {
            Ok(Some(dest)) => {
                return Some(Incoming {
                    dest,
                    send,
                    recv,
                    mux: mux.clone(),
                });
            }
            _ => {
                let (mut send, mut recv) = (send, recv);
                let _ = send.reset(CODE_REFUSED.into());
                let _ = recv.stop(CODE_REFUSED.into());
            }
        }
    }
}

/// The UDP listener of one server.
pub struct Listener {
    endpoint: quinn::Endpoint,
    cert_sha256: String,
    tokens: Arc<Mutex<TokenStore>>,
    accepting: tokio::task::AbortHandle,
}

impl Listener {
    /// Binds `addr` and serves in the background; attaches and refusals come back as events.
    pub fn bind(
        addr: SocketAddr,
        settings: Settings,
    ) -> Result<(Listener, mpsc::UnboundedReceiver<Event>), String> {
        Listener::bind_with(addr, settings, None)
    }

    /// [`Listener::bind`], with `tunnels` serving what attached connections open. Without it
    /// every stream after the attach stream is refused.
    pub fn bind_with(
        addr: SocketAddr,
        settings: Settings,
        tunnels: Option<TunnelHandler>,
    ) -> Result<(Listener, mpsc::UnboundedReceiver<Event>), String> {
        let key = rcgen::KeyPair::generate().map_err(|e| format!("quic: certificate: {e}"))?;
        let cert = rcgen::CertificateParams::new(vec![SERVER_NAME.to_owned()])
            .and_then(|params| params.self_signed(&key))
            .map_err(|e| format!("quic: certificate: {e}"))?;
        let der = cert.der().clone();
        let hash = cert_sha256(der.as_ref());
        let mut crypto = rustls::ServerConfig::builder_with_provider(provider(settings.require_pq))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| format!("quic: tls: {e}"))?
            .with_no_client_auth()
            .with_single_cert(
                vec![der],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .map_err(|e| format!("quic: tls: {e}"))?;
        crypto.alpn_protocols = vec![ALPN.to_vec()];
        let crypto = QuicServerConfig::try_from(crypto).map_err(|e| format!("quic: tls: {e}"))?;
        let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        config.transport_config(transport());
        let endpoint = quinn::Endpoint::server(config, addr).map_err(|e| format!("quic: {e}"))?;
        let tokens = Arc::new(Mutex::new(TokenStore::new(settings.token_lifetime)));
        let (events, rx) = mpsc::unbounded_channel();
        let accepting = tokio::spawn(accept_loop(
            endpoint.clone(),
            tokens.clone(),
            settings.attach_deadline,
            events,
            tunnels,
        ))
        .abort_handle();
        let listener = Listener {
            endpoint,
            cert_sha256: hash,
            tokens,
            accepting,
        };
        Ok((listener, rx))
    }

    /// The bound address.
    pub fn local_addr(&self) -> SocketAddr {
        self.endpoint
            .local_addr()
            .expect("a bound endpoint has an address")
    }

    /// The SHA-256 of the certificate the listener presents, as hex.
    pub fn cert_sha256(&self) -> String {
        self.cert_sha256.clone()
    }

    /// A fresh single-use token for `session`.
    pub fn issue(&self, session: u32) -> [u8; TOKEN_LEN] {
        self.tokens.lock().unwrap().issue(session, Instant::now())
    }

    /// Forgets the token `session` still holds, when it ends.
    pub fn forget(&self, session: u32) {
        self.tokens.lock().unwrap().forget(session);
    }

    /// Stops listening and closes every connection.
    pub fn close(&self) {
        self.accepting.abort();
        self.endpoint.close(0u32.into(), b"closing");
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.close();
    }
}

/// The TLS provider: aws-lc-rs, which has the hybrid post-quantum groups. With `require_pq`
/// only the hybrids (amendment 1, A2); otherwise the default order, hybrid first.
fn provider(require_pq: bool) -> Arc<CryptoProvider> {
    if require_pq {
        chisel_core::tls::pq_provider()
    } else {
        Arc::new(aws_lc_rs::default_provider())
    }
}

fn transport() -> Arc<quinn::TransportConfig> {
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(8u32.into())
        .max_concurrent_uni_streams(0u32.into())
        .keep_alive_interval(Some(KEEP_ALIVE))
        .max_idle_timeout(Some(MAX_IDLE.try_into().expect("a valid idle timeout")));
    Arc::new(transport)
}

async fn accept_loop(
    endpoint: quinn::Endpoint,
    tokens: Arc<Mutex<TokenStore>>,
    deadline: Duration,
    events: mpsc::UnboundedSender<Event>,
    tunnels: Option<TunnelHandler>,
) {
    let unattached = Arc::new(Semaphore::new(MAX_UNATTACHED));
    while let Some(incoming) = endpoint.accept().await {
        let Ok(permit) = unattached.clone().try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let (tokens, events, tunnels) = (tokens.clone(), events.clone(), tunnels.clone());
        tokio::spawn(async move {
            let remote = incoming.remote_address();
            let Ok(conn) = incoming.await else {
                return;
            };
            let attached = tokio::time::timeout(deadline, attach(&conn, &tokens)).await;
            let outcome = match attached {
                Ok(outcome) => outcome,
                Err(_) => {
                    conn.close(CODE_REFUSED.into(), b"attach timeout");
                    Err("no attach within the deadline".to_owned())
                }
            };
            drop(permit);
            match outcome {
                Ok((session, control)) => {
                    conn.set_max_concurrent_bi_streams(ATTACHED_STREAMS.into());
                    let path = Path::new(conn);
                    let _ = events.send(Event::Attached(Attached {
                        session,
                        remote,
                        path: path.clone(),
                    }));
                    serve_tunnels(path, control, session, tunnels).await;
                }
                Err(why) => {
                    let _ = events.send(Event::Refused { remote, why });
                }
            }
        });
    }
}

/// The attach stream's two halves, kept open as the connection's control stream.
type Control = (quinn::SendStream, quinn::RecvStream);

/// Reads the attach stream, redeems its token and answers with the status byte. A refused
/// connection is closed; the reason is returned for the event.
async fn attach(
    conn: &quinn::Connection,
    tokens: &Mutex<TokenStore>,
) -> Result<(u32, Control), String> {
    let (mut send, mut recv) = conn.accept_bi().await.map_err(|e| format!("attach: {e}"))?;
    let mut bytes = [0u8; 2 + TOKEN_LEN];
    let checked = match recv.read_exact(&mut bytes).await {
        Ok(()) => decode_attach(&bytes).and_then(|token| {
            tokens
                .lock()
                .unwrap()
                .redeem(&token, Instant::now())
                .map_err(|why| match why {
                    Refusal::Unknown => "token unknown, used or replaced".to_owned(),
                    Refusal::Expired => "token expired".to_owned(),
                })
        }),
        Err(e) => Err(format!("attach: {e}")),
    };
    match checked {
        Ok(session) => {
            send.write_all(&[STATUS_ATTACHED])
                .await
                .map_err(|e| format!("attach: {e}"))?;
            Ok((session, (send, recv)))
        }
        Err(why) => {
            let _ = send.write_all(&[STATUS_REFUSED]).await;
            let _ = send.finish();
            // Let the status byte reach the peer before the close overtakes it.
            let _ = tokio::time::timeout(Duration::from_secs(1), send.stopped()).await;
            conn.close(CODE_REFUSED.into(), b"refused");
            Err(why)
        }
    }
}

/// Serves the tunnels `conn` opens through `tunnels`, or refuses them when nothing serves.
/// The control stream stays open until the connection ends.
async fn serve_tunnels(
    path: Path,
    _control: Control,
    session: u32,
    tunnels: Option<TunnelHandler>,
) {
    path.serve(|incoming| match &tunnels {
        Some(serve) => serve(session, incoming),
        None => {
            tokio::spawn(incoming.refuse("quic: tunnels are not served"));
        }
    })
    .await;
}

/// Connects to `addr`, pinning the certificate whose SHA-256 is `cert_sha256`, and attaches
/// with `token`. The connection is ready for the session's data once this returns.
pub async fn connect(
    addr: SocketAddr,
    cert_sha256: &str,
    token: &[u8; TOKEN_LEN],
    require_pq: bool,
) -> Result<quinn::Connection, String> {
    let conn = handshake(addr, cert_sha256, provider(require_pq)).await?;
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| format!("quic attach: {e}"))?;
    send.write_all(&chisel_core::quic::encode_attach(token))
        .await
        .map_err(|e| format!("quic attach: {e}"))?;
    let mut status = [0u8; 1];
    recv.read_exact(&mut status)
        .await
        .map_err(|e| format!("quic attach refused: {e}"))?;
    if status[0] != STATUS_ATTACHED {
        return Err(format!("quic attach refused (status {})", status[0]));
    }
    // The server may now open streams too (reverse remotes).
    conn.set_max_concurrent_bi_streams(ATTACHED_STREAMS.into());
    // The control stream stays open for the life of the connection.
    let ended = conn.clone();
    tokio::spawn(async move {
        let _keep = (send, recv);
        ended.closed().await;
    });
    Ok(conn)
}

/// The handshake alone, pinning `cert_sha256`, with `provider`'s TLS groups.
async fn handshake(
    addr: SocketAddr,
    cert_sha256: &str,
    provider: Arc<CryptoProvider>,
) -> Result<quinn::Connection, String> {
    let verifier = Arc::new(Pin {
        sha256: cert_sha256.to_owned(),
        provider: provider.clone(),
    });
    let mut crypto = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("quic: tls: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    crypto.alpn_protocols = vec![ALPN.to_vec()];
    let crypto = QuicClientConfig::try_from(crypto).map_err(|e| format!("quic: tls: {e}"))?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    config.transport_config(transport());
    let bind: SocketAddr = if addr.is_ipv6() {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    } else {
        (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
    };
    let mut endpoint = quinn::Endpoint::client(bind).map_err(|e| format!("quic: {e}"))?;
    endpoint.set_default_client_config(config);
    endpoint
        .connect(addr, SERVER_NAME)
        .map_err(|e| format!("quic: {e}"))?
        .await
        .map_err(|e| format!("quic: {e}"))
}

/// Accepts exactly one certificate: the one whose SHA-256 the SSH session announced. There is
/// no CA store, no name check and no expiry check (0008 §4); the signatures are verified as
/// usual against the pinned certificate's key. This is the only verifier the QUIC path has.
#[derive(Debug)]
struct Pin {
    sha256: String,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pin {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if intermediates.is_empty() && cert_sha256(end_entity.as_ref()) == self.sha256 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::quic_flows::Sent;
    use chisel_core::quic::TOKEN_LEN;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const LOOPBACK: &str = "127.0.0.1:0";

    fn bind(settings: Settings) -> (Listener, mpsc::UnboundedReceiver<Event>) {
        Listener::bind(LOOPBACK.parse().unwrap(), settings).unwrap()
    }

    async fn event(rx: &mut mpsc::UnboundedReceiver<Event>) -> Event {
        tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("an event in time")
            .expect("the listener is open")
    }

    #[tokio::test]
    async fn a_valid_token_attaches_the_connection_to_its_session() {
        let (l, mut rx) = bind(Settings::default());
        let token = l.issue(5);
        let conn = connect(l.local_addr(), &l.cert_sha256(), &token, false)
            .await
            .unwrap();
        match event(&mut rx).await {
            Event::Attached(a) => {
                assert_eq!(a.session, 5);
                assert_eq!(a.remote.ip(), conn.remote_address().ip());
                assert!(a.remote.port() != 0);
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn a_wrong_token_is_refused_and_reported() {
        let (l, mut rx) = bind(Settings::default());
        l.issue(1);
        let err = connect(l.local_addr(), &l.cert_sha256(), &[0; TOKEN_LEN], false)
            .await
            .unwrap_err();
        assert!(err.contains("refused"), "{err}");
        assert!(matches!(event(&mut rx).await, Event::Refused { .. }));
    }

    #[tokio::test]
    async fn a_token_works_once() {
        let (l, mut rx) = bind(Settings::default());
        let token = l.issue(2);
        connect(l.local_addr(), &l.cert_sha256(), &token, false)
            .await
            .unwrap();
        assert!(matches!(event(&mut rx).await, Event::Attached(_)));
        let err = connect(l.local_addr(), &l.cert_sha256(), &token, false)
            .await
            .unwrap_err();
        assert!(err.contains("refused"), "{err}");
        assert!(matches!(event(&mut rx).await, Event::Refused { .. }));
    }

    #[tokio::test]
    async fn an_expired_token_is_refused() {
        let (l, mut rx) = bind(Settings {
            token_lifetime: Duration::from_millis(50),
            ..Settings::default()
        });
        let token = l.issue(3);
        tokio::time::sleep(Duration::from_millis(120)).await;
        let err = connect(l.local_addr(), &l.cert_sha256(), &token, false)
            .await
            .unwrap_err();
        assert!(err.contains("refused"), "{err}");
        assert!(matches!(event(&mut rx).await, Event::Refused { .. }));
    }

    #[tokio::test]
    async fn a_certificate_that_does_not_match_the_pin_fails_the_handshake() {
        let (l, mut rx) = bind(Settings::default());
        let token = l.issue(4);
        let err = connect(l.local_addr(), &"00".repeat(32), &token, false)
            .await
            .unwrap_err();
        assert!(!err.is_empty());
        // The token was never presented, so it still works with the right pin.
        connect(l.local_addr(), &l.cert_sha256(), &token, false)
            .await
            .unwrap();
        assert!(matches!(event(&mut rx).await, Event::Attached(_)));
    }

    #[tokio::test]
    async fn a_connection_that_does_not_attach_in_time_is_closed() {
        let (l, mut rx) = bind(Settings {
            attach_deadline: Duration::from_millis(200),
            ..Settings::default()
        });
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let conn = handshake(l.local_addr(), &l.cert_sha256(), provider)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), conn.closed())
            .await
            .expect("closed by the server");
        match event(&mut rx).await {
            Event::Refused { why, .. } => assert!(why.contains("attach"), "{why}"),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn a_first_stream_that_is_not_an_attach_is_refused() {
        let (l, mut rx) = bind(Settings::default());
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let conn = handshake(l.local_addr(), &l.cert_sha256(), provider)
            .await
            .unwrap();
        let (mut send, _recv) = conn.open_bi().await.unwrap();
        let _ = send.write_all(b"GET / HTTP/1.1\r\n\r\n").await;
        let _ = send.finish();
        tokio::time::timeout(Duration::from_secs(5), conn.closed())
            .await
            .expect("closed by the server");
        assert!(matches!(event(&mut rx).await, Event::Refused { .. }));
    }

    #[tokio::test]
    async fn once_attached_a_stream_that_is_not_a_tunnel_header_is_refused() {
        let (l, mut rx) = bind(Settings::default());
        let token = l.issue(6);
        let conn = connect(l.local_addr(), &l.cert_sha256(), &token, false)
            .await
            .unwrap();
        assert!(matches!(event(&mut rx).await, Event::Attached(_)));
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let _ = send.write_all(b"hello").await;
        let _ = send.finish();
        let read = tokio::time::timeout(Duration::from_secs(5), recv.read_to_end(16))
            .await
            .expect("the server answers");
        assert!(read.is_err(), "the stream is reset, not served: {read:?}");
        assert!(
            conn.max_datagram_size().is_some(),
            "datagrams are on once attached"
        );
    }

    #[tokio::test]
    async fn require_pq_refuses_a_client_without_the_hybrid_groups() {
        let (l, _rx) = bind(Settings {
            require_pq: true,
            ..Settings::default()
        });
        let classical = Arc::new(rustls::crypto::CryptoProvider {
            kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
            ..rustls::crypto::aws_lc_rs::default_provider()
        });
        assert!(
            handshake(l.local_addr(), &l.cert_sha256(), classical)
                .await
                .is_err()
        );
        let token = l.issue(8);
        connect(l.local_addr(), &l.cert_sha256(), &token, true)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_require_pq_client_connects_to_a_default_server() {
        let (l, _rx) = bind(Settings::default());
        let token = l.issue(9);
        connect(l.local_addr(), &l.cert_sha256(), &token, true)
            .await
            .unwrap();
    }

    /// A handler that answers every tunnel by destination: `refuse:<text>` is refused with
    /// `<text>`, anything else is accepted and echoed.
    fn echo_handler() -> TunnelHandler {
        Arc::new(|session, incoming| {
            tokio::spawn(async move {
                assert_eq!(session, 11);
                match incoming.dest.strip_prefix("refuse:") {
                    Some(text) => {
                        let text = text.to_owned();
                        incoming.refuse(&text).await;
                    }
                    None => {
                        let mut stream = incoming.accept().await.unwrap();
                        let mut buf = [0u8; 1024];
                        while let Ok(n) = stream.read(&mut buf).await {
                            if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                        let _ = stream.shutdown().await;
                    }
                }
            });
        })
    }

    async fn attached_with_handler() -> (Listener, quinn::Connection) {
        let (l, mut rx) = Listener::bind_with(
            "127.0.0.1:0".parse().unwrap(),
            Settings::default(),
            Some(echo_handler()),
        )
        .unwrap();
        let token = l.issue(11);
        let conn = connect(l.local_addr(), &l.cert_sha256(), &token, false)
            .await
            .unwrap();
        assert!(matches!(event(&mut rx).await, Event::Attached(_)));
        (l, conn)
    }

    #[tokio::test]
    async fn an_accepted_tunnel_is_a_byte_pipe_to_the_handler() {
        let (_l, conn) = attached_with_handler().await;
        let mut stream = open_tunnel(&conn, "target.example:80").await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        stream.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn a_refused_tunnel_carries_the_exit_sides_text() {
        let (_l, conn) = attached_with_handler().await;
        let err = open_tunnel(&conn, "refuse:access denied")
            .await
            .err()
            .unwrap();
        assert_eq!(err, OpenError::Refused("access denied".into()));
    }

    #[tokio::test]
    async fn several_tunnels_share_one_connection() {
        let (_l, conn) = attached_with_handler().await;
        let mut a = open_tunnel(&conn, "a:1").await.unwrap();
        let mut b = open_tunnel(&conn, "b:2").await.unwrap();
        b.write_all(b"bb").await.unwrap();
        a.write_all(b"a").await.unwrap();
        let (mut x, mut y) = ([0u8; 1], [0u8; 2]);
        a.read_exact(&mut x).await.unwrap();
        b.read_exact(&mut y).await.unwrap();
        assert_eq!((&x, &y), (b"a", b"bb"));
    }

    /// SSH puts no small cap on the channels a session holds open, so an attached connection
    /// must not either: a browser behind a SOCKS remote holds dozens of tunnels at once.
    #[tokio::test]
    async fn an_attached_connection_holds_many_tunnels_open_at_once() {
        let (_l, conn) = attached_with_handler().await;
        let mut open = Vec::new();
        for n in 0..64 {
            let tunnel = tokio::time::timeout(
                Duration::from_secs(5),
                open_tunnel(&conn, &format!("t{n}:1")),
            )
            .await
            .unwrap_or_else(|_| panic!("tunnel {n} waited for stream credit"));
            open.push(tunnel.unwrap());
        }
    }

    #[tokio::test]
    async fn without_a_handler_a_valid_tunnel_request_is_refused() {
        let (l, mut rx) = bind(Settings::default());
        let token = l.issue(12);
        let conn = connect(l.local_addr(), &l.cert_sha256(), &token, false)
            .await
            .unwrap();
        assert!(matches!(event(&mut rx).await, Event::Attached(_)));
        let err = open_tunnel(&conn, "x:1").await.err().unwrap();
        assert!(matches!(err, OpenError::Refused(_)), "{err:?}");
    }

    #[tokio::test]
    async fn a_closed_connection_is_a_transport_error_not_a_refusal() {
        let (_l, conn) = attached_with_handler().await;
        conn.close(0u32.into(), b"bye");
        let err = open_tunnel(&conn, "x:1").await.err().unwrap();
        assert!(matches!(err, OpenError::Transport(_)), "{err:?}");
    }

    /// A handler that serves `/udp` destinations as datagram flows echoing every frame.
    fn flow_handler() -> TunnelHandler {
        Arc::new(|_session, incoming| {
            tokio::spawn(async move {
                if incoming.dest.ends_with("/udp") {
                    let mut flow = incoming.accept_flow().await.unwrap();
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = flow.read(&mut buf).await {
                        if n == 0 || flow.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                } else {
                    incoming.refuse("not a flow").await;
                }
            });
        })
    }

    async fn flow_pair() -> (Listener, quinn::Connection, crate::quic_flows::FlowMux) {
        let (l, mut rx) = Listener::bind_with(
            "127.0.0.1:0".parse().unwrap(),
            Settings::default(),
            Some(flow_handler()),
        )
        .unwrap();
        let token = l.issue(21);
        let conn = connect(l.local_addr(), &l.cert_sha256(), &token, false)
            .await
            .unwrap();
        assert!(matches!(event(&mut rx).await, Event::Attached(_)));
        let mux = crate::quic_flows::FlowMux::start(conn.clone());
        (l, conn, mux)
    }

    #[tokio::test]
    async fn a_udp_flow_carries_each_write_as_a_datagram_and_back() {
        let (_l, conn, mux) = flow_pair().await;
        let mut flow = open_flow(&conn, &mux, "target:53/udp").await.unwrap();
        flow.write_all(b"one").await.unwrap();
        flow.write_all(b"two!").await.unwrap();
        let mut buf = [0u8; 16];
        let n = flow.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"one");
        let n = flow.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"two!");
    }

    #[tokio::test]
    async fn a_write_too_big_for_the_path_is_dropped_and_counted_not_queued() {
        let (_l, conn, mux) = flow_pair().await;
        let mut flow = open_flow(&conn, &mux, "target:53/udp").await.unwrap();
        let too_big = vec![7u8; conn.max_datagram_size().unwrap() + 100];
        flow.write_all(&too_big).await.unwrap();
        flow.write_all(b"small").await.unwrap();
        let mut buf = [0u8; 64];
        let n = flow.read(&mut buf).await.unwrap();
        assert_eq!(
            &buf[..n],
            b"small",
            "the oversized datagram is gone, not split"
        );
        assert_eq!(mux.dropped(), 1);
    }

    #[tokio::test]
    async fn a_datagram_for_an_unknown_flow_is_dropped_and_the_connection_lives() {
        let (_l, conn, mux) = flow_pair().await;
        let mut bogus = 0xdead_beefu32.to_be_bytes().to_vec();
        bogus.extend_from_slice(b"junk");
        conn.send_datagram(bogus.into()).unwrap();
        let mut flow = open_flow(&conn, &mux, "target:53/udp").await.unwrap();
        flow.write_all(b"still fine").await.unwrap();
        let mut buf = [0u8; 32];
        let n = flow.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"still fine");
    }

    #[tokio::test]
    async fn a_flow_ends_for_both_sides_when_one_drops_it() {
        let (_l, conn, mux) = flow_pair().await;
        let mut flow = open_flow(&conn, &mux, "target:53/udp").await.unwrap();
        flow.write_all(b"x").await.unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(flow.read(&mut buf).await.unwrap(), 1);
        let mut other = open_flow(&conn, &mux, "t:1/udp").await.unwrap();
        drop(flow);
        // The other flow is unaffected, and a dropped one's id no longer routes.
        other.write_all(b"y").await.unwrap();
        assert_eq!(other.read(&mut buf).await.unwrap(), 1);
    }

    #[tokio::test]
    async fn a_refused_flow_carries_the_exit_sides_text() {
        let (_l, conn, mux) = flow_pair().await;
        let err = open_flow(&conn, &mux, "target:80").await.err().unwrap();
        assert_eq!(err, OpenError::Refused("not a flow".into()));
    }

    /// An exit side that accepts the lane `echo` and echoes its packets, never answers the
    /// lane `silent`, and refuses any other.
    fn lane_handler() -> TunnelHandler {
        Arc::new(|_, incoming: Incoming| {
            tokio::spawn(async move {
                if incoming.lane_name() == Some("silent") {
                    let _held = incoming;
                    return std::future::pending().await;
                }
                if incoming.lane_name() != Some("echo") {
                    return incoming.refuse("no such lane").await;
                }
                let mut lane = incoming.accept_lane().await.unwrap();
                while let Some(packet) = lane.recv().await {
                    lane.send(&packet);
                }
            });
        })
    }

    /// An entry side's path to a listener serving [`lane_handler`].
    async fn lane_path() -> (Listener, Path) {
        let (listener, mut rx) = Listener::bind_with(
            LOOPBACK.parse().unwrap(),
            Settings::default(),
            Some(lane_handler()),
        )
        .unwrap();
        let token = listener.issue(1);
        let conn = connect(
            listener.local_addr(),
            &listener.cert_sha256(),
            &token,
            false,
        )
        .await
        .unwrap();
        event(&mut rx).await;
        (listener, Path::new(conn))
    }

    /// A lane registered over a loopback connection: the entry side's end, the exit side's,
    /// the entry side's connection (to close it), and the listener that keeps it served.
    pub(crate) async fn lane_pair() -> (Lane, Lane, quinn::Connection, Listener) {
        let (exits, mut exit) = mpsc::unbounded_channel();
        let handler: TunnelHandler = Arc::new(move |_, incoming: Incoming| {
            let exits = exits.clone();
            tokio::spawn(async move {
                let _ = exits.send(incoming.accept_lane().await.unwrap());
            });
        });
        let (listener, mut rx) = Listener::bind_with(
            LOOPBACK.parse().unwrap(),
            Settings::default(),
            Some(handler),
        )
        .unwrap();
        let token = listener.issue(1);
        let conn = connect(
            listener.local_addr(),
            &listener.cert_sha256(),
            &token,
            false,
        )
        .await
        .unwrap();
        event(&mut rx).await;
        let entry = Path::new(conn.clone()).open_lane("pair").await.unwrap();
        let exit = exit.recv().await.expect("the exit side accepts");
        (entry, exit, conn, listener)
    }

    /// Decision 0019 §2: a lane is registered by name over a setup stream, then carries one
    /// packet per datagram, both ways.
    #[tokio::test]
    async fn a_named_lane_carries_packets_both_ways() {
        let (_listener, path) = lane_path().await;
        let mut lane = path.open_lane("echo").await.unwrap();
        for packet in [&b"one"[..], &[7u8; 900]] {
            assert_eq!(lane.send(packet), Sent::Sent);
            assert_eq!(lane.recv().await.unwrap(), packet);
        }
    }

    #[tokio::test]
    async fn a_refused_lane_carries_the_exit_sides_text() {
        let (_listener, path) = lane_path().await;
        let refused = path.open_lane("nothing").await.err();
        assert_eq!(refused, Some(OpenError::Refused("no such lane".into())));
    }

    /// Decision 0019 §2: the datagram budget, once path-MTU discovery has had its moment, is
    /// what a lane carries; on loopback that is above IPv6's 1280.
    #[tokio::test]
    async fn the_lane_budget_is_the_datagram_budget_less_the_lane_id() {
        let (_listener, path) = lane_path().await;
        let budget = path.settle_budget(Duration::from_secs(1)).await.unwrap();
        assert_eq!(
            budget,
            path.conn.max_datagram_size().unwrap() - crate::quic_flows::ID_LEN
        );
        assert!(budget >= crate::l3::MIN_MTU, "{budget}");
        let mut lane = path.open_lane("echo").await.unwrap();
        assert_eq!(lane.max_packet(), Some(budget));
        assert_eq!(lane.send(&vec![1u8; budget + 1]), Sent::TooBig);
        assert_eq!(lane.send(&vec![1u8; budget]), Sent::Sent);
        assert_eq!(lane.recv().await.unwrap().len(), budget);
    }

    /// A lane the exit side never answers fails by itself, as a transport error, so that its
    /// caller moves on (a refusal would be final).
    #[tokio::test]
    async fn an_unanswered_lane_gives_up_in_time() {
        let (_listener, path) = lane_path().await;
        let opened = tokio::time::timeout(Duration::from_secs(10), path.open_lane("silent")).await;
        let opened = opened.expect("the open gives up by itself");
        assert_eq!(opened.err(), Some(OpenError::Transport("timed out".into())));
    }

    #[tokio::test]
    async fn a_lane_ends_when_its_connection_does() {
        let (listener, path) = lane_path().await;
        let mut lane = path.open_lane("echo").await.unwrap();
        listener.close();
        let ended = tokio::time::timeout(Duration::from_secs(5), lane.recv()).await;
        assert_eq!(ended.unwrap(), None);
        assert_eq!(lane.send(b"late"), Sent::Closed);
    }
}
