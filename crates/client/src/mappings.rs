//! Dynamic port mappings, client side (decision 0011 §8, §9): the embedding API's types and
//! the client's set of mappings, which it asks the server for over `mapping-*@D` requests.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use chisel_core::duration::format_duration;
use chisel_core::extensions::Extensions;
use chisel_core::log::Logger;
use chisel_core::mappings::wire::{
    self, AddReply, AddRequest, Code, Limits, ListReply, ListRequest, Refusal, RemoveReply,
    RemoveRequest,
};
use chisel_core::remote::{Remote, decode_remote};
use russh::GlobalRequestReply;
use russh::client::Handle;

use chisel_tunnel::stats::{Traffic, Unopened, pipe_remote};
use chisel_tunnel::udp_flows::serve_peers;
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;

use crate::connect::{Handler, Slot};
use crate::log::{debug, info};

/// A wire message as JSON bytes.
macro_rules! json {
    ($value:expr) => {
        serde_json::to_vec(&$value).expect("serialises")
    };
}

/// A dynamic mapping to add: an id, unique per client, and one remote in chisel's syntax
/// (`R:127.0.0.1:20080:localhost:3000`, `5433:10.9.9.9:5432`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Mapping {
    /// 1 to 64 of `A-Z a-z 0-9 . _ -`.
    pub id: String,
    pub remote: String,
}

impl Mapping {
    pub fn new(id: impl Into<String>, remote: impl Into<String>) -> Mapping {
        Mapping {
            id: id.into(),
            remote: remote.into(),
        }
    }
}

/// A mapping as the client sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MappingStats {
    /// The mapping's id; `None` is kept for static remotes (decision 0010 §5).
    pub id: Option<String>,
    pub remote: String,
    pub state: MappingState,
    /// Where a reverse mapping's server listener is bound.
    pub bound: Option<String>,
    /// TCP connections open now (decision 0010 §4). UDP flows are not counted yet.
    pub connections: u64,
    /// Bytes the mapping's connections sent into the tunnel: what a forward mapping's local
    /// side sent, or what a reverse mapping's target answered.
    pub bytes_sent: u64,
    /// Bytes the mapping's connections received from the tunnel.
    pub bytes_received: u64,
}

/// Whether a mapping is in place.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MappingState {
    /// The server holds it.
    Active,
    /// The server does not hold it, for this reason (a re-add was refused, or the server
    /// tore it down). It is retried on the next reconnect.
    Failed(String),
}

/// The limits the server gave this identity's mappings (decision 0011 §2, §7).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MappingLimits {
    /// Mappings this identity may hold at once, across its sessions.
    pub max: u16,
    /// Adds and removes allowed, as `10/s` or `30/m`.
    pub rate: String,
}

/// Why a mapping operation failed (decision 0011 §4, §8).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MappingError {
    /// `mappings` is not agreed on the current connection, or there is none.
    NotNegotiated(String),
    /// The server's policy does not allow it.
    Denied(String),
    /// A mapping with this id exists.
    Duplicate,
    /// There is no mapping with this id.
    NotFound,
    /// The identity or the server holds as many mappings as it may.
    Limit,
    /// Over the identity's rate of adds and removes.
    RateLimited,
    /// The id, remote or request is malformed.
    Invalid(String),
    /// A listener could not be bound.
    BindFailed(String),
    /// Not supported (yet): a remote that is no port mapping.
    Unsupported(String),
    /// The connection failed during the request.
    Connection(String),
}

impl std::fmt::Display for MappingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MappingError::NotNegotiated(m) => write!(f, "mappings not negotiated: {m}"),
            MappingError::Duplicate => f.write_str("a mapping with this id exists"),
            MappingError::NotFound => f.write_str("no mapping with this id"),
            MappingError::Limit => f.write_str("too many mappings"),
            MappingError::RateLimited => f.write_str("too many mapping changes: try again later"),
            MappingError::Denied(m)
            | MappingError::Invalid(m)
            | MappingError::BindFailed(m)
            | MappingError::Unsupported(m)
            | MappingError::Connection(m) => f.write_str(m),
        }
    }
}

impl From<Refusal> for MappingError {
    fn from(refusal: Refusal) -> MappingError {
        match refusal.code {
            Code::Denied => MappingError::Denied(refusal.text),
            Code::Duplicate => MappingError::Duplicate,
            Code::NotFound => MappingError::NotFound,
            Code::Limit => MappingError::Limit,
            Code::Rate => MappingError::RateLimited,
            Code::Invalid => MappingError::Invalid(refusal.text),
            Code::BindFailed => MappingError::BindFailed(refusal.text),
            Code::Unsupported => MappingError::Unsupported(refusal.text),
        }
    }
}

/// The limits in `agreed`, when `mappings` is agreed.
pub(crate) fn limits(agreed: &Extensions) -> Option<MappingLimits> {
    agreed.version(wire::CAPABILITY.name)?;
    let limits: Limits = agreed
        .data(wire::CAPABILITY.name)
        .and_then(|d| serde_json::from_value(d.clone()).ok())?;
    Some(MappingLimits {
        max: limits.max,
        rate: limits.rate,
    })
}

/// Where a reverse mapping's channel goes: the target's address, and whether it carries a UDP
/// peer's datagrams (§4) rather than a connection.
pub(crate) struct ReverseTarget {
    pub addr: String,
    pub udp: bool,
    /// The mapping's counters.
    pub traffic: Arc<Traffic>,
}

/// The client's mappings: the set it wants, in the order they were added, and the
/// connection's extension domain while `mappings` is agreed on it.
pub(crate) struct Mappings {
    log: Logger,
    /// The live connection, which a forward mapping's connections wait for, up to `wait`.
    slot: Slot,
    wait: Duration,
    /// One operation at a time, so the set follows the server's (§4).
    ops: tokio::sync::Mutex<()>,
    state: Arc<Mutex<State>>,
    /// How often a connection lists the server's mappings (§5).
    list_every: Duration,
    /// The static remotes, in their order, with their counters (decision 0010 §4).
    static_remotes: Vec<Static>,
}

/// A static remote of the config, as [`Mappings::list`] shows it.
struct Static {
    text: String,
    remote: Remote,
    traffic: Arc<Traffic>,
}

/// The periodic `mapping-list@D`'s interval (§5).
pub const LIST_EVERY: Duration = Duration::from_secs(30);

#[derive(Default)]
struct State {
    /// The wire-name domain of the current connection; `None` without `mappings` on it.
    domain: Option<String>,
    desired: Vec<Desired>,
}

struct Desired {
    id: String,
    text: String,
    remote: Remote,
    state: MappingState,
    bound: Option<String>,
    /// A forward mapping's local listener, which outlives connections (§9).
    local: Option<Local>,
    /// Its connections' counters, kept across a replace.
    traffic: Arc<Traffic>,
}

impl Desired {
    fn stats(&self) -> MappingStats {
        stats(
            Some(self.id.clone()),
            &self.text,
            self.state.clone(),
            self.bound.clone(),
            &self.traffic,
        )
    }
}

/// A mapping as the embedding API shows it, with its counters read now.
fn stats(
    id: Option<String>,
    remote: &str,
    state: MappingState,
    bound: Option<String>,
    traffic: &Traffic,
) -> MappingStats {
    MappingStats {
        id,
        remote: remote.to_owned(),
        state,
        bound,
        connections: traffic.open(),
        bytes_sent: traffic.sent(),
        bytes_received: traffic.received(),
    }
}

/// A forward mapping's local listener and its live connections.
struct Local {
    /// The address it listens on, as the remote gives it.
    addr: String,
    accept: JoinHandle<()>,
    conns: Arc<Mutex<Conns>>,
}

#[derive(Default)]
struct Conns {
    next: u64,
    live: HashMap<u64, JoinHandle<()>>,
}

impl Local {
    /// Close the listener, then every live connection, and wait until they are gone.
    async fn close(self) {
        self.close_after(Duration::ZERO).await;
    }

    /// Close the listener now; give the live connections up to `drain` to end by
    /// themselves, then close the rest, and wait until they are gone.
    async fn close_after(self, drain: Duration) {
        self.accept.abort();
        let _ = self.accept.await;
        let mut live = std::mem::take(&mut lock(&self.conns).live);
        let _ = tokio::time::timeout(drain, async {
            for task in live.values_mut() {
                let _ = task.await;
            }
        })
        .await;
        for task in live.values() {
            task.abort();
        }
        for task in live.into_values() {
            let _ = task.await;
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// What a request needs: the connection, and its domain.
pub(crate) struct Link<'a> {
    pub session: &'a Handle<Handler>,
    pub domain: &'a str,
}

impl std::fmt::Debug for Mappings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mappings").finish_non_exhaustive()
    }
}

impl Mappings {
    /// The mappings of a client whose config has the static remotes `static_remotes`, each as its
    /// text and decoded.
    pub fn new(
        log: Logger,
        slot: Slot,
        wait: Duration,
        list_every: Duration,
        static_remotes: Vec<(String, Remote)>,
    ) -> Mappings {
        Mappings {
            log,
            slot,
            wait,
            ops: tokio::sync::Mutex::default(),
            state: Arc::default(),
            list_every,
            static_remotes: static_remotes
                .into_iter()
                .map(|(text, remote)| Static {
                    text,
                    remote,
                    traffic: Arc::default(),
                })
                .collect(),
        }
    }

    /// The counters of static remote `i`, in config order.
    pub fn static_traffic(&self, i: usize) -> Option<Arc<Traffic>> {
        self.static_remotes.get(i).map(|s| s.traffic.clone())
    }

    /// The counters of the first static reverse remote whose target is `target`: what the
    /// server's `chisel` channel names.
    pub fn reverse_static_traffic(&self, target: &str) -> Option<Arc<Traffic>> {
        let s = self
            .static_remotes
            .iter()
            .find(|s| s.remote.reverse && s.remote.remote() == target);
        s.map(|s| s.traffic.clone())
    }

    /// Add every mapping again on a new connection, in order (§9). One the server refuses
    /// is marked `Failed`, and the others still come up; without `mappings` on the
    /// connection all are failed.
    pub async fn re_add(&self, session: &Handle<Handler>) {
        let _op = self.ops.lock().await;
        let wanted: Vec<Mapping> = self
            .state()
            .desired
            .iter()
            .map(|d| Mapping::new(d.id.clone(), d.text.clone()))
            .collect();
        let domain = self.domain();
        for m in wanted {
            let result = match &domain {
                Some(domain) => add_request(&Link { session, domain }, &m, false).await,
                None => Err(MappingError::NotNegotiated(
                    "the server did not agree to mappings".into(),
                )),
            };
            match &result {
                Ok(_) => info!(self.log, "Mapping {} re-added", m.id),
                Err(e) => info!(self.log, "Mapping {} not re-added: {e}", m.id),
            }
            self.settle(&m.id, result.map(|reply| reply.bound));
        }
    }

    /// Record what the server said of mapping `id`: active, bound where it says, or failed.
    fn settle(&self, id: &str, result: Result<Option<String>, MappingError>) {
        let mut state = self.state();
        if let Some(d) = state.desired.iter_mut().find(|d| d.id == id) {
            match result {
                Ok(bound) => {
                    d.state = MappingState::Active;
                    d.bound = bound;
                }
                Err(e) => d.state = MappingState::Failed(e.to_string()),
            }
        }
    }

    /// While the connection lasts, list the server's mappings every interval when there are
    /// any, and mark failed those it no longer holds (§5): v1 servers do not say when they
    /// tear one down.
    pub async fn poll(&self, session: &Handle<Handler>) {
        loop {
            tokio::time::sleep(self.list_every).await;
            let _op = self.ops.lock().await;
            let (Some(domain), false) = (self.domain(), self.state().desired.is_empty()) else {
                continue;
            };
            let link = Link {
                session,
                domain: &domain,
            };
            let listed = match request::<ListReply>(&link, wire::LIST, json!(ListRequest {})).await
            {
                Ok(listed) => listed,
                Err(e) => {
                    debug!(self.log, "Mappings not listed: {e}");
                    continue;
                }
            };
            let held: Vec<&str> = listed.mappings.iter().map(|l| l.id.as_str()).collect();
            let mut state = self.state();
            for d in &mut state.desired {
                if d.state == MappingState::Active && !held.contains(&d.id.as_str()) {
                    let why = "removed by the server (its policy may have changed)";
                    info!(self.log, "Mapping {} {why}", d.id);
                    d.state = MappingState::Failed(why.into());
                }
            }
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }

    /// A connection came up with `agreed`; its domain names the requests and channels.
    pub fn connected(&self, agreed: &Extensions) {
        self.state().domain = limits(agreed)
            .is_some()
            .then(|| agreed.domain().map(str::to_owned))
            .flatten();
    }

    /// The connection went away.
    pub fn disconnected(&self) {
        self.state().domain = None;
    }

    /// The current connection's domain, if `mappings` is agreed on it.
    pub fn domain(&self) -> Option<String> {
        self.state().domain.clone()
    }

    /// Every mapping: the static remotes, which the server holds while connected, then the
    /// dynamic mappings in the order they were added.
    pub fn list(&self) -> Vec<MappingStats> {
        let static_remotes = self
            .static_remotes
            .iter()
            .map(|s| stats(None, &s.text, MappingState::Active, None, &s.traffic));
        let state = self.state();
        static_remotes
            .chain(state.desired.iter().map(Desired::stats))
            .collect()
    }

    /// The local target of reverse mapping `id`, for a `mapping-conn@D` channel of type `typ`
    /// the server opened.
    pub fn reverse_target(&self, typ: &str, data: &[u8]) -> Option<ReverseTarget> {
        let state = self.state();
        let domain = state.domain.as_deref()?;
        if typ != wire::wire_name(wire::CONN, domain) {
            return None;
        }
        let open: wire::ConnOpen = wire::parse_request(data).ok()?;
        state
            .desired
            .iter()
            .find(|d| d.id == open.id && d.remote.reverse && d.state == MappingState::Active)
            .map(|d| ReverseTarget {
                addr: d.remote.remote(),
                udp: d.remote.remote_proto == "udp",
                traffic: d.traffic.clone(),
            })
    }

    /// Whether `typ` is a `mapping-conn@D` channel of the current connection.
    pub fn is_conn(&self, typ: &str) -> bool {
        self.state()
            .domain
            .as_deref()
            .is_some_and(|d| typ == wire::wire_name(wire::CONN, d))
    }

    pub async fn add(&self, link: &Link<'_>, m: Mapping) -> Result<MappingStats, MappingError> {
        let _op = self.ops.lock().await;
        let remote = checked(&m)?;
        if self.state().desired.iter().any(|d| d.id == m.id) {
            return Err(MappingError::Duplicate);
        }
        let traffic = Arc::<Traffic>::default();
        // A forward mapping's local port is bound first, so a taken one asks nothing.
        let mut local = match remote.reverse {
            true => None,
            false => Some(self.listen(&m.id, &remote, &traffic).await?),
        };
        let reply = closing_on_error(add_request(link, &m, false).await, &mut local).await?;
        let desired = Desired {
            id: m.id,
            text: m.remote,
            remote,
            state: MappingState::Active,
            bound: reply.bound,
            local,
            traffic,
        };
        let stats = desired.stats();
        info!(self.log, "Mapping {} added: {}", desired.id, desired.text);
        self.state().desired.push(desired);
        Ok(stats)
    }

    /// Change mapping `m.id` to `m.remote` (§4): the new one is set up first, and a failure
    /// leaves the old one as it was.
    pub async fn replace(&self, link: &Link<'_>, m: Mapping) -> Result<MappingStats, MappingError> {
        let _op = self.ops.lock().await;
        let remote = checked(&m)?;
        let (active, kept, traffic) = {
            let state = self.state();
            let old = state
                .desired
                .iter()
                .find(|d| d.id == m.id)
                .ok_or(MappingError::NotFound)?;
            // The same local port cannot be bound twice: the listener carries over.
            let kept =
                !remote.reverse && old.local.as_ref().is_some_and(|l| l.addr == remote.local());
            (old.state == MappingState::Active, kept, old.traffic.clone())
        };
        let mut local = match remote.reverse || kept {
            true => None,
            false => Some(self.listen(&m.id, &remote, &traffic).await?),
        };
        // A failed mapping is not on the server: it is added afresh.
        let reply = closing_on_error(add_request(link, &m, active).await, &mut local).await?;
        let (stats, old_local) = {
            let mut state = self.state();
            let d = state
                .desired
                .iter_mut()
                .find(|d| d.id == m.id)
                .expect("operations run one at a time");
            d.text = m.remote;
            d.remote = remote;
            d.state = MappingState::Active;
            d.bound = reply.bound;
            let old_local = match kept {
                true => None,
                false => std::mem::replace(&mut d.local, local),
            };
            (d.stats(), old_local)
        };
        if let Some(old) = old_local {
            old.close().await;
        }
        info!(self.log, "Mapping {} replaced: {}", m.id, stats.remote);
        Ok(stats)
    }

    pub async fn remove(
        &self,
        link: &Link<'_>,
        id: &str,
        drain: Duration,
    ) -> Result<usize, MappingError> {
        let _op = self.ops.lock().await;
        let active = {
            let state = self.state();
            match state.desired.iter().find(|d| d.id == id) {
                None => return Err(MappingError::NotFound),
                Some(d) => d.state == MappingState::Active,
            }
        };
        let (closed, draining) = if active {
            let reply: RemoveReply = request(
                link,
                wire::REMOVE,
                json!(RemoveRequest {
                    id: id.to_owned(),
                    drain: Some(format_duration(drain)),
                }),
            )
            .await?;
            (reply.closed, reply.draining)
        } else {
            (0, 0)
        };
        let gone = {
            let mut state = self.state();
            let at = state.desired.iter().position(|d| d.id == id);
            at.map(|at| state.desired.remove(at))
        };
        if let Some(local) = gone.and_then(|d| d.local) {
            local.close_after(drain).await;
        }
        info!(self.log, "Mapping {id} removed");
        Ok(closed + draining)
    }

    /// Bind a forward mapping's local port and serve it: each connection (or, for `/udp`,
    /// each peer) waits for the tunnel, then rides a `mapping-conn@D` channel named for
    /// mapping `id`.
    async fn listen(
        &self,
        id: &str,
        remote: &Remote,
        traffic: &Arc<Traffic>,
    ) -> Result<Local, MappingError> {
        let addr = remote.local();
        let conns: Arc<Mutex<Conns>> = Arc::default();
        let forward = Forward {
            id: id.to_owned(),
            log: self.log.clone(),
            slot: self.slot.clone(),
            wait: self.wait,
            state: self.state.clone(),
            conns: conns.clone(),
            traffic: traffic.clone(),
        };
        let bind_failed =
            |e: std::io::Error| MappingError::BindFailed(crate::connect::listen_error(&addr, &e));
        let accept = if remote.remote_proto == "udp" {
            let socket = chisel_tunnel::listen::udp(&addr)
                .await
                .map_err(bind_failed)?;
            tokio::spawn(serve_forward_udp(socket, forward))
        } else {
            let listener = chisel_tunnel::listen::tcp(&addr)
                .await
                .map_err(bind_failed)?;
            tokio::spawn(serve_forward(listener, forward))
        };
        Ok(Local {
            addr,
            accept,
            conns,
        })
    }
}

impl Drop for Mappings {
    fn drop(&mut self) {
        for d in &self.state().desired {
            if let Some(local) = &d.local {
                local.accept.abort();
                lock(&local.conns).live.values().for_each(JoinHandle::abort);
            }
        }
    }
}

/// A mapping's id and remote, checked before anything is asked of the server.
fn checked(m: &Mapping) -> Result<Remote, MappingError> {
    wire::validate_id(&m.id)?;
    let remote = decode_remote(&m.remote)
        .map_err(|e| MappingError::Invalid(format!("invalid remote {:?}: {e}", m.remote)))?;
    if remote.socks || remote.udpsocks || remote.stdio {
        return Err(MappingError::Unsupported(
            "socks, udpsocks and stdio remotes are not port mappings".into(),
        ));
    }
    Ok(remote)
}

/// `result`, after closing the listener a failed request set up for nothing.
async fn closing_on_error<T>(
    result: Result<T, MappingError>,
    local: &mut Option<Local>,
) -> Result<T, MappingError> {
    if result.is_err()
        && let Some(local) = local.take()
    {
        local.close().await;
    }
    result
}

async fn add_request(
    link: &Link<'_>,
    m: &Mapping,
    replace: bool,
) -> Result<AddReply, MappingError> {
    request(
        link,
        wire::ADD,
        json!(AddRequest {
            id: m.id.clone(),
            remote: m.remote.clone(),
            replace,
        }),
    )
    .await
}

/// What a forward mapping's accept loop needs.
struct Forward {
    id: String,
    log: Logger,
    slot: Slot,
    wait: Duration,
    state: Arc<Mutex<State>>,
    conns: Arc<Mutex<Conns>>,
    /// The mapping's counters.
    traffic: Arc<Traffic>,
}

/// Accept on a forward mapping's listener. Each connection is registered before it is
/// served, so closing the mapping closes it.
async fn serve_forward(listener: TcpListener, f: Forward) {
    let open = json!(wire::ConnOpen { id: f.id.clone() });
    loop {
        let conn = match chisel_tunnel::tcp::accept(&listener).await {
            Ok(conn) => conn,
            Err(e) => {
                info!(f.log, "Mapping {}: Accept error: {e}", f.id);
                return;
            }
        };
        let mut conns = lock(&f.conns);
        conns.next += 1;
        let n = conns.next;
        let name = format!("Mapping {}: conn#{n}", f.id);
        let (log, mut slot, wait) = (f.log.clone(), f.slot.clone(), f.wait);
        let (state, open, registry) = (f.state.clone(), open.clone(), f.conns.clone());
        let traffic = f.traffic.clone();
        let task = tokio::spawn(async move {
            let opening = async {
                let session = crate::connect::session_for(&mut slot, wait)
                    .await
                    .ok_or(Unopened::NoTunnel)?;
                let domain = lock(&state).domain.clone().ok_or(Unopened::NoTunnel)?;
                session
                    .channel_open_custom(wire::wire_name(wire::CONN, &domain), &open)
                    .await
                    .map(|c| c.into_stream())
                    .map_err(|e| Unopened::Refused(chisel_tunnel::open_error_text(&e)))
            };
            pipe_remote(
                conn,
                opening,
                Some(&traffic),
                |line| debug!(log, "{name}: {line}"),
                |line| info!(log, "{name}: {line}"),
            )
            .await;
            lock(&registry).live.remove(&n);
        });
        conns.live.insert(n, task);
    }
}

/// Serve a forward `/udp` mapping's socket: each peer that sends to it gets a
/// `mapping-conn@D` channel to the server, carrying its datagrams in the `vpn-udp@D` framing
/// (§4), and gets the replies back.
async fn serve_forward_udp(socket: UdpSocket, f: Forward) {
    let open = json!(wire::ConnOpen { id: f.id.clone() });
    let limits = chisel_tunnel::udp::Limits::from_env(&|k| std::env::var(k).ok());
    let (log, id) = (f.log.clone(), f.id.clone());
    let opened = || {
        let (mut slot, wait, state, open) = (f.slot.clone(), f.wait, f.state.clone(), open.clone());
        async move {
            let refused = |why: String| std::io::Error::other(why);
            let session = crate::connect::session_for(&mut slot, wait)
                .await
                .ok_or_else(|| refused("no tunnel".into()))?;
            let domain = lock(&state)
                .domain
                .clone()
                .ok_or_else(|| refused("no tunnel".into()))?;
            session
                .channel_open_custom(wire::wire_name(wire::CONN, &domain), &open)
                .await
                .map(|c| c.into_stream())
                .map_err(|e| refused(chisel_tunnel::open_error_text(&e)))
        }
    };
    if let Err(e) = serve_peers(socket, limits, opened).await {
        info!(log, "Mapping {id}: Socket error: {e}");
    }
}

/// Send `op@D` with `payload`; the success reply, or the server's refusal.
async fn request<T: serde::de::DeserializeOwned>(
    link: &Link<'_>,
    op: &str,
    payload: Vec<u8>,
) -> Result<T, MappingError> {
    let reply = link
        .session
        .global_request(wire::wire_name(op, link.domain), &payload)
        .await
        .map_err(|e| MappingError::Connection(e.to_string()))?;
    match reply {
        GlobalRequestReply::Success(p) => serde_json::from_slice(&p)
            .map_err(|e| MappingError::Connection(format!("unreadable {op} reply: {e}"))),
        GlobalRequestReply::Failure(p) => Err(serde_json::from_slice::<Refusal>(&p)
            .map(MappingError::from)
            .unwrap_or_else(|e| MappingError::Connection(format!("unreadable {op} refusal: {e}")))),
    }
}
