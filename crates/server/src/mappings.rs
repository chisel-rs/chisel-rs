//! Dynamic port mappings, server side (decision 0011 §2, §4, §5, §7): the server-wide
//! [`Hub`] and the per-session mapping table.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use chisel_core::duration::format_duration;
use chisel_core::log::Logger;
use chisel_core::mappings::wire::{
    self, AddReply, AddRequest, Code, ConnOpen, ListReply, ListRequest, Listed, Refusal,
    RemoveReply, RemoveRequest,
};
use chisel_core::mappings::{MappingPolicy, Proto};
use chisel_core::remote::{Remote, decode_remote};
use chisel_tunnel::ssh::prohibited;
use chisel_tunnel::stats::{Traffic, Unopened, pipe_remote, pipe_traffic};
use chisel_tunnel::udp::Limits;
use chisel_tunnel::udp_flows::{serve_connected, serve_peers};
use russh::Channel;
use russh::server::{ChannelOpenHandle, GlobalRequestReply, Msg};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;

use chisel_core::policy::{Consumer, Lists};

use crate::audit::{Event, Op, Outcome};
use crate::identities::{Identities, Principal};
use crate::log::{debug, info};

mod hub;
pub use hub::{DEFAULT_MAX, Hub, Resolve, Settings};

/// The identity's mapping permission, read live from the identities index (0006 §8).
pub fn policy(ids: &crate::identities::Identities, name: &str) -> Option<MappingPolicy> {
    ids.get(name).and_then(|i| i.mappings)
}

/// Whom a mapping check is for, with the global lists as they are now (0013 §10): what the
/// deny lists and the global allow list are matched against.
#[derive(Clone)]
struct Screen {
    name: String,
    /// The identity's VPN pool address, if it has one: what a source CIDR is matched against.
    address: Option<IpAddr>,
    global: Arc<Lists>,
}

impl Screen {
    fn new(ids: &Identities, name: &str) -> Screen {
        Screen {
            name: name.to_owned(),
            address: ids.pool_address(name),
            global: ids.global(),
        }
    }

    fn consumer(&self) -> Consumer<'_> {
        Consumer::Identity {
            name: &self.name,
            address: self.address,
        }
    }
}

/// One session's dynamic mappings: its table, and how it reaches the client. Dropping it
/// (the session ended) aborts every listener and connection of its mappings.
pub struct SessionMappings {
    hub: Arc<Hub>,
    ids: Arc<Identities>,
    principal: Principal,
    link: Link,
    table: Arc<Mutex<Table>>,
    failures: Mutex<FailureLog>,
    /// Re-checks the mappings after each reload of the identities.
    rechecks: JoinHandle<()>,
    /// The drains of removed mappings, still waiting for their connections or their deadline.
    drains: Mutex<Vec<JoinHandle<()>>>,
}

/// Failure lines are logged at most once a second per session (§7).
#[derive(Default)]
struct FailureLog {
    last: Option<Instant>,
    suppressed: u64,
}

/// How a session's mappings reach its client, and how they log.
pub struct Link {
    /// The session's number, for log lines.
    pub session: u32,
    pub log: Logger,
    /// The session's opens towards its client.
    pub handle: crate::to_client::ToClient,
    /// The session's extension domain, which names the requests and the channel.
    pub domain: String,
    /// `CHISEL_DIAL_TIMEOUT`, for forward mappings' dials.
    pub dial_timeout: Duration,
    /// The session's counters, which its mappings' TCP connections add to.
    pub traffic: Arc<Traffic>,
}

#[derive(Default)]
struct Table {
    entries: BTreeMap<String, Entry>,
    next_conn: u64,
}

/// A live mapping. Its id is the table's key.
struct Entry {
    /// The remote as the client wrote it.
    text: String,
    /// What the mapping carries: connections, or a UDP peer's datagrams per channel.
    proto: Proto,
    since: jiff::Timestamp,
    /// A reverse mapping's bind, as asked, and the address its listener is bound to.
    bind: Option<(String, u16)>,
    bound: Option<String>,
    /// A reverse mapping's accept loop.
    listener: Option<JoinHandle<()>>,
    /// A forward mapping's registered destination, which its connections dial.
    forward: Option<(String, u16)>,
    /// Its rules' `conns`: live connections allowed at once; `None` is unlimited.
    conns_limit: Option<u32>,
    /// The live connections, by number.
    conns: HashMap<u64, JoinHandle<()>>,
}

impl Table {
    /// What a reload re-checks of each live mapping.
    fn live(&self) -> Vec<Live> {
        self.entries
            .iter()
            .map(|(id, e)| Live {
                id: id.clone(),
                text: e.text.clone(),
                proto: e.proto,
                bind: e.bind.clone(),
                forward: e.forward.clone(),
            })
            .collect()
    }
}

/// A live mapping as a reload sees it.
struct Live {
    id: String,
    text: String,
    proto: Proto,
    bind: Option<(String, u16)>,
    forward: Option<(String, u16)>,
}

impl Entry {
    /// It holds as many live connections as its rules allow.
    fn full(&self) -> bool {
        self.conns_limit
            .is_some_and(|limit| self.conns.len() >= limit as usize)
    }

    fn new(text: &str, proto: Proto) -> Entry {
        Entry {
            text: text.to_owned(),
            proto,
            since: jiff::Timestamp::now(),
            bind: None,
            bound: None,
            listener: None,
            forward: None,
            conns_limit: None,
            conns: HashMap::new(),
        }
    }
}

/// A mapping checked (and bound) but not yet registered.
struct Prepared {
    entry: Entry,
    listen: Listen,
}

/// Where a forward mapping's connection goes.
enum Dst {
    Tcp(TcpStream),
    Udp(UdpSocket, Limits),
}

/// The UDP limits of the environment (`CHISEL_UDP_*`), with at most `conns` flows when a
/// rule's `conns` caps them.
fn udp_limits(conns: Option<u32>) -> Limits {
    let mut limits = Limits::from_env(&|k| std::env::var(k).ok());
    if let Some(conns) = conns {
        limits.max_conns = limits.max_conns.min(conns as usize);
    }
    limits
}

/// A prepared reverse mapping's listener.
enum Listen {
    /// A forward mapping has none.
    None,
    New(TcpListener),
    /// A `/udp` mapping's socket.
    NewUdp(UdpSocket),
    /// It replaces a mapping on the same bind, whose listener it takes over.
    Keep,
}

fn not_found(id: &str) -> Refusal {
    Refusal::new(Code::NotFound, format!("no mapping {id}"))
}

/// What a request did, for its reply, log line and audit record.
#[derive(Default)]
struct Done {
    id: Option<String>,
    remote: Option<String>,
}

/// A request's success: the reply payload and the detail its log line adds.
struct Success {
    reply: Vec<u8>,
    detail: Option<String>,
}

/// A wire message as JSON bytes.
macro_rules! json {
    ($value:expr) => {
        serde_json::to_vec(&$value).expect("serialises")
    };
}

impl SessionMappings {
    pub fn new(
        hub: Arc<Hub>,
        ids: Arc<Identities>,
        principal: Principal,
        link: Link,
    ) -> SessionMappings {
        let table: Arc<Mutex<Table>> = Arc::default();
        let rechecks = tokio::spawn(recheck_on_reload(
            hub.clone(),
            ids.clone(),
            principal.clone(),
            table.clone(),
            link.log.clone(),
            link.session,
        ));
        SessionMappings {
            hub,
            ids,
            principal,
            link,
            table,
            failures: Mutex::default(),
            rechecks,
            drains: Mutex::default(),
        }
    }

    /// Serve `name` if it is one of this session's mapping requests (`<op>@<domain>`);
    /// `None` otherwise. Requests are served one at a time, in order (§4).
    pub async fn request(&self, name: &str, payload: &[u8]) -> Option<GlobalRequestReply> {
        let op = name
            .strip_suffix(self.link.domain.as_str())
            .and_then(|n| n.strip_suffix('@'))?;
        let op = match op {
            wire::ADD => Op::Add,
            wire::REMOVE => Op::Remove,
            wire::LIST => Op::List,
            _ => return None,
        };
        let mut done = Done::default();
        let rate = policy(&self.ids, &self.principal.name)
            .and_then(|p| p.rate)
            .unwrap_or(wire::DEFAULT_RATE);
        // An excess request is refused before any work (§7).
        let result = match self.hub.take(&self.principal.name, op, rate) {
            Err(refusal) => Err(refusal),
            Ok(()) => match op {
                Op::Add => self.add(payload, &mut done).await,
                Op::Remove => self.remove(payload, &mut done).await,
                _ => self.list(payload),
            },
        };
        let outcome = match &result {
            Ok(success) => Outcome::Ok(success.detail.clone()),
            Err(refusal) => Outcome::Refused {
                code: refusal.code.as_str(),
                text: refusal.text.clone(),
            },
        };
        self.record(Event {
            session: u64::from(self.link.session),
            identity: self.principal.name.clone(),
            fingerprint: self.principal.fingerprint.clone(),
            op,
            id: done.id,
            remote: done.remote,
            outcome,
        });
        Some(match result {
            Ok(success) => GlobalRequestReply::Success(success.reply),
            Err(mut refusal) => {
                if refusal.code == Code::Denied {
                    refusal.text = format!("{} for {}", refusal.text, self.principal.name);
                }
                GlobalRequestReply::Failure(refusal.encode())
            }
        })
    }

    /// Log `event` at info and append it to the audit file.
    fn record(&self, event: Event) {
        if self.should_log(&event) {
            info!(self.link.log, "session#{}: {event}", self.link.session);
        }
        self.hub.audit(&self.link.log, &event);
    }

    /// Successes are always logged; a failure only a second after the last one logged,
    /// with a summary of those skipped in between.
    fn should_log(&self, event: &Event) -> bool {
        if matches!(event.outcome, Outcome::Ok(_)) {
            return true;
        }
        let now = Instant::now();
        let mut failures = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        if failures
            .last
            .is_some_and(|last| now.duration_since(last) < Duration::from_secs(1))
        {
            failures.suppressed += 1;
            return false;
        }
        if failures.suppressed > 0 {
            info!(
                self.link.log,
                "session#{}: {} more mapping failures not logged",
                self.link.session,
                failures.suppressed
            );
            failures.suppressed = 0;
        }
        failures.last = Some(now);
        true
    }

    fn table(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The identity's permission, live; gone means nothing is allowed.
    fn policy(&self) -> Result<MappingPolicy, Refusal> {
        policy(&self.ids, &self.principal.name)
            .ok_or_else(|| Refusal::new(Code::Denied, "identity has no mappings permission"))
    }

    async fn add(&self, payload: &[u8], done: &mut Done) -> Result<Success, Refusal> {
        let req: AddRequest = wire::parse_request(payload)?;
        done.id = Some(req.id.clone());
        done.remote = Some(req.remote.clone());
        wire::validate_id(&req.id)?;
        let remote = decode_remote(&req.remote).map_err(|e| {
            Refusal::new(
                Code::Invalid,
                format!("invalid remote {:?}: {e}", req.remote),
            )
        })?;
        mappable(&remote)?;
        let proto = proto_of(&remote);
        let policy = self.policy()?;
        let old = self
            .table()
            .entries
            .get(&req.id)
            .map(|e| (e.bind.clone(), e.proto));
        match (req.replace, old) {
            (false, Some(_)) => Err(Refusal::new(
                Code::Duplicate,
                format!("mapping {} exists", req.id),
            )),
            (true, None) => Err(not_found(&req.id)),
            (false, None) => {
                self.hub.reserve(&self.principal.name, policy.max)?;
                let added = match self.prepare(&req, &remote, &policy, None).await {
                    Ok(prepared) => self.commit(&req.id, prepared, false).await,
                    Err(refusal) => Err(refusal),
                };
                if added.is_err() {
                    self.hub.release(&self.principal.name, 1);
                }
                added
            }
            // A replacement keeps the mapping's place: the new one is checked and bound
            // before the old one goes, and a failure leaves the old one as it was (§4).
            (true, Some((old_bind, old_proto))) => {
                // Its listener or socket is kept only for the same protocol on the same bind.
                let reuse = old_bind.filter(|_| old_proto == proto);
                let prepared = self.prepare(&req, &remote, &policy, reuse.as_ref()).await?;
                self.commit(&req.id, prepared, true).await
            }
        }
    }

    /// Check a new mapping against `policy` and, for a reverse one, bind its listener,
    /// unless it keeps `reuse`, the bind of the mapping it replaces.
    async fn prepare(
        &self,
        req: &AddRequest,
        remote: &Remote,
        policy: &MappingPolicy,
        reuse: Option<&(String, u16)>,
    ) -> Result<Prepared, Refusal> {
        let proto = proto_of(remote);
        let mut entry = Entry::new(&req.remote, proto);
        if !remote.reverse {
            // The client listens; the server dials the registered destination per
            // `mapping-conn@D` channel.
            let port = remote
                .remote_port
                .parse::<u16>()
                .map_err(|_| Refusal::new(Code::Invalid, "invalid destination port"))?;
            let host = remote.remote_host.clone();
            let screen = Screen::new(&self.ids, &self.principal.name);
            let addrs = check_forward(
                policy.clone(),
                &screen,
                &host,
                port,
                proto,
                &self.hub.settings,
            )
            .await?;
            entry.conns_limit = policy.forward_conns(
                &host,
                &addrs,
                port,
                proto,
                self.hub.settings.allow_privileged,
            );
            entry.forward = Some((host, port));
            return Ok(Prepared {
                entry,
                listen: Listen::None,
            });
        }
        let port = remote
            .local_port
            .parse::<u16>()
            .map_err(|_| Refusal::new(Code::Invalid, "invalid listen port"))?;
        let bind = (remote.local_host.clone(), port);
        let screen = Screen::new(&self.ids, &self.principal.name);
        check_reverse(policy, &screen, &bind.0, port, proto, &self.hub.settings)
            .map_err(|d| Refusal::new(Code::Denied, d.to_string()))?;
        entry.conns_limit =
            policy.reverse_conns(&bind.0, port, proto, self.hub.settings.allow_privileged);
        let listen = if reuse == Some(&bind) {
            Listen::Keep
        } else {
            let failed = |e: std::io::Error| {
                Refusal::new(
                    Code::BindFailed,
                    format!("reverse listen on {} failed: {e}", remote.local()),
                )
            };
            let (listen, bound) = match proto {
                Proto::Tcp => {
                    let listener = chisel_tunnel::listen::tcp(&remote.local())
                        .await
                        .map_err(failed)?;
                    let bound = listener.local_addr();
                    (Listen::New(listener), bound)
                }
                Proto::Udp => {
                    let socket = chisel_tunnel::listen::udp(&remote.local())
                        .await
                        .map_err(failed)?;
                    let bound = socket.local_addr();
                    (Listen::NewUdp(socket), bound)
                }
            };
            entry.bound = Some(
                bound
                    .map(|a| a.to_string())
                    .unwrap_or_else(|_| remote.local()),
            );
            listen
        };
        entry.bind = Some(bind);
        Ok(Prepared { entry, listen })
    }

    /// Register a prepared mapping as `id`, in place of the mapping it replaces, which is
    /// then torn down.
    async fn commit(
        &self,
        id: &str,
        prepared: Prepared,
        replace: bool,
    ) -> Result<Success, Refusal> {
        let Prepared { mut entry, listen } = prepared;
        let (old, bound) = {
            let mut table = self.table();
            let mut old = match replace {
                // A reload may have torn it down meanwhile.
                true => Some(table.entries.remove(id).ok_or_else(|| not_found(id))?),
                false => None,
            };
            match listen {
                Listen::None => {}
                Listen::New(listener) => {
                    entry.listener = Some(tokio::spawn(self.accept_loop(listener, id.to_owned())));
                }
                Listen::NewUdp(socket) => {
                    let limits = udp_limits(entry.conns_limit);
                    entry.listener =
                        Some(tokio::spawn(self.peer_loop(socket, limits, id.to_owned())));
                }
                Listen::Keep => {
                    let old = old.as_mut().expect("only a replacement keeps a listener");
                    entry.listener = old.listener.take();
                    entry.bound = old.bound.take();
                }
            }
            let bound = entry.bound.clone();
            table.entries.insert(id.to_owned(), entry);
            (old, bound)
        };
        if let Some(old) = old {
            teardown(old).await;
        }
        Ok(Success {
            detail: bound.as_ref().map(|b| format!("bound {b}")),
            reply: json!(AddReply {
                id: id.to_owned(),
                bound,
            }),
        })
    }

    /// Whether `typ` is this session's mapping channel type.
    pub fn is_conn(&self, typ: &str) -> bool {
        typ.strip_suffix(self.link.domain.as_str())
            .and_then(|t| t.strip_suffix('@'))
            == Some(wire::CONN)
    }

    /// A client's `mapping-conn@D` channel for one connection of a forward mapping: check
    /// the registered destination against the live policy, dial a checked address, and
    /// serve the connection registered in the mapping's table.
    pub async fn open_conn(&self, channel: Channel<Msg>, data: &[u8], reply: ChannelOpenHandle) {
        let refuse = |why: String| {
            debug!(
                self.link.log,
                "session#{}: mapping-conn refused: {why}", self.link.session
            );
            prohibited(&why)
        };
        let id = match wire::parse_request::<ConnOpen>(data) {
            Ok(open) => open.id,
            Err(refusal) => return reply.reject(refuse(refusal.text)).await,
        };
        let forward = self
            .table()
            .entries
            .get(&id)
            .and_then(|e| e.forward.clone().map(|f| (f, e.full(), e.proto)));
        let Some(((host, port), full, proto)) = forward else {
            return reply
                .reject(refuse(format!("no forward mapping {id}")))
                .await;
        };
        if full {
            return reply
                .reject(refuse(format!("mapping {id} is at its connection limit")))
                .await;
        }
        let checked = match self.policy() {
            Ok(policy) => {
                let screen = Screen::new(&self.ids, &self.principal.name);
                check_forward(policy, &screen, &host, port, proto, &self.hub.settings).await
            }
            Err(refusal) => Err(refusal),
        };
        let addrs = match checked {
            Ok(addrs) => addrs,
            Err(refusal) => return reply.reject(refuse(refusal.text)).await,
        };
        let dest = format!("{host}:{port}");
        let dst = match self.reach(proto, &addrs, port).await {
            Ok(dst) => dst,
            Err(e) => {
                debug!(
                    self.link.log,
                    "session#{}: mapping {id}: Failed to dial {dest}: {e}", self.link.session
                );
                return reply
                    .reject(chisel_tunnel::tcp::connect_failed(&dest, &e))
                    .await;
            }
        };
        let reply = {
            let mut table = self.table();
            table.next_conn += 1;
            let n = table.next_conn;
            match table.entries.get_mut(&id) {
                Some(entry) => {
                    let table = self.table.clone();
                    let traffic = self.link.traffic.clone();
                    entry.conns.insert(
                        n,
                        tokio::spawn(async move {
                            reply.accept().await;
                            let mut channel = channel.into_stream();
                            match dst {
                                Dst::Tcp(mut dst) => {
                                    pipe_traffic(&mut channel, &mut dst, Some(&traffic)).await;
                                }
                                Dst::Udp(socket, limits) => {
                                    serve_connected(channel, socket, limits).await;
                                }
                            }
                            forget(&table, &id, n);
                        }),
                    );
                    return;
                }
                None => reply,
            }
        };
        reply
            .reject(refuse(format!("mapping {id} was removed")))
            .await;
    }

    /// What a forward connection reaches: a dialled TCP connection, or a UDP socket
    /// connected to the first of `addrs` (no packet is sent to check it).
    async fn reach(&self, proto: Proto, addrs: &[IpAddr], port: u16) -> std::io::Result<Dst> {
        match proto {
            Proto::Tcp => self.dial(addrs, port).await.map(Dst::Tcp),
            Proto::Udp => {
                let ip = *addrs
                    .first()
                    .ok_or_else(|| std::io::Error::other("no addresses"))?;
                let any: IpAddr = match ip {
                    IpAddr::V4(_) => std::net::Ipv4Addr::UNSPECIFIED.into(),
                    IpAddr::V6(_) => std::net::Ipv6Addr::UNSPECIFIED.into(),
                };
                let socket = chisel_tunnel::udp::bind(SocketAddr::new(any, 0)).await?;
                socket.connect(SocketAddr::new(ip, port)).await?;
                Ok(Dst::Udp(socket, udp_limits(None)))
            }
        }
    }

    /// Dial the first of `addrs` that answers.
    async fn dial(&self, addrs: &[IpAddr], port: u16) -> std::io::Result<TcpStream> {
        let mut last = std::io::Error::other("no addresses");
        for ip in addrs {
            match chisel_tunnel::tcp::connect_within(
                SocketAddr::new(*ip, port),
                self.link.dial_timeout,
            )
            .await
            {
                Ok(conn) => return Ok(conn),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Accept on a reverse mapping's listener: each connection is registered in the table
    /// before it is served, so a removal either closes it or never sees it accepted.
    fn accept_loop(
        &self,
        listener: TcpListener,
        id: String,
    ) -> impl Future<Output = ()> + Send + 'static {
        let table = self.table.clone();
        let handle = self.link.handle.clone();
        let typ = wire::wire_name(wire::CONN, &self.link.domain);
        let log = self.link.log.clone();
        let prefix = format!("session#{}: mapping {id}", self.link.session);
        let traffic = self.link.traffic.clone();
        async move {
            let open = json!(ConnOpen { id: id.clone() });
            loop {
                let Ok(conn) = chisel_tunnel::tcp::accept(&listener).await else {
                    return;
                };
                let mut guard = table.lock().unwrap_or_else(|e| e.into_inner());
                guard.next_conn += 1;
                let n = guard.next_conn;
                let Some(entry) = guard.entries.get_mut(&id) else {
                    return;
                };
                if entry.full() {
                    debug!(log, "{prefix}: at its connection limit; closing conn#{n}");
                    continue;
                }
                let serve = serve_reverse(
                    conn,
                    handle.clone(),
                    typ.clone(),
                    open.clone(),
                    log.clone(),
                    format!("{prefix}: conn#{n}"),
                    traffic.clone(),
                );
                let table = table.clone();
                let id = id.clone();
                entry.conns.insert(
                    n,
                    tokio::spawn(async move {
                        serve.await;
                        forget(&table, &id, n);
                    }),
                );
            }
        }
    }

    /// Serve a reverse `/udp` mapping's socket: each peer that sends to it gets a
    /// `mapping-conn@D` channel to the client, carrying its datagrams in the `vpn-udp@D`
    /// framing (§4), and gets the replies back.
    fn peer_loop(
        &self,
        socket: UdpSocket,
        limits: Limits,
        id: String,
    ) -> impl Future<Output = ()> + Send + 'static {
        let handle = self.link.handle.clone();
        let typ = wire::wire_name(wire::CONN, &self.link.domain);
        let log = self.link.log.clone();
        let prefix = format!("session#{}: mapping {id}", self.link.session);
        async move {
            let open = json!(ConnOpen { id });
            let opened = || {
                let (handle, typ, open) = (handle.clone(), typ.clone(), open.clone());
                async move {
                    handle
                        .channel_open_custom(typ, &open)
                        .await
                        .map(|chan| chan.into_stream())
                        .map_err(|e| std::io::Error::other(chisel_tunnel::open_error_text(&e)))
                }
            };
            if let Err(e) = serve_peers(socket, limits, opened).await {
                debug!(log, "{prefix}: udp socket failed: {e}");
            }
        }
    }

    async fn remove(&self, payload: &[u8], done: &mut Done) -> Result<Success, Refusal> {
        let req: RemoveRequest = wire::parse_request(payload)?;
        done.id = Some(req.id.clone());
        let drain = match &req.drain {
            None => Duration::ZERO,
            Some(drain) => chisel_core::duration::parse_duration(drain)
                .map_err(|e| Refusal::new(Code::Invalid, format!("invalid drain {drain:?}: {e}")))
                .and_then(|d| match d <= wire::MAX_DRAIN {
                    true => Ok(d),
                    false => Err(Refusal::new(
                        Code::Invalid,
                        format!("invalid drain {drain:?}: at most 60s"),
                    )),
                })?,
        };
        let entry = self
            .table()
            .entries
            .remove(&req.id)
            .ok_or_else(|| not_found(&req.id))?;
        self.hub.release(&self.principal.name, 1);
        if drain.is_zero() {
            let closed = teardown(entry).await;
            return Ok(Success {
                reply: json!(RemoveReply {
                    id: req.id,
                    closed,
                    draining: 0
                }),
                detail: Some(format!("{closed} connections closed")),
            });
        }
        // The reply must not wait: the session loop that carries these connections also
        // answers it. The listener closes now; the connections get until the deadline.
        let draining = self.drain(entry, drain).await;
        Ok(Success {
            reply: json!(RemoveReply {
                id: req.id,
                closed: 0,
                draining
            }),
            detail: Some(format!(
                "0 connections closed, {draining} draining for {}",
                format_duration(drain)
            )),
        })
    }

    /// Close `entry`'s listener now and hand its live connections to a task that waits for
    /// them for up to `drain`, then closes the rest; how many it holds. The task belongs to
    /// the session and ends with it.
    async fn drain(&self, entry: Entry, drain: Duration) -> usize {
        abort_and_wait(entry.listener).await;
        let draining = entry.conns.len();
        if draining > 0 {
            let live = AbortOnDrop(entry.conns.into_values().collect());
            let task = tokio::spawn(drain_then_close(live, drain));
            let mut drains = self.drains.lock().unwrap_or_else(|e| e.into_inner());
            drains.retain(|t| !t.is_finished());
            drains.push(task);
        }
        draining
    }

    fn list(&self, payload: &[u8]) -> Result<Success, Refusal> {
        let ListRequest {} = wire::parse_request(payload)?;
        let mappings = self
            .table()
            .entries
            .iter()
            .map(|(id, e)| Listed {
                id: id.clone(),
                remote: e.text.clone(),
                conns: e.conns.len(),
                since: crate::stamp::utc_seconds(e.since),
            })
            .collect();
        Ok(Success {
            reply: json!(ListReply { mappings }),
            detail: None,
        })
    }
}

impl Drop for SessionMappings {
    fn drop(&mut self) {
        self.rechecks.abort();
        let drains = std::mem::take(&mut *self.drains.lock().unwrap_or_else(|e| e.into_inner()));
        drains.iter().for_each(JoinHandle::abort);
        let entries = std::mem::take(&mut self.table().entries);
        self.hub.release(&self.principal.name, entries.len());
        for entry in entries.into_values() {
            entry.listener.iter().for_each(JoinHandle::abort);
            entry.conns.values().for_each(JoinHandle::abort);
        }
    }
}

/// Connection tasks that are aborted when it is dropped, as when a drain's task is.
struct AbortOnDrop(Vec<JoinHandle<()>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.iter().for_each(JoinHandle::abort);
    }
}

/// Wait until every connection in `live` has ended or `drain` has passed; the rest are
/// then aborted as `live` drops.
async fn drain_then_close(mut live: AbortOnDrop, drain: Duration) {
    let _ = tokio::time::timeout(drain, async {
        for task in &mut live.0 {
            let _ = task.await;
        }
    })
    .await;
}

/// Close a removed mapping: its listener and every live connection, and wait until they
/// are gone (dropped, sockets closed) before returning the number of connections closed.
async fn teardown(entry: Entry) -> usize {
    let closed = entry.conns.len();
    abort_and_wait(entry.listener.into_iter().chain(entry.conns.into_values())).await;
    closed
}

/// Abort `tasks` and wait until each is gone, so what they held (sockets) is closed.
async fn abort_and_wait(tasks: impl IntoIterator<Item = JoinHandle<()>>) {
    let tasks: Vec<_> = tasks.into_iter().collect();
    tasks.iter().for_each(JoinHandle::abort);
    for task in tasks {
        let _ = task.await;
    }
}

/// The addresses `host:port` may be dialled at under `policy` and the deny and global lists
/// of `screen`: resolved once with the settings' resolver, off the runtime, and only the
/// allowed ones kept (§3).
async fn check_forward(
    policy: MappingPolicy,
    screen: &Screen,
    host: &str,
    port: u16,
    proto: Proto,
    settings: &Settings,
) -> Result<Vec<IpAddr>, Refusal> {
    let host = host.to_owned();
    let screen = screen.clone();
    let (resolve, allow_privileged) = (settings.resolve.clone(), settings.allow_privileged);
    tokio::task::spawn_blocking(move || {
        let addrs = policy.check_forward(&host, port, proto, allow_privileged, |h| {
            resolve.resolve(h, port)
        })?;
        policy.screen_forward(
            &screen.consumer(),
            &screen.global,
            &host,
            &addrs,
            port,
            proto,
        )
    })
    .await
    .map_err(|e| Refusal::new(Code::Denied, e.to_string()))?
    .map_err(|d| Refusal::new(Code::Denied, d.to_string()))
}

/// Whether the server may bind `bind:port` for a reverse mapping under `policy` and the
/// deny and global lists of `screen`.
fn check_reverse(
    policy: &MappingPolicy,
    screen: &Screen,
    bind: &str,
    port: u16,
    proto: Proto,
    settings: &Settings,
) -> Result<(), chisel_core::mappings::Denial> {
    policy.check_reverse(bind, port, proto, settings.allow_privileged)?;
    policy.screen_reverse(&screen.consumer(), &screen.global, bind, port, proto)
}

/// After every reload of the identities, re-check the session's live mappings against
/// the new policy and tear down, log and audit those it no longer allows (§5).
async fn recheck_on_reload(
    hub: Arc<Hub>,
    ids: Arc<Identities>,
    principal: Principal,
    table: Arc<Mutex<Table>>,
    log: Logger,
    session: u32,
) {
    let mut reloads = ids.subscribe();
    while reloads.changed().await.is_ok() {
        let policy = policy(&ids, &principal.name);
        let screen = Screen::new(&ids, &principal.name);
        let mut refused = Vec::new();
        let live = table.lock().unwrap_or_else(|e| e.into_inner()).live();
        for Live {
            id,
            text,
            proto,
            bind,
            forward,
        } in live
        {
            let why = match &policy {
                None => Some("identity has no mappings permission".to_owned()),
                Some(policy) => recheck(policy, &screen, proto, bind, forward, &hub.settings)
                    .await
                    .err(),
            };
            if let Some(why) = why {
                refused.push((id, text, why));
            }
        }
        // A mapping replaced while it was re-checked is not the one that was refused.
        let gone: Vec<(String, Entry, String)> = {
            let mut table = table.lock().unwrap_or_else(|e| e.into_inner());
            let mut gone = Vec::new();
            for (id, text, why) in refused {
                if table.entries.get(&id).is_some_and(|e| e.text == text)
                    && let Some(entry) = table.entries.remove(&id)
                {
                    gone.push((id, entry, why));
                }
            }
            gone
        };
        hub.release(&principal.name, gone.len());
        for (id, entry, why) in gone {
            let remote = entry.text.clone();
            teardown(entry).await;
            let event = Event {
                session: u64::from(session),
                identity: principal.name.clone(),
                fingerprint: principal.fingerprint.clone(),
                op: Op::Teardown,
                id: Some(id),
                remote: Some(remote),
                outcome: Outcome::Ok(Some(format!("policy reload: {why}"))),
            };
            info!(log, "session#{session}: {event}");
            hub.audit(&log, &event);
        }
    }
}

/// Whether `policy` still allows a live mapping; why not if it doesn't.
async fn recheck(
    policy: &MappingPolicy,
    screen: &Screen,
    proto: Proto,
    bind: Option<(String, u16)>,
    forward: Option<(String, u16)>,
    settings: &Settings,
) -> Result<(), String> {
    let refused = if let Some((host, port)) = bind {
        check_reverse(policy, screen, &host, port, proto, settings).map_err(|d| d.to_string())
    } else if let Some((host, port)) = forward {
        check_forward(policy.clone(), screen, &host, port, proto, settings)
            .await
            .map(|_| ())
            .map_err(|r| r.text)
    } else {
        Ok(())
    };
    refused.map_err(|why| why.replacen(" not allowed", " no longer allowed", 1))
}

/// A finished connection leaves its mapping's table.
fn forget(table: &Mutex<Table>, id: &str, n: u64) {
    let mut table = table.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(entry) = table.entries.get_mut(id) {
        entry.conns.remove(&n);
    }
}

/// Tunnel one accepted connection of a reverse mapping to the client over `typ`.
async fn serve_reverse(
    conn: TcpStream,
    handle: crate::to_client::ToClient,
    typ: String,
    open: Vec<u8>,
    log: Logger,
    name: String,
    traffic: Arc<Traffic>,
) {
    let opening = async move {
        handle
            .channel_open_custom(typ, &open)
            .await
            .map(|chan| chan.into_stream())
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
}

/// What `remote` carries (a `/udp` suffix, on both ends: a cross-protocol remote does not decode).
fn proto_of(remote: &Remote) -> Proto {
    match remote.remote_proto.as_str() {
        "udp" => Proto::Udp,
        _ => Proto::Tcp,
    }
}

/// Dynamic mappings are port mappings, TCP or UDP (§1): not the socks and stdio remotes.
fn mappable(remote: &Remote) -> Result<(), Refusal> {
    if remote.socks || remote.udpsocks || remote.stdio {
        return Err(Refusal::new(
            Code::Unsupported,
            "socks, udpsocks and stdio remotes are not port mappings",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
