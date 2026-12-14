//! The extension API at run time (decision 0016 §3, §5), for either role (0017): the enabled
//! extensions, the dispatch gate that routes only what a session agreed, and the limits and the
//! request deadline that bound what an extension can take. An extension's part in a session
//! ends (§5, §8) when the session does, when the extension is disabled, or when a handler
//! panics, which also closes the session. The role's own crate does what is particular to its
//! transport: it answers the channel open and closes the session.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use super::{
    AuditSink, AuthMethod, BoxFuture, Breaker, Capability, Counters, Decision, ExtChannel,
    Extension, ExtensionInfo, MAX_REQUESTS, OnDisable, PolicyStore, Principal, Refusal,
    RefusalCode, Reply, Role, SessionCtx, SessionFacts, contain,
};
use russh::GlobalRequestReply;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;

use crate::extensions::{Answer, Extensions, Offer};
use crate::log::Logger;
use crate::log_info as info;

/// One enabled extension and its capability, read once at start.
struct Entry {
    ext: Arc<dyn Extension>,
    cap: Capability,
    /// What its sessions count, for the stats.
    counters: Arc<Counters>,
    on_disable: OnDisable,
    /// Why it was disabled, once it was; `off` turns true with it.
    why_off: OnceLock<String>,
    off: watch::Sender<bool>,
    breaker: Breaker,
    /// The sessions using it now.
    sessions: AtomicUsize,
}

impl Entry {
    /// Disable it for good: new sessions do not agree it, existing ones are told.
    fn disable(&self, why: &str, log: &Logger) {
        if self.why_off.set(why.to_owned()).is_ok() {
            info!(log, "extension {}: disabled: {why}", self.cap.name());
            self.off.send_replace(true);
        }
    }

    /// One of its handlers panicked in session `id`: say so, and trip the breaker.
    fn panicked(&self, log: &Logger, id: u32, what: &str, message: &str) {
        note(
            log,
            id,
            self.cap.name(),
            what,
            &format!("panicked: {message}"),
        );
        if self.breaker.record(Instant::now()) {
            self.disable("too many panics", log);
        }
    }
}

/// How a role drives its side of the SSH session for extensions: the global requests and
/// channel opens they send, and closing it.
#[doc(hidden)]
pub trait Link: Send + Sync {
    /// The peer's reply to the global request `name`; `None` when the session is gone.
    fn request(
        &self,
        name: String,
        payload: Vec<u8>,
    ) -> BoxFuture<'static, Option<GlobalRequestReply>>;

    /// A channel of type `typ` to the peer, or why it did not open.
    fn open(&self, typ: String, payload: Vec<u8>)
    -> BoxFuture<'static, Result<ExtChannel, String>>;

    /// Close the session.
    fn close(&self) -> BoxFuture<'static, ()>;
}

/// Whether the session agreed an extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Agreement {
    Pending,
    Agreed,
    Declined,
    Over,
}

/// One extension's part in one session, from when it is first asked about it.
struct Part {
    agreement: watch::Sender<Agreement>,
    /// Set when the extension's part in this session is over.
    ended: watch::Sender<bool>,
    /// This session's open channels of this extension, against the capability's cap.
    channels: Arc<AtomicUsize>,
    /// Its requests the peer has not answered.
    requests: Arc<AtomicUsize>,
    /// Why the extension closed the session with `close_session`, once it did.
    close: Arc<watch::Sender<Option<String>>>,
}

impl Part {
    fn new() -> Part {
        Part {
            agreement: watch::Sender::new(Agreement::Pending),
            ended: watch::Sender::new(false),
            channels: Arc::default(),
            requests: Arc::default(),
            close: Arc::new(watch::Sender::new(None)),
        }
    }
}

/// Where a context sends what its extension sends.
pub(super) struct Outbound {
    entry: Arc<Entry>,
    link: Arc<dyn Link>,
    domain: Option<String>,
    agreement: watch::Receiver<Agreement>,
    requests: Arc<AtomicUsize>,
    channels: Arc<AtomicUsize>,
    all_channels: Arc<AtomicUsize>,
    max_channels: usize,
    timeout: Duration,
    close: Arc<watch::Sender<Option<String>>>,
}

impl fmt::Debug for Outbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Outbound")
    }
}

/// A refusal of what cannot be sent now.
pub(super) fn unavailable(why: &str) -> Refusal {
    Refusal::new(RefusalCode::Unavailable, why)
}

fn over_limit(why: &str) -> Refusal {
    Refusal::new(RefusalCode::Limit, why)
}

impl Outbound {
    /// Ask the session's supervisor to close the session, for `reason` (already cleaned).
    /// Only while the session runs the extension: not before it agreed it, nor once its part
    /// is over or the extension is disabled (0016 §6.7).
    pub(super) fn close_session(&self, reason: &str) -> Result<(), Refusal> {
        let agreed = *self.agreement.borrow() == Agreement::Agreed;
        if !agreed || self.entry.why_off.get().is_some() {
            return Err(unavailable("the session does not run the extension"));
        }
        self.close.send_if_modified(|close| {
            let first = close.is_none();
            if first {
                *close = Some(reason.to_owned());
            }
            first
        });
        Ok(())
    }

    /// The SSH name to send `local` and `payload` under, once the session agreed the
    /// extension.
    async fn wire(&self, local: &str, payload: &[u8]) -> Result<String, Refusal> {
        let cap = &self.entry.cap;
        if !cap.wire_names().iter().any(|n| n == local) {
            return Err(Refusal::new(RefusalCode::Invalid, "not a declared name"));
        }
        if payload.len() > cap.max_payload() {
            return Err(over_limit("payload too large"));
        }
        let mut agreement = self.agreement.clone();
        let agreed = agreement
            .wait_for(|a| *a != Agreement::Pending)
            .await
            .map(|a| *a == Agreement::Agreed)
            .unwrap_or(false);
        if !agreed || self.entry.why_off.get().is_some() {
            return Err(unavailable("the session does not run the extension"));
        }
        let domain = self.domain.as_deref();
        let domain = domain.ok_or_else(|| unavailable("no extension domain"))?;
        Ok(format!("{local}@{domain}"))
    }

    pub(super) async fn request(&self, local: &str, payload: &[u8]) -> Result<Reply, Refusal> {
        let name = self.wire(local, payload).await?;
        let _slot = Slot::take(&self.requests, MAX_REQUESTS)
            .ok_or_else(|| over_limit("too many requests outstanding"))?;
        let sent = self.link.request(name, payload.to_vec());
        match tokio::time::timeout(self.timeout, sent).await {
            Err(_) => Err(unavailable("request timed out")),
            Ok(None) => Err(unavailable("the session is closed")),
            Ok(Some(GlobalRequestReply::Failure(message))) => Err(Refusal::new(
                RefusalCode::Denied,
                String::from_utf8_lossy(&message),
            )),
            Ok(Some(GlobalRequestReply::Success(reply))) => {
                if reply.len() > self.entry.cap.max_payload() {
                    return Err(over_limit("reply too large"));
                }
                Ok(Reply::new(reply))
            }
        }
    }

    pub(super) async fn open_channel(
        &self,
        local: &str,
        payload: &[u8],
    ) -> Result<ExtChannel, Refusal> {
        let typ = self.wire(local, payload).await?;
        let slots = Slots::take(
            &self.channels,
            self.entry.cap.max_channels(),
            &self.all_channels,
            self.max_channels,
        )
        .ok_or_else(|| over_limit("too many channels"))?;
        let opened = self.link.open(typ, payload.to_vec());
        match tokio::time::timeout(self.timeout, opened).await {
            Err(_) => Err(unavailable("channel open timed out")),
            Ok(Err(why)) => Err(unavailable(&why)),
            Ok(Ok(channel)) => Ok(channel.holding(slots)),
        }
    }
}

/// The enabled extensions of a node and the limits that apply to all of them.
#[doc(hidden)]
pub struct Host {
    entries: Vec<Arc<Entry>>,
    /// How long `accept` and a global request handler may take (`extension_request_timeout`).
    request_timeout: Duration,
    /// Extension channels open across the server, against `max_channels`.
    channels: Arc<AtomicUsize>,
    max_channels: usize,
    /// How long a handler may run on once cancelled (`extension_grace_period`).
    grace: Duration,
    log: Logger,
    /// Where the identities publish the extensions' policy sections (0016 §6).
    policy: Arc<PolicyStore>,
    /// Where every context's `audit` goes (0016 §7).
    audit: Option<Arc<dyn AuditSink>>,
}

impl fmt::Debug for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Host")
    }
}

impl Host {
    pub fn new(
        extensions: &[Arc<dyn Extension>],
        request_timeout: Duration,
        max_channels: usize,
        grace: Duration,
        log: Logger,
    ) -> Host {
        Host {
            entries: extensions
                .iter()
                .map(|ext| {
                    let cap = ext.capability();
                    Arc::new(Entry {
                        counters: Counters::register(cap.name()),
                        cap,
                        on_disable: ext.on_disable(),
                        ext: ext.clone(),
                        why_off: OnceLock::new(),
                        off: watch::Sender::new(false),
                        breaker: Breaker::default(),
                        sessions: AtomicUsize::new(0),
                    })
                })
                .collect(),
            request_timeout,
            channels: Arc::default(),
            max_channels,
            grace,
            log,
            policy: Arc::default(),
            audit: None,
        }
    }

    /// Hand every session's context the live sections in `policy`, and tell its loader when
    /// an extension is disabled, so a reload no longer calls it.
    #[must_use]
    pub fn with_policy(mut self, policy: Arc<PolicyStore>) -> Host {
        for entry in &self.entries {
            policy.track_off(entry.cap.name(), entry.off.subscribe());
        }
        self.policy = policy;
        self
    }

    /// Hand every session's context `sink` to audit through.
    #[must_use]
    pub fn with_audit(mut self, sink: Arc<dyn AuditSink>) -> Host {
        self.audit = Some(sink);
        self
    }

    fn entry(&self, name: &str) -> Option<&Arc<Entry>> {
        self.entries.iter().find(|e| e.cap.name() == name)
    }

    /// Disable the enabled extension `name`; false when there is none.
    pub fn disable(&self, name: &str, why: &str) -> bool {
        let entry = self.entry(name);
        if let Some(entry) = entry {
            entry.disable(why, &self.log);
        }
        entry.is_some()
    }

    /// The state of the registered extension with capability `cap`.
    pub fn info(&self, cap: &Capability) -> ExtensionInfo {
        let entry = self.entry(cap.name());
        let why = entry.and_then(|e| e.why_off.get().cloned());
        ExtensionInfo::new(
            cap.name(),
            cap.versions(),
            entry.is_some() && why.is_none(),
            why,
            entry.map_or(0, |e| e.sessions.load(Ordering::Relaxed)),
        )
    }

    /// The context of `who`'s session for the extension `name` agreed at `version` (0 before
    /// then), reading `name`'s sections.
    pub fn context(&self, who: &Who, name: &str, version: u32) -> SessionCtx {
        let ctx = SessionCtx::new(who.id, who.principal.clone(), facts(who, version))
            .with_role(who.role)
            .with_policy(self.policy.handle(name));
        let ctx = match self.entry(name) {
            Some(entry) => ctx.with_counters(entry.counters.clone()),
            None => ctx,
        };
        match &self.audit {
            Some(sink) => ctx.with_audit(sink.clone(), name),
            None => ctx,
        }
    }

    /// The context of `part` of `entry` in `who`'s session, which may send through `link`.
    fn part_context(
        &self,
        who: &Who,
        entry: &Arc<Entry>,
        version: u32,
        part: &Part,
        link: &Arc<dyn Link>,
        domain: Option<&str>,
    ) -> SessionCtx {
        self.context(who, entry.cap.name(), version)
            .with_cancel(part.ended.subscribe(), entry.off.subscribe())
            .with_outbound(Outbound {
                entry: entry.clone(),
                link: link.clone(),
                domain: domain.map(str::to_owned),
                agreement: part.agreement.subscribe(),
                requests: part.requests.clone(),
                channels: part.channels.clone(),
                all_channels: self.channels.clone(),
                max_channels: self.max_channels,
                timeout: self.request_timeout,
                close: part.close.clone(),
            })
    }

    /// What a dialer offers for this session: `offer` of every extension still enabled.
    pub fn dial(self: &Arc<Self>, who: Who, link: Arc<dyn Link>, log: &Logger) -> Dialing {
        let mut parts = Vec::new();
        let mut data = BTreeMap::new();
        for entry in self.entries.iter().filter(|e| e.why_off.get().is_none()) {
            let part = Part::new();
            let ctx = self.part_context(&who, entry, 0, &part, &link, None);
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| entry.ext.offer(&ctx))) {
                Ok(Some(value)) => {
                    data.insert(entry.cap.name().to_owned(), value);
                }
                Ok(None) => {}
                Err(_) => {
                    entry.panicked(log, who.id, "offer", "message on stderr");
                    continue;
                }
            }
            parts.push((entry.clone(), part));
        }
        Dialing {
            host: self.clone(),
            who,
            link,
            log: log.clone(),
            parts,
            data,
        }
    }

    /// The enabled extensions' capabilities, as the negotiation lists them.
    pub fn capabilities(&self) -> Vec<crate::extensions::Capability> {
        self.entries
            .iter()
            .map(|e| super::negotiation_capability(&e.cap))
            .collect()
    }

    /// Whether `name` is an enabled extension's capability: the built-in selection leaves
    /// those to [`Host::negotiate`].
    pub fn owns(&self, name: &str) -> bool {
        self.entry(name).is_some()
    }

    /// `entry`'s answer to the offered `versions`, a decline past the deadline; `None` when
    /// `accept` panicked.
    async fn ask(
        &self,
        entry: &Entry,
        ctx: &SessionCtx,
        versions: &[u32],
        who: &Who,
        log: &Logger,
    ) -> Option<Decision> {
        let accept = contain(async { entry.ext.accept(ctx, versions).await });
        match tokio::time::timeout(self.request_timeout, accept).await {
            Err(_) => Some(Decision::decline("accept timed out")),
            Ok(Ok(decision)) => Some(decision),
            Ok(Err(panic)) => {
                entry.panicked(log, who.id, "accept", &panic);
                None
            }
        }
    }

    /// `entry` is agreed for session `id`: count it, and open what waits for that.
    fn agree(
        &self,
        entry: &Arc<Entry>,
        ctx: SessionCtx,
        part: Part,
        broken: &Arc<watch::Sender<bool>>,
        log: &Logger,
        id: u32,
    ) -> Arc<Agreed> {
        entry.sessions.fetch_add(1, Ordering::Relaxed);
        part.agreement.send_replace(Agreement::Agreed);
        Arc::new(Agreed {
            ctx,
            entry: entry.clone(),
            part,
            running: watch::Sender::new(0),
            retired: AtomicBool::new(false),
            broken: broken.clone(),
            grace: self.grace,
            log: log.clone(),
            id,
        })
    }

    /// Ask each offered extension to `accept`, and add the agreed ones to `answer` with their
    /// data. `domain` is the session's; an extension with wire names is not asked without one.
    /// An extension is asked once everything it `requires` is agreed.
    pub async fn negotiate(
        self: &Arc<Self>,
        who: &Who,
        offer: &Offer,
        domain: Option<&str>,
        answer: &mut Answer,
        link: Arc<dyn Link>,
        log: &Logger,
    ) -> Session {
        let mut agreed = Vec::new();
        let broken = Arc::new(watch::Sender::new(false));
        let mut pending: Vec<&Arc<Entry>> = self
            .entries
            .iter()
            .filter(|e| domain.is_some() || e.cap.wire_names().is_empty())
            .collect();
        // Each pass asks one extension whose requirements are agreed; what never becomes
        // ready is declined below.
        while let Some(at) = pending.iter().position(|e| {
            e.ext
                .requires()
                .iter()
                .all(|r| answer.accept.contains_key(*r))
        }) {
            let entry = pending.remove(at);
            let name = entry.cap.name();
            let Some(common) = common_versions(entry, offer) else {
                continue;
            };
            if let Some(why) = entry.why_off.get() {
                who.declined(log, name, &format!("disabled: {why}"));
                continue;
            }
            let part = Part::new();
            let offered = offer.data.get(name).cloned();
            let context = |version| {
                self.part_context(who, entry, version, &part, &link, domain)
                    .with_offer_data(offered.clone())
            };
            let asked = context(0);
            let decision = self.ask(entry, &asked, &common, who, log).await;
            if decision.is_none() {
                broken.send_replace(true);
            }
            let refused = match decision.unwrap_or_else(|| Decision::decline("accept panicked")) {
                Decision::Accept { version, data } if common.contains(&version) => {
                    answer.accept.insert(name.to_owned(), version);
                    if let Some(data) = data {
                        answer.data.insert(name.to_owned(), data);
                    }
                    let ctx = context(version);
                    agreed.push(self.agree(entry, ctx, part, &broken, log, who.id));
                    continue;
                }
                Decision::Accept { version, .. } => {
                    format!("it agreed version {version}, which was not on offer")
                }
                Decision::Decline(reason) => reason,
            };
            part.agreement.send_replace(Agreement::Declined);
            who.declined(log, name, &refused);
        }
        for entry in pending {
            if common_versions(entry, offer).is_some() {
                who.declined(log, entry.cap.name(), "a requirement was not agreed");
            }
        }
        Session {
            host: self.clone(),
            log: log.clone(),
            id: who.id,
            domain: domain.map(str::to_owned),
            agreed,
            broken,
            link,
        }
    }
}

/// A dialer's extensions between its offer and the answer.
#[doc(hidden)]
pub struct Dialing {
    host: Arc<Host>,
    who: Who,
    link: Arc<dyn Link>,
    log: Logger,
    parts: Vec<(Arc<Entry>, Part)>,
    data: BTreeMap<String, Value>,
}

impl Dialing {
    /// The capabilities to offer.
    pub fn capabilities(&self) -> Vec<crate::extensions::Capability> {
        self.parts
            .iter()
            .map(|(e, _)| super::negotiation_capability(&e.cap))
            .collect()
    }

    /// The data to offer with them.
    pub fn data(&self) -> BTreeMap<String, Value> {
        self.data.clone()
    }

    /// The session, given what the acceptor `agreed`, and the job of each agreed extension's
    /// `on_negotiated`, for the caller to spawn. `post_quantum` is of the key exchange.
    pub fn agree(
        mut self,
        agreed: &Extensions,
        post_quantum: bool,
    ) -> (Session, Vec<BoxFuture<'static, ()>>) {
        self.who.post_quantum = post_quantum;
        let broken = Arc::new(watch::Sender::new(false));
        let domain = agreed.domain();
        let mut session = Vec::new();
        let mut jobs: Vec<BoxFuture<'static, ()>> = Vec::new();
        for (entry, part) in self.parts {
            let name = entry.cap.name();
            let version = agreed
                .version(name)
                .filter(|v| entry.cap.versions().contains(v));
            let routable = domain.is_some() || entry.cap.wire_names().is_empty();
            let Some(version) = version.filter(|_| routable) else {
                part.agreement.send_replace(Agreement::Declined);
                continue;
            };
            let ctx = self
                .host
                .part_context(&self.who, &entry, version, &part, &self.link, domain);
            let data = agreed.data(name).cloned();
            let part = self
                .host
                .agree(&entry, ctx, part, &broken, &self.log, self.who.id);
            let running = Running::new(&part);
            let agreed = part.clone();
            jobs.push(Box::pin(async move {
                let _running = running;
                let handler = async {
                    let ext = &agreed.entry.ext;
                    ext.on_negotiated(&agreed.ctx, data.as_ref()).await
                };
                agreed.run("on_negotiated", handler).await;
            }));
            session.push(part);
        }
        let session = Session {
            host: self.host,
            log: self.log,
            id: self.who.id,
            domain: domain.map(str::to_owned),
            agreed: session,
            broken,
            link: self.link,
        };
        (session, jobs)
    }
}

/// The versions both sides implement, in the client's order of offer; `None` when the client
/// did not offer the extension or none match.
fn common_versions(entry: &Entry, offer: &Offer) -> Option<Vec<u32>> {
    let offered = offer.offer.get(entry.cap.name())?;
    let common: Vec<u32> = offered
        .iter()
        .copied()
        .filter(|v| entry.cap.versions().contains(v))
        .collect();
    (!common.is_empty()).then_some(common)
}

/// Who a session is, for the contexts handed to extensions and for log lines.
#[doc(hidden)]
pub struct Who {
    pub role: Role,
    pub id: u32,
    pub principal: Option<Principal>,
    pub peer: Option<SocketAddr>,
    pub post_quantum: bool,
    /// The identity a verified client certificate bound for this session, if any: an
    /// identity's name the server gave it, never the certificate's own text.
    pub mtls_identity: Option<String>,
}

/// The facts of `who`'s session, with the extension agreed at `version`.
fn facts(who: &Who, version: u32) -> SessionFacts {
    let facts = SessionFacts::new(who.peer, version).with_post_quantum(who.post_quantum);
    match &who.mtls_identity {
        Some(identity) => facts.with_mtls_identity(identity),
        None => facts,
    }
}

impl Who {
    /// Log that extension `name` is not agreed for this session, with the identity and key as
    /// the other audit lines show them.
    fn declined(&self, log: &Logger, name: &str, reason: &str) {
        let id = self.id;
        match &self.principal {
            Some(p) => {
                let factor = match p.auth_method() {
                    AuthMethod::Certificate => "certificate",
                    _ => "key",
                };
                info!(
                    log,
                    "session#{id}: extension {name} not agreed for {} ({factor} {}): {reason}",
                    p.identity(),
                    p.fingerprint()
                );
            }
            None => info!(
                log,
                "session#{id}: extension {name} not agreed for a session without a key: {reason}"
            ),
        }
    }
}

/// An extension this session agreed.
struct Agreed {
    entry: Arc<Entry>,
    ctx: SessionCtx,
    part: Part,
    /// Handlers running now: `session_closed` waits for them.
    running: watch::Sender<usize>,
    retired: AtomicBool,
    /// Set when a handler of this session panicked: the session is then closed.
    broken: Arc<watch::Sender<bool>>,
    grace: Duration,
    log: Logger,
    id: u32,
}

/// How a handler's run ended.
enum Ran<T> {
    Done(T),
    Panicked,
    /// Still running when the grace period after `cancelled()` ran out.
    Aborted,
}

impl Agreed {
    /// Over: the session let it go, or the extension is disabled.
    fn gone(&self) -> bool {
        self.retired.load(Ordering::Acquire) || self.entry.why_off.get().is_some()
    }

    /// Run `handler` (called `what` in the log), containing its panic and dropping it if it
    /// outlives the grace period.
    async fn run<T>(&self, what: &str, handler: impl Future<Output = T>) -> Ran<T> {
        let cancelled = self.ctx.cancelled();
        tokio::select! {
            ran = contain(handler) => match ran {
                Ok(output) => Ran::Done(output),
                Err(panic) => {
                    self.entry.panicked(&self.log, self.id, what, &panic);
                    self.broken.send_replace(true);
                    Ran::Panicked
                }
            },
            () = async {
                cancelled.await;
                tokio::time::sleep(self.grace).await;
            } => Ran::Aborted,
        }
    }

    /// End the extension's part in this session, once: cancel, wait for its handlers, then
    /// `session_closed`. The returned task, if one was needed, finishes after that call.
    fn retire(self: &Arc<Self>) -> Option<tokio::task::JoinHandle<()>> {
        if self.retired.swap(true, Ordering::AcqRel) {
            return None;
        }
        self.part.agreement.send_replace(Agreement::Over);
        self.part.ended.send_replace(true);
        self.entry.sessions.fetch_sub(1, Ordering::Relaxed);
        if *self.running.borrow() == 0 {
            self.closed();
            return None;
        }
        let this = self.clone();
        let runtime = tokio::runtime::Handle::try_current().ok()?;
        Some(runtime.spawn(async move {
            let mut running = this.running.subscribe();
            let _ = running.wait_for(|n| *n == 0).await;
            this.closed();
        }))
    }

    fn closed(&self) {
        let closed = std::panic::AssertUnwindSafe(|| self.entry.ext.session_closed(&self.ctx));
        if std::panic::catch_unwind(closed).is_err() {
            self.entry
                .panicked(&self.log, self.id, "session_closed", "message on stderr");
        }
    }
}

/// One handler counted in [`Agreed::running`], until dropped.
struct Running(Arc<Agreed>);

impl Running {
    fn new(agreed: &Arc<Agreed>) -> Running {
        agreed.running.send_modify(|n| *n += 1);
        Running(agreed.clone())
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.0.running.send_modify(|n| *n -= 1);
    }
}

/// The extensions one session agreed: the dispatch gate (0016 §3). Dropped with the session.
#[doc(hidden)]
pub struct Session {
    host: Arc<Host>,
    log: Logger,
    id: u32,
    domain: Option<String>,
    agreed: Vec<Arc<Agreed>>,
    broken: Arc<watch::Sender<bool>>,
    link: Arc<dyn Link>,
}

impl Drop for Session {
    fn drop(&mut self) {
        for agreed in &self.agreed {
            agreed.retire();
        }
    }
}

impl Session {
    /// What the session runs next to itself, as its own tasks: close it if a
    /// handler panics, and end an extension's part when that extension is disabled.
    pub fn supervise(&self) -> Vec<BoxFuture<'static, ()>> {
        let mut jobs: Vec<BoxFuture<'static, ()>> = Vec::new();
        let (mut broken, link) = (self.broken.subscribe(), self.link.clone());
        jobs.push(Box::pin(async move {
            if broken.wait_for(|b| *b).await.is_ok() {
                link.close().await;
            }
        }));
        for agreed in &self.agreed {
            let (mut close, link) = (agreed.part.close.subscribe(), self.link.clone());
            let (log, id, name) = (
                self.log.clone(),
                self.id,
                agreed.entry.cap.name().to_owned(),
            );
            jobs.push(Box::pin(async move {
                let reason = match close.wait_for(Option::is_some).await {
                    Ok(reason) => reason.clone().unwrap_or_default(),
                    Err(_) => return,
                };
                info!(
                    log,
                    "session#{id}: extension {name}: closed the session: {reason}"
                );
                link.close().await;
            }));
        }
        for agreed in &self.agreed {
            let (mut off, link) = (agreed.entry.off.subscribe(), self.link.clone());
            let agreed = agreed.clone();
            jobs.push(Box::pin(async move {
                if off.wait_for(|off| *off).await.is_err() {
                    return;
                }
                if let Some(retiring) = agreed.retire() {
                    let _ = retiring.await;
                }
                if agreed.entry.on_disable != OnDisable::KeepSession {
                    link.close().await;
                }
            }));
        }
        jobs
    }

    /// The agreed extension that owns the SSH name `wire` (`<local>@<session domain>`), and its
    /// local name. Nothing else is routed: an extension never sees what was not agreed, nor a
    /// name it did not declare, nor another domain, nor anything once its part is over.
    fn route<'a>(&'a self, wire: &'a str) -> Option<(&'a Arc<Agreed>, &'a str)> {
        let (local, domain) = wire.split_once('@')?;
        if self.domain.as_deref() != Some(domain) {
            return None;
        }
        let agreed = self
            .agreed
            .iter()
            .find(|a| !a.gone() && a.entry.cap.wire_names().iter().any(|n| n == local))?;
        Some((agreed, local))
    }

    /// One log line about `ext`'s `local` name in this session.
    fn note(&self, ext: &str, local: &str, what: &str) {
        note(&self.log, self.id, ext, local, what);
    }

    /// Whether an agreed extension owns the channel type `typ`.
    pub fn owns(&self, typ: &str) -> bool {
        self.route(typ).is_some()
    }

    /// A global request for an agreed extension: its reply, or `None` when no agreed extension
    /// owns `name`. Over-sized payloads and replies fail; so does a handler past the deadline.
    pub async fn request(&self, name: &str, payload: &[u8]) -> Option<GlobalRequestReply> {
        let (agreed, local) = self.route(name)?;
        let (ext, cap) = (agreed.entry.cap.name(), &agreed.entry.cap);
        let fail = |text: &str| Some(GlobalRequestReply::Failure(text.as_bytes().to_vec()));
        if payload.len() > cap.max_payload() {
            self.note(ext, local, "payload over the limit");
            return fail("payload too large");
        }
        let _running = Running::new(agreed);
        let handler = async {
            agreed
                .entry
                .ext
                .on_request(&agreed.ctx, local, payload)
                .await
        };
        let handled =
            tokio::time::timeout(self.host.request_timeout, agreed.run(local, handler)).await;
        match handled {
            Err(_) => {
                self.note(ext, local, "timed out");
                fail("request timed out")
            }
            Ok(Ran::Panicked) => fail("internal error"),
            Ok(Ran::Aborted) => fail("extension closed"),
            Ok(Ran::Done(Err(refusal))) => {
                self.note(ext, local, &format!("refused: {}", logged(&refusal)));
                fail(refusal.peer_message())
            }
            Ok(Ran::Done(Ok(reply))) if reply.payload().len() > cap.max_payload() => {
                self.note(ext, local, "reply over the limit");
                fail("reply too large")
            }
            Ok(Ran::Done(Ok(reply))) => Some(GlobalRequestReply::Success(reply.into_payload())),
        }
    }

    /// A channel open for an agreed extension (the caller checked [`Session::owns`]): `None`
    /// over a limit, which the caller rejects as a resource shortage; else the channel's
    /// places, which the caller confirms the open for and then [`runs`](Admitted::run).
    pub fn admit(&self, typ: &str, payload: &[u8]) -> Option<Admitted> {
        let (agreed, local) = self.route(typ)?;
        let cap = &agreed.entry.cap;
        let slots = if payload.len() > cap.max_payload() {
            None
        } else {
            Slots::take(
                &agreed.part.channels,
                cap.max_channels(),
                &self.host.channels,
                self.host.max_channels,
            )
        };
        let Some(slots) = slots else {
            self.note(cap.name(), local, "channel refused (limit)");
            return None;
        };
        Some(Admitted {
            slots,
            running: Running::new(agreed),
            agreed: agreed.clone(),
            local: local.to_owned(),
            payload: payload.to_vec(),
        })
    }
}

/// A channel open the gate let through.
#[doc(hidden)]
pub struct Admitted {
    slots: Slots,
    running: Running,
    agreed: Arc<Agreed>,
    local: String,
    payload: Vec<u8>,
}

impl Admitted {
    /// The job that runs the handler over `stream`. The caller spawns it; it ends by itself,
    /// at the latest a grace period after the session.
    pub fn run<S>(self, stream: S) -> BoxFuture<'static, ()>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let Admitted {
            slots,
            running,
            agreed,
            local,
            payload,
        } = self;
        Box::pin(async move {
            let _held = (slots, running);
            let stream = ExtChannel::new(stream);
            let handler = async {
                let ext = &agreed.entry.ext;
                ext.on_channel(&agreed.ctx, &local, &payload, stream).await
            };
            let ended = match agreed.run(&local, handler).await {
                Ran::Done(Err(refusal)) => format!("channel ended: {}", logged(&refusal)),
                Ran::Aborted => "channel dropped after the grace period".to_owned(),
                Ran::Done(Ok(())) | Ran::Panicked => return,
            };
            note(
                &agreed.log,
                agreed.id,
                agreed.entry.cap.name(),
                &local,
                &ended,
            );
        })
    }
}

/// What the log says of `refusal`: its detail, which the peer never sees, if it has one.
fn logged(refusal: &Refusal) -> &str {
    refusal.detail().unwrap_or(refusal.peer_message())
}

fn note(log: &Logger, id: u32, ext: &str, local: &str, what: &str) {
    info!(log, "session#{id}: extension {ext}: {local}: {what}");
}

/// One counted place, given back on drop.
struct Slot(Arc<AtomicUsize>);

impl Slot {
    /// Count one more in `counter` if that stays within `max`.
    fn take(counter: &Arc<AtomicUsize>, max: usize) -> Option<Slot> {
        // A compare-exchange loop: `fetch_update` is deprecated and `try_update` is newer than
        // the MSRV.
        let mut n = counter.load(Ordering::Relaxed);
        loop {
            if n >= max {
                return None;
            }
            match counter.compare_exchange_weak(n, n + 1, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => return Some(Slot(counter.clone())),
                Err(current) => n = current,
            }
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// One channel's places in its session's and the server's counts.
struct Slots {
    _session: Slot,
    _server: Slot,
}

impl Slots {
    /// A place under both caps, or `None` (a place already taken is given back).
    fn take(
        session: &Arc<AtomicUsize>,
        session_max: usize,
        all: &Arc<AtomicUsize>,
        all_max: usize,
    ) -> Option<Slots> {
        Some(Slots {
            _session: Slot::take(session, session_max)?,
            _server: Slot::take(all, all_max)?,
        })
    }
}
