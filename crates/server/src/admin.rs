//! The node admin API (decision 0015), served on the `admin@D` channel of a session: the reads
//! `describe`, `config.get`, `audit.get` and `watch`, `plan`, which changes nothing, and the
//! writes `apply`, `confirm` and `rollback` (in [`apply`]).

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};

use chisel_core::BUILD_VERSION;
#[cfg(test)]
use chisel_core::admin::MAX_FRAME;
use chisel_core::admin::{AdminGrant, Code, Refusal, Request, read_frame, write_frame};
use chisel_core::fleet::bundle::{self, Applied, Bundle, Expect, Verified};
use chisel_core::fleet::limits::Limits;
use chisel_core::fleet::plan::{self as planner, Current, Plan};
use chisel_core::fleet::pull::Fetch;
use chisel_core::fleet::release::{self, Form};
use chisel_core::fleet::store::Store;
use chisel_core::log::Logger;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{broadcast, mpsc};
use tokio::task::JoinSet;

use crate::identities::{Identities, Principal};
use crate::log::info;
use chisel_core::watch::watch_file;

mod apply;
pub(crate) mod audit;
mod pull;
mod pushable;
pub(crate) use pushable::{Pushable, identity_policy, pick};

/// The admin channels one session may hold open.
const MAX_CHANNELS: usize = 4;

/// What `--admin` and its settings give the hub.
pub(crate) struct Settings {
    /// The stable node id: the host key's `SHA256:` fingerprint.
    pub node: String,
    /// `--admin-name`, a label only.
    pub name: String,
    /// `--admin-audit`: the audit file.
    pub audit: String,
    /// The extension domain: bundle signatures are made in its namespace.
    pub domain: String,
    /// `--admin-limits`: the node's limits file; `None`: the defaults.
    pub limits: Option<String>,
    /// `--admin-store`: the generation store's directory.
    pub store: String,
    /// `--admin-freeze-file`: while it exists, applies are refused.
    pub freeze: Option<String>,
    /// How the node fetches under `pull` (0015 §11); `None`: it cannot, and `pull` is refused.
    pub fetch: Option<Arc<dyn Fetch>>,
    pub log: Logger,
}

/// The server-wide admin state.
pub(crate) struct Hub {
    node: String,
    name: String,
    domain: String,
    ids: Arc<Identities>,
    /// `--admin-limits`, and what it says now (0015 §7).
    limits_path: Option<String>,
    limits: RwLock<Arc<Limits>>,
    audit: audit::Log,
    events: broadcast::Sender<Value>,
    runtime: Mutex<Runtime>,
    /// The generation store (0015 §8): the pushed config in force and its history.
    store: Mutex<Store>,
    store_path: String,
    /// `--admin-freeze-file`.
    freeze: Option<String>,
    fetch: Option<Arc<dyn Fetch>>,
    /// What the pull audited last of a refusal it meets again every interval: audited once.
    pull_refused: Mutex<Option<String>>,
    /// Told on every reload of the limits file, so the pull re-times at once.
    limits_changed: tokio::sync::Notify,
    /// An apply, rollback or accept is running: one at a time (0015 §4).
    applying: AtomicBool,
    log: Logger,
    /// Tests: the next confirm of an apply fails.
    #[cfg(test)]
    pub(crate) fail_confirm: AtomicBool,
    /// Configured sessions that agreed `vpn`, now.
    vpn_sessions: AtomicUsize,
    /// The hosts admin sessions have come from since the start.
    seen: Mutex<HashSet<IpAddr>>,
}

/// See [`Hub::serving`].
#[derive(Default)]
struct Runtime {
    listen: Vec<String>,
    pool: Option<[String; 2]>,
    offers: Option<Arc<crate::vpn::Offers>>,
}

impl Hub {
    pub(crate) fn new(settings: Settings, ids: Arc<Identities>) -> Result<Hub, String> {
        let limits = match &settings.limits {
            Some(path) => read_limits(path, settings.fetch.is_some())?,
            None => Limits::default(),
        };
        let (store, rolled_back) = Store::open(&settings.store)?;
        if let Some(generation) = store.current()? {
            ids.set_fleet(generation.config).map_err(|e| {
                format!(
                    "The pushed config of generation {} does not load: {e}",
                    generation.seq
                )
            })?;
        }
        let hub = Hub {
            node: settings.node,
            name: settings.name,
            domain: settings.domain,
            limits_path: settings.limits,
            limits: RwLock::new(Arc::new(limits)),
            audit: audit::Log::open(&settings.audit)?,
            ids,
            events: broadcast::Sender::new(256),
            runtime: Mutex::default(),
            store: Mutex::new(store),
            store_path: settings.store,
            freeze: settings.freeze,
            fetch: settings.fetch,
            pull_refused: Mutex::default(),
            limits_changed: tokio::sync::Notify::new(),
            applying: AtomicBool::new(false),
            log: settings.log,
            #[cfg(test)]
            fail_confirm: AtomicBool::new(false),
            vpn_sessions: AtomicUsize::new(0),
            seen: Mutex::default(),
        };
        if let Some(rolled_back) = rolled_back {
            hub.rolled_back(rolled_back, "at start");
        }
        Ok(hub)
    }

    /// Why `principal` may not administer this node now; the live grant otherwise.
    pub(crate) fn grant(&self, principal: Option<&Principal>) -> Result<AdminGrant, &'static str> {
        let principal = principal
            .filter(|p| !p.fingerprint.is_empty())
            .ok_or("the session did not sign in by key")?;
        self.grant_of(&principal.name)
    }

    /// Audit that the node's own admin listener stopped on `error` (0015 §2); the main
    /// listener goes on.
    pub(crate) fn listener_stopped(&self, error: &str) {
        let who = json!({"listener": Listener::Admin.name(), "error": error});
        if let Err(e) = self.audit.record(who, "listener.stopped", None, None) {
            info!(self.log, "admin: cannot write the admin audit file: {e}");
        }
    }

    /// Audit a login the admin listener refused (0015 §2): `principal` from `peer` holds no
    /// live admin grant, `why`.
    pub(crate) fn refused_login(&self, principal: &Principal, peer: &str, why: &str) {
        let who = json!({
            "identity": principal.name,
            "fingerprint": principal.fingerprint,
            "peer": peer,
            "listener": Listener::Admin.name(),
        });
        let refusal = Refusal::new(Code::Denied, why);
        if let Err(e) = self.audit.record(who, "login", Some(&refusal), None) {
            info!(self.log, "admin: cannot write the admin audit file: {e}");
        }
    }

    /// Why identity `name` may not administer this node now; its live grant otherwise.
    pub(super) fn grant_of(&self, name: &str) -> Result<AdminGrant, &'static str> {
        let grant = self
            .ids
            .get(name)
            .and_then(|i| i.admin)
            .filter(|g| g.role.is_some())
            .ok_or("the identity has no admin grant")?;
        let now = jiff::Timestamp::now();
        // A joined grant is as much as the node's limits allow now (0015 §14.4, §14.8).
        let grant = match self.ids.joined().filter(|j| j.identity() == name) {
            Some(joined) => joined.grant(&self.limits(), now),
            None => grant,
        };
        if grant.expired(now) {
            return Err("the grant has expired");
        }
        if let Some(days) = self.limits().max_grant_days {
            let longest = now + jiff::SignedDuration::from_hours(i64::from(days) * 24);
            // A grant that never ends is longer than any bound.
            if grant.not_after.is_none_or(|end| end > longest) {
                return Err("the grant is longer than the node's max_grant_days");
            }
        }
        Ok(grant)
    }

    /// The node's limits now.
    /// Audits a refused certificate login from `peer` (decision 0015 §14.6): the certificate's
    /// id and why, which the peer is never told.
    pub(crate) fn certificate_refused(&self, peer: &str, certificate: &str, why: &str) {
        let entry = json!({
            "op": "login",
            "result": Code::Denied.as_str(),
            "credential": "cert",
            "certificate": certificate,
            "peer": peer,
            "reason": chisel_core::control::safe_text(why, 256),
        });
        if let Err(e) = self.audit.append(entry) {
            info!(self.log, "Cannot write the admin audit file: {e}");
        }
    }

    pub(crate) fn limits(&self) -> Arc<Limits> {
        self.limits
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Re-read the limits file; on error the previous limits stay.
    pub(crate) fn reload_limits(&self) -> Result<(), String> {
        let Some(path) = &self.limits_path else {
            return Ok(());
        };
        let limits = read_limits(path, self.fetch.is_some())?;
        *self.limits.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(limits);
        self.limits_changed.notify_one();
        Ok(())
    }

    /// Reload the limits file whenever it changes, until the task is dropped; nothing without
    /// one.
    pub(crate) async fn watch_limits(self: Arc<Self>, log: Logger) {
        let Some(path) = self.limits_path.clone() else {
            return;
        };
        let hub = self.clone();
        watch_file(path.clone(), move || match hub.reload_limits() {
            Ok(()) => info!(log, "Admin limits file reloaded from: {path}"),
            Err(e) => info!(log, "Failed to reload the admin limits file: {e}"),
        })
        .await;
    }

    /// Add what only a started server knows: where it listens, its VPN pool and offers.
    pub(crate) fn serving(
        &self,
        listen: Vec<String>,
        pool: Option<[String; 2]>,
        offers: Option<Arc<crate::vpn::Offers>>,
    ) {
        *self.runtime() = Runtime {
            listen,
            pool,
            offers,
        };
    }

    /// The addresses `describe` reports.
    #[cfg(test)]
    pub(crate) fn listening(&self) -> Vec<String> {
        self.runtime().listen.clone()
    }

    /// Where the node listens, as a pushed `listen` names it: its first listener.
    fn listen_address(&self) -> Option<Value> {
        let first = self.runtime().listen.first()?.parse::<SocketAddr>().ok()?;
        Some(json!({"host": first.ip().to_string(), "port": first.port()}))
    }

    fn runtime(&self) -> MutexGuard<'_, Runtime> {
        self.runtime.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The networks `describe` reports (0015 §3): the VPN pool and the offered networks.
    fn networks(&self) -> Vec<Value> {
        let runtime = self.runtime();
        let clients = self.vpn_sessions.load(Ordering::Acquire);
        let pool = runtime.pool.iter().flatten();
        let pool = pool.map(|cidr| json!({"kind": "vpn-pool", "cidr": cidr, "clients": clients}));
        let offered = runtime.offers.iter().flat_map(|o| o.claimed());
        let offered =
            offered.map(|(by, net)| json!({"kind": "offer", "cidr": net.to_string(), "by": by}));
        pool.chain(offered).collect()
    }

    /// The warnings due about admin grants at `now` (0015 §2): one that has expired, or that
    /// never will.
    pub(crate) fn grant_warnings(&self, now: jiff::Timestamp) -> Vec<String> {
        let admins = self.ids.admins();
        admins
            .into_iter()
            .filter_map(|(name, grant)| {
                let why = match grant.not_after {
                    None => "has no not_after".to_owned(),
                    Some(end) if grant.expired(now) => format!("expired at {end}"),
                    Some(_) => return None,
                };
                Some(format!("admin identity {name}: the grant {why}"))
            })
            .collect()
    }

    /// Log [`Hub::grant_warnings`] now and every hour, until the task is dropped.
    pub(crate) async fn warn_hourly(self: Arc<Self>, log: Logger) {
        let mut hour = tokio::time::interval(Duration::from_secs(3600));
        loop {
            hour.tick().await;
            for warning in self.grant_warnings(jiff::Timestamp::now()) {
                info!(log, "{warning}");
            }
        }
    }

    /// Whether this is the first admin session from `address`'s host (0015 §10).
    fn new_address(&self, address: &str) -> Option<IpAddr> {
        let ip = address.parse::<SocketAddr>().ok()?.ip();
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        seen.insert(ip).then_some(ip)
    }

    /// A configured session is up: watchers hear of it, and of its end when this drops.
    pub(crate) fn presence(
        self: &Arc<Self>,
        session: u32,
        identity: Option<&str>,
        vpn: bool,
    ) -> Presence {
        let event = json!({"session": session, "identity": identity});
        self.emit("session-up", event.clone());
        self.vpn_sessions
            .fetch_add(usize::from(vpn), Ordering::AcqRel);
        Presence {
            hub: self.clone(),
            event,
            vpn,
        }
    }

    /// Check `bundle` as an apply will: its signatures against `grant`'s signers, `need`
    /// distinct ones, and whether it is for this node now (and for `fleet`, when the node
    /// knows its fleet: a pull), newer than the last generation and built on the one in force. With `partial`, a bundle short of signers whose signatures
    /// all hold is verified with what it has, so a plan can show the diff and say how many more
    /// it needs.
    fn verify<'b>(
        &self,
        bundle: &'b Bundle,
        grant: &AdminGrant,
        need: u32,
        partial: bool,
        fleet: Option<&str>,
    ) -> Result<Verified<'b>, Refusal> {
        let (high, hash) = self.chain()?;
        let expect = |approvals| Expect {
            node: &self.node,
            fleet,
            domain: &self.domain,
            signers: &grant.signers,
            approvals,
            applied: hash.as_deref().map(|hash| Applied { seq: high, hash }),
            now: jiff::Timestamp::now(),
        };
        let verified = match bundle.verify(&expect(need)) {
            Err(bundle::Error::NeedApprovals { have, .. }) if partial && have > 0 => {
                bundle.verify(&expect(have))
            }
            verified => verified,
        }
        .map_err(refusal)?;
        // Back on no generation after a rollback: still newer than every one before.
        if hash.is_none() && bundle.body.seq <= high {
            let why = format!(
                "seq {} is not newer than the applied {high}",
                bundle.body.seq
            );
            return Err(refusal(bundle::Error::Stale(why)));
        }
        Ok(verified)
    }

    /// The plan of `desired` on this node for an identity holding `grant` and signed in as
    /// `login`: against the node's files and the pushed config in force, within the scopes and
    /// ceilings, and its result through the strict loader.
    fn plan_of(
        &self,
        desired: &Map<String, Value>,
        grant: &AdminGrant,
        login: &str,
    ) -> Result<Plan, Refusal> {
        let limits = self.limits();
        let (pushable, listen, fleet) = (
            self.ids.pushable(),
            self.listen_address(),
            self.fleet_in_force(),
        );
        let current = Current {
            local: &pushable.config,
            fleet: &fleet,
            listen: listen.as_ref(),
            login,
        };
        let scopes = limits.scopes_for(&grant.scopes);
        let plan = planner::plan(&current, desired, &scopes, &limits.ceiling)
            .map_err(|why| Refusal::new(Code::Invalid, why))?;
        self.ids.check_pushed(&plan.fleet).map_err(|why| {
            Refusal::new(Code::Invalid, format!("the result does not load: {why}"))
        })?;
        Ok(plan)
    }

    fn emit(&self, kind: &str, mut event: Value) {
        event["kind"] = kind.into();
        // Nobody watching is not an error.
        let _ = self.events.send(event);
    }
}

/// One configured session, while it lasts.
pub(crate) struct Presence {
    hub: Arc<Hub>,
    event: Value,
    vpn: bool,
}

impl Drop for Presence {
    fn drop(&mut self) {
        self.hub
            .vpn_sessions
            .fetch_sub(usize::from(self.vpn), Ordering::AcqRel);
        self.hub.emit("session-down", self.event.take());
    }
}

/// Who an admin session is and what its log lines need.
pub(crate) struct Peer {
    pub session: u32,
    pub principal: Principal,
    pub address: String,
    /// The end of the certificate the session signed in by, past which it administers nothing.
    pub until: Option<jiff::Timestamp>,
    /// The key exchange was post-quantum hybrid.
    pub pq: bool,
    /// The names of the extensions this node offers.
    pub extensions: Vec<&'static str>,
    /// The listener the session came in on.
    pub listener: Listener,
    pub log: Logger,
}

/// Which listener of the node an admin session came in on, as the audit names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Listener {
    /// The node's main listener.
    Main,
    /// The node's own admin listener (`--admin-listen`, 0015 §2).
    Admin,
}

impl Listener {
    /// The admin listener's when `admin_only`, else the main one.
    pub(crate) fn of(admin_only: bool) -> Listener {
        match admin_only {
            true => Listener::Admin,
            false => Listener::Main,
        }
    }

    /// The audit's name for it.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Listener::Main => "main",
            Listener::Admin => "admin",
        }
    }
}

/// A session that agreed `admin`. Dropping it audits the session's end.
pub(crate) struct Session(Arc<Context>);

struct Context {
    hub: Arc<Hub>,
    peer: Peer,
    /// The role at the session's start, for the audit.
    role: String,
    channels: AtomicUsize,
    watching: AtomicBool,
    /// Requests served, to keep the audit's lines of one session together.
    ops: AtomicU64,
    /// `plan` and `apply` share it (0015 §4).
    writes: Mutex<Bucket>,
}

/// A token bucket: [`Bucket::SIZE`] tokens, refilled at that many a minute.
struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Bucket {
    const SIZE: f64 = 10.0;

    fn full() -> Bucket {
        Bucket {
            tokens: Bucket::SIZE,
            at: Instant::now(),
        }
    }

    /// Take a token, if one is left.
    fn take(&mut self) -> bool {
        let now = Instant::now();
        let refill = now.duration_since(self.at).as_secs_f64() * Bucket::SIZE / 60.0;
        self.tokens = (self.tokens + refill).min(Bucket::SIZE);
        self.at = now;
        let ok = self.tokens >= 1.0;
        if ok {
            self.tokens -= 1.0;
        }
        ok
    }
}

impl Session {
    pub(crate) fn new(hub: Arc<Hub>, peer: Peer, grant: &AdminGrant) -> Session {
        let context = Context {
            hub,
            peer,
            role: grant.role.clone().unwrap_or_default(),
            channels: AtomicUsize::new(0),
            watching: AtomicBool::new(false),
            ops: AtomicU64::new(0),
            writes: Mutex::new(Bucket::full()),
        };
        if let Some(ip) = context.hub.new_address(&context.peer.address) {
            info!(
                context.peer.log,
                "session#{}: admin session from an address not seen before: {ip} ({})",
                context.peer.session,
                context.peer.principal.name
            );
        }
        context.record("open", None, None);
        Session(Arc::new(context))
    }

    /// A place for one more channel, if the grant is live and the session is under its cap.
    pub(crate) fn admit(&self) -> Result<Channel, &'static str> {
        let context = &self.0;
        context.grant()?;
        if context.channels.fetch_add(1, Ordering::AcqRel) >= MAX_CHANNELS {
            context.channels.fetch_sub(1, Ordering::AcqRel);
            return Err("too many admin channels");
        }
        Ok(Channel(context.clone()))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.0.record("close", None, None);
    }
}

/// One admitted channel.
pub(crate) struct Channel(Arc<Context>);

impl Drop for Channel {
    fn drop(&mut self) {
        self.0.channels.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A channel's `watch`, once asked.
struct Watching {
    id: u64,
    events: broadcast::Receiver<Value>,
    /// The config hash last reported.
    hash: String,
    context: Arc<Context>,
}

impl Drop for Watching {
    fn drop(&mut self) {
        self.context.watching.store(false, Ordering::Release);
    }
}

impl Watching {
    async fn event(watching: &mut Option<Watching>) -> Value {
        let Some(watching) = watching else {
            return std::future::pending().await;
        };
        let event = match watching.events.recv().await {
            Ok(event) => event,
            Err(broadcast::error::RecvError::Lagged(missed)) => {
                json!({"kind": "lagged", "missed": missed})
            }
            // The hub, which sends, lives as long as this channel.
            Err(broadcast::error::RecvError::Closed) => std::future::pending().await,
        };
        json!({"id": watching.id, "event": event})
    }
}

impl Channel {
    /// Answer the channel's requests until it closes or the grant goes.
    pub(crate) async fn serve<S>(self, stream: S)
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let context = &self.0;
        let (mut reader, mut writer) = tokio::io::split(stream);
        // Reading a frame is not cancel safe, so a task of its own does it.
        let (frames_in, mut frames) = mpsc::channel(1);
        let mut reading = JoinSet::new();
        reading.spawn(async move {
            loop {
                let frame = read_frame(&mut reader).await;
                let last = !matches!(frame, Ok(Some(_)));
                if frames_in.send(frame).await.is_err() || last {
                    return;
                }
            }
        });
        let mut reloads = context.hub.ids.subscribe();
        let mut watching: Option<Watching> = None;
        while let Ok(grant) = context.grant() {
            let reply = tokio::select! {
                frame = frames.recv() => match frame {
                    Some(Ok(Some(body))) => context.answer(&body, &mut watching).await,
                    Some(Err(e)) => {
                        let refusal = Refusal::new(Code::Invalid, e.to_string());
                        context.record("frame", Some(&refusal), None);
                        break;
                    }
                    Some(Ok(None)) | None => break,
                },
                event = Watching::event(&mut watching) => event,
                changed = reloads.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    match &mut watching {
                        Some(watching) => {
                            let hash = context.hub.ids.pushable().hash.clone();
                            if hash == watching.hash {
                                continue;
                            }
                            watching.hash.clone_from(&hash);
                            json!({"id": watching.id, "event": {"kind": "config", "hash": hash}})
                        }
                        None => continue,
                    }
                }
                () = expiry(&grant) => continue,
            };
            let mut body = serde_json::to_vec(&reply).expect("serialises");
            if body.len() > chisel_core::admin::MAX_FRAME {
                let refusal = Refusal::new(Code::Limit, "the answer is over 1 MiB");
                body = serde_json::to_vec(&json!({"id": reply["id"], "error": refusal}))
                    .expect("serialises");
            }
            if write_frame(&mut writer, &body).await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
    }
}

/// Resolves when `grant` runs out; never for one without an end.
async fn expiry(grant: &AdminGrant) {
    match grant.not_after {
        Some(end) => {
            let left = end.duration_since(jiff::Timestamp::now());
            tokio::time::sleep(left.try_into().unwrap_or_default()).await;
        }
        None => std::future::pending().await,
    }
}

impl Context {
    /// The session's live grant: the principal's, ending no later than the certificate the
    /// session signed in by (decision 0015 §14.4), so it does not outlive it.
    fn grant(&self) -> Result<AdminGrant, &'static str> {
        let mut grant = self.hub.grant(Some(&self.peer.principal))?;
        if let Some(until) = self.peer.until {
            if jiff::Timestamp::now() >= until {
                return Err("the session's certificate has expired");
            }
            grant.not_after = Some(grant.not_after.map_or(until, |end| end.min(until)));
        }
        Ok(grant)
    }

    /// The reply to one request frame, audited.
    async fn answer(self: &Arc<Self>, body: &[u8], watching: &mut Option<Watching>) -> Value {
        let value: Value = serde_json::from_slice(body).unwrap_or_default();
        let id = value["id"].as_u64().unwrap_or(0);
        let op = op_name(value["op"].as_str());
        let mut detail = None;
        let result = match serde_json::from_value::<Request>(value) {
            Ok(request) => self.perform(request, watching, &mut detail).await,
            Err(e) => Err(Refusal::new(Code::Invalid, e.to_string())),
        };
        self.ops.fetch_add(1, Ordering::Relaxed);
        self.record(&op, result.as_ref().err(), detail);
        match result {
            Ok(ok) => json!({"id": id, "ok": ok}),
            Err(refusal) => json!({"id": id, "error": refusal}),
        }
    }

    async fn perform(
        self: &Arc<Self>,
        request: Request,
        watching: &mut Option<Watching>,
        detail: &mut Option<Value>,
    ) -> Result<Value, Refusal> {
        if watching.is_some() {
            return Err(Refusal::new(Code::Conflict, "this channel is watching"));
        }
        match request.op.as_str() {
            "describe" => Ok(self.describe()),
            "plan" => self.plan(&request, detail),
            "apply" => self.apply(&request, detail),
            "confirm" => self.confirm(detail),
            "rollback" => self.rollback(&request, detail),
            "config.get" => self.hub.config_get(),
            "audit.get" => {
                let context = self.clone();
                let (after, limit) = (request.after.unwrap_or(0), request.limit);
                tokio::task::spawn_blocking(move || context.hub.audit.read(after, limit))
                    .await
                    .map_err(|e| Refusal::new(Code::Denied, e.to_string()))?
                    .map_err(|e| {
                        info!(self.peer.log, "admin: cannot read the audit file: {e}");
                        Refusal::new(Code::Denied, "the audit file cannot be read")
                    })
            }
            "watch" => {
                if self.watching.swap(true, Ordering::AcqRel) {
                    self.hub.emit(
                        "limit",
                        json!({"what": "watch", "identity": self.peer.principal.name}),
                    );
                    return Err(Refusal::new(Code::Limit, "one watch per session"));
                }
                *watching = Some(Watching {
                    id: request.id,
                    events: self.hub.events.subscribe(),
                    hash: self.hub.ids.pushable().hash.clone(),
                    context: self.clone(),
                });
                Ok(json!({}))
            }
            _ => Err(Refusal::new(Code::Invalid, "unknown operation")),
        }
    }

    /// The node's self-description (0015 §3).
    fn describe(&self) -> Value {
        json!({
            "node": self.hub.node,
            "name": self.hub.name,
            "version": BUILD_VERSION,
            "extensions": self.peer.extensions,
            "listen": self.hub.runtime().listen,
            "networks": self.hub.networks(),
            "links": [],
            "config": self.hub.config_summary(),
            "limits": self.hub.limits().describe(),
        })
    }

    /// `plan` (0015 §5): verify the bundle as an apply would, and answer the node's own diff
    /// of it. Changes nothing; `detail` is what the audit records of it.
    fn plan(&self, request: &Request, detail: &mut Option<Value>) -> Result<Value, Refusal> {
        let grant = self.operator("plan")?;
        let document = request
            .bundle
            .as_deref()
            .ok_or_else(|| Refusal::new(Code::Invalid, "plan needs a bundle"))?;
        self.take_write()?;
        let limits = self.hub.limits();
        if admit(document.as_bytes(), &limits)? == Form::Release {
            return Err(Refusal::new(
                Code::Invalid,
                "plan takes a single bundle; apply checks a release part",
            ));
        }
        let bundle = Bundle::parse(document.as_bytes()).map_err(refusal)?;
        let need = limits.approvals_for(grant.approvals);
        let verified = self.hub.verify(&bundle, &grant, need, true, None)?;
        let have = u32::try_from(verified.signers.len()).unwrap_or(u32::MAX);
        let desired = verified.desired();
        let plan = self
            .hub
            .plan_of(&desired, &grant, &self.peer.principal.name)?;
        let verdict = match (plan.refused.is_empty(), have >= need) {
            (false, _) => "refused",
            (true, false) => "need-approvals",
            (true, true) => "ok",
        };
        let mut audited = audited(bundle.body.seq, &verified.hash, &verified.signers, &plan);
        audited["verdict"] = verdict.into();
        *detail = Some(audited);
        let mut answer = plan.to_json();
        answer["ok"] = (verdict == "ok").into();
        answer["seq"] = bundle.body.seq.into();
        answer["hash"] = verified.hash.as_str().into();
        answer["needs"] = json!({"approvals": need, "have": have});
        answer["confirm_secs"] = apply::confirm_secs(None, plan.confirm)?.into();
        Ok(answer)
    }

    /// The live grant of the session's identity, if its role may `op`: operator or owner.
    fn operator(&self, op: &str) -> Result<AdminGrant, Refusal> {
        let grant = self
            .hub
            .grant(Some(&self.peer.principal))
            .map_err(|why| Refusal::new(Code::Denied, why))?;
        writer(grant, op)
    }

    /// A token of the bucket `plan`, `apply` and `rollback` share (0015 §4).
    fn take_write(&self) -> Result<(), Refusal> {
        if self.writes.lock().unwrap_or_else(|e| e.into_inner()).take() {
            return Ok(());
        }
        let identity = &self.peer.principal.name;
        self.hub
            .emit("limit", json!({"what": "rate", "identity": identity}));
        Err(Refusal::new(
            Code::RateLimited,
            "more than 10 plans and applies a minute",
        ))
    }

    /// One audit entry: a log line, and a line of the audit file (0015 §9), with what the
    /// op adds in `detail` (a plan's bundle and verdict).
    fn record(&self, op: &str, refusal: Option<&Refusal>, detail: Option<Value>) {
        let peer = &self.peer;
        let (id, name, key) = (
            peer.session,
            &peer.principal.name,
            &peer.principal.fingerprint,
        );
        let result = refusal.map_or("ok", |r| r.code.as_str());
        match refusal {
            Some(r) => info!(
                peer.log,
                "session#{id}: admin {op} by {name} ({key}): {result}: {}", r.text
            ),
            None => info!(
                peer.log,
                "session#{id}: admin {op} by {name} ({key}): {result}"
            ),
        }
        let who = json!({
            "session": id,
            "identity": name,
            "fingerprint": key,
            "role": self.role,
            "peer": peer.address,
            "pq": peer.pq,
            "listener": peer.listener.name(),
        });
        if let Err(e) = self.hub.audit.record(who, op, refusal, detail) {
            info!(
                peer.log,
                "session#{id}: cannot write the admin audit file: {e}"
            );
        }
    }
}

/// `grant`, if its role may `op`, a write: operator or owner.
fn writer(grant: AdminGrant, op: &str) -> Result<AdminGrant, Refusal> {
    if !matches!(grant.role.as_deref(), Some("operator" | "owner")) {
        return Err(Refusal::new(
            Code::Denied,
            format!("{op} needs the operator role"),
        ));
    }
    Ok(grant)
}

/// What the audit records of a bundle `plan` planned: its `seq`, `hash`, `signers` and the
/// diff's paths, never a value or the bundle's text; the op adds its verdict.
fn audited(seq: u64, hash: &str, signers: &[String], plan: &Plan) -> Value {
    let paths: Vec<_> = plan.diff.iter().map(|c| c.path.as_str()).collect();
    json!({"seq": seq, "hash": hash, "signers": signers, "paths": paths})
}

/// The form of a pushed `document`, if the node takes it (decision 0021 §4): bounded by the
/// larger of a bundle's cap and the node's `max_bundle_bytes` before it is read, and refused
/// `denied` in a form the limits' `accept` leaves out.
fn admit(document: &[u8], limits: &Limits) -> Result<Form, Refusal> {
    let largest = limits.largest_document();
    if document.len() > largest {
        let why = format!("a document over {largest} bytes");
        return Err(Refusal::new(Code::Limit, why));
    }
    let (form, taken, refused) = match release::form(document) {
        Some(Form::Release) => (
            Form::Release,
            limits.accept.release,
            "the node does not accept releases",
        ),
        _ => (
            Form::Bundle,
            limits.accept.bundle,
            "the node does not accept single bundles",
        ),
    };
    if !taken {
        return Err(Refusal::new(Code::Denied, refused));
    }
    Ok(form)
}

/// A bundle's refusal in the channel's shape: its code and its one-line reason.
fn refusal(error: bundle::Error) -> Refusal {
    let code = match error {
        bundle::Error::Denied(_) => Code::Denied,
        bundle::Error::NeedApprovals { .. } => Code::NeedApprovals,
        bundle::Error::Stale(_) => Code::Stale,
        bundle::Error::Conflict(_) => Code::Conflict,
        bundle::Error::NotYet(_) => Code::NotYet,
        bundle::Error::Limit(_) => Code::Limit,
        _ => Code::Invalid,
    };
    Refusal::new(code, error.to_string())
}

/// Read the limits file at `path`, on a node that can fetch or not: `pull` is refused on one
/// that cannot, rather than taken and never acted on.
pub(crate) fn read_limits(path: &str, can_fetch: bool) -> Result<Limits, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("Failed to read admin limits file: {path}, error: {e}"))?;
    let limits =
        Limits::parse(&text).map_err(|e| format!("Invalid admin limits file: {path}: {e}"))?;
    if limits.pull.is_some() && !can_fetch {
        return Err(format!(
            "Invalid admin limits file: {path}: pull is set, but this node has no way to fetch yet"
        ));
    }
    Ok(limits)
}

/// The operation a request names, made safe to log: the peer chooses it.
fn op_name(op: Option<&str>) -> String {
    let safe: String = op
        .unwrap_or_default()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || ".-_".contains(*c))
        .take(32)
        .collect();
    if safe.is_empty() { "?".into() } else { safe }
}

#[cfg(test)]
mod tests;
