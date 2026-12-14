//! The engine manager (decision 0010 §4, engine host "in process"): a profile's client link and
//! a server, run in this process through the embedding API, and seen only through the control
//! API's types. Status is sent when it changes; counters are sampled every
//! [`EngineOptions::sample_every`] (1 s) and sent as deltas.
//!
//! **Pinning (§5.7).** A link whose server presents a host key other than the profile's pinned
//! one is stopped at its first refusal and a `fingerprint.mismatch` event says so; the engine
//! never retries it and never changes a pin. A profile that pins nothing connects, and its
//! server's key is sent as `fingerprint.unpinned` for the user to confirm.
//!
//! **Bounded.** Events go through one broadcast channel of [`EngineOptions::event_capacity`]:
//! a reader that falls behind skips to what is current ([`Events::skipped`] counts what it
//! missed) and never makes the engine hold more. The traffic it skipped is not lost: the totals
//! stay in `mappings.list` and `sessions.list`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, UNIX_EPOCH};

use chisel_rs::{client, server};
use tokio::sync::broadcast;
use tokio::task::JoinHandle;

use crate::api::{
    ClientStatus, Event, EventKind, FingerprintEvent, Mapping, MappingState, MappingTraffic,
    MappingsReply, ServerStatus, Session, SessionTraffic, SessionsReply, StatusReply, Traffic,
    VpnReply,
};
use crate::profile::{Profile, ProfileError, SecretId};
use crate::secrets::Secret;

/// How an engine samples and sends.
#[derive(Debug, Clone)]
pub struct EngineOptions {
    /// How often the counters are sampled and sent as deltas (decision 0010 §4: 1 Hz).
    pub sample_every: Duration,
    /// The most events held for a reader that has not taken them.
    pub event_capacity: usize,
}

impl Default for EngineOptions {
    fn default() -> Self {
        EngineOptions {
            sample_every: Duration::from_secs(1),
            event_capacity: 256,
        }
    }
}

/// Why the engine could not do what it was asked.
#[derive(Debug)]
pub enum EngineError {
    /// The profile is invalid or its secrets were not all given.
    Profile(ProfileError),
    /// The client could not be made or started.
    Client(String),
    /// The server could not be made or started.
    Server(String),
}

impl std::fmt::Display for EngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EngineError::Profile(e) => e.fmt(f),
            EngineError::Client(e) => write!(f, "client: {e}"),
            EngineError::Server(e) => write!(f, "server: {e}"),
        }
    }
}

impl std::error::Error for EngineError {}

/// A reader of the engine's events.
pub struct Events {
    rx: broadcast::Receiver<Event>,
    skipped: u64,
}

impl Events {
    /// The next event; `None` once the engine is gone. A reader that fell behind skips to the
    /// oldest event still held.
    pub async fn next(&mut self) -> Option<Event> {
        loop {
            match self.rx.recv().await {
                Ok(event) => return Some(event),
                Err(broadcast::error::RecvError::Lagged(n)) => self.skipped += n,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    }

    /// The next event already sent, without waiting; `None` when there is none yet or the
    /// engine is gone.
    pub fn try_next(&mut self) -> Option<Event> {
        loop {
            match self.rx.try_recv() {
                Ok(event) => return Some(event),
                Err(broadcast::error::TryRecvError::Lagged(n)) => self.skipped += n,
                Err(_) => return None,
            }
        }
    }

    /// Events this reader missed by falling behind.
    pub fn skipped(&self) -> u64 {
        self.skipped
    }
}

/// The engine: at most one client link, for a profile, and at most one server.
pub struct Engine {
    inner: Arc<Inner>,
    sampler: JoinHandle<()>,
}

struct Inner {
    sample_every: Duration,
    events: broadcast::Sender<Event>,
    link: Mutex<Option<Arc<Link>>>,
    /// The client's status once its link is gone.
    last_client: Mutex<Option<ClientStatus>>,
    /// The last host key a server presented that was not taken: the profile, its server and
    /// the key.
    presented: Mutex<Option<(String, String, String)>>,
    served: Mutex<Option<Arc<Served>>>,
}

/// A profile's client.
struct Link {
    profile: Profile,
    client: client::Client,
    /// Why the engine stopped it, when it refused the server's host key.
    refused: Mutex<Option<String>>,
    /// The secrets it was started with, to reconnect with; wiped when it ends.
    secrets: Mutex<Vec<(SecretId, Secret)>>,
    /// It only learns an unpinned server's key, and stops.
    probe: bool,
    watcher: Mutex<Option<JoinHandle<()>>>,
}

/// The server the engine runs.
struct Served {
    server: server::Server,
    watchers: Vec<JoinHandle<()>>,
}

impl Engine {
    /// An engine running nothing yet. Needs a tokio runtime.
    pub fn new(options: EngineOptions) -> Engine {
        let (events, _) = broadcast::channel(options.event_capacity.max(1));
        let inner = Arc::new(Inner {
            sample_every: options.sample_every,
            events,
            link: Mutex::new(None),
            last_client: Mutex::new(None),
            presented: Mutex::new(None),
            served: Mutex::new(None),
        });
        let sampler = tokio::spawn(sample(Arc::downgrade(&inner), options.sample_every));
        Engine { inner, sampler }
    }

    /// Events from now on.
    pub fn events(&self) -> Events {
        Events {
            rx: self.inner.events.subscribe(),
            skipped: 0,
        }
    }

    /// Connects `profile` with its `secrets`, in place of the link there is.
    pub async fn connect(
        &self,
        profile: &Profile,
        secrets: &[(SecretId, Secret)],
    ) -> Result<(), EngineError> {
        // Unpinned, the link only learns the server's key: nothing is sent past it.
        let probe = profile.fingerprint.is_empty();
        let secrets = if probe { &[][..] } else { secrets };
        let config = if probe {
            profile.to_probe_config()
        } else {
            profile.to_client_config(secrets)
        }
        .map_err(EngineError::Profile)?;
        self.disconnect().await;
        let client = client::Client::new(config).map_err(|e| EngineError::Client(e.to_string()))?;
        // Subscribed before the start, so no status is missed.
        let changes = client.status_changes();
        client
            .start()
            .await
            .map_err(|e| EngineError::Client(e.to_string()))?;
        let link = Arc::new(Link {
            profile: profile.clone(),
            client,
            refused: Mutex::new(None),
            secrets: Mutex::new(secrets.to_vec()),
            probe,
            watcher: Mutex::new(None),
        });
        let watcher = tokio::spawn(watch_link(
            Arc::downgrade(&self.inner),
            link.clone(),
            changes,
        ));
        *link.watcher.lock().unwrap() = Some(watcher);
        *self.inner.link.lock().unwrap() = Some(link);
        Ok(())
    }

    /// Applies a changed `profile` to its link: a link of this profile that differs is
    /// reconnected with the new settings (`true`); anything else is left as it is.
    pub async fn update(
        &self,
        profile: &Profile,
        secrets: &[(SecretId, Secret)],
    ) -> Result<bool, EngineError> {
        let current = self.inner.link.lock().unwrap().clone();
        match current {
            Some(link) if link.profile.id == profile.id && link.profile != *profile => {
                self.connect(profile, secrets).await?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Stops the link, if there is one.
    pub async fn disconnect(&self) {
        let Some(link) = self.inner.link.lock().unwrap().clone() else {
            return;
        };
        link.client.close();
        self.inner.end_link(&link, None);
        let _ = tokio::time::timeout(Duration::from_secs(5), link.client.wait()).await;
        if let Some(watcher) = link.watcher.lock().unwrap().take() {
            watcher.abort();
        }
        self.inner.emit_status(None);
    }

    /// Whether a link holds secrets: from its connect until it ends (it is disconnected, or
    /// stops by itself), when they are wiped.
    pub fn holds_secrets(&self) -> bool {
        let link = self.inner.link.lock().unwrap();
        link.as_ref()
            .is_some_and(|l| !l.secrets.lock().unwrap().is_empty())
    }

    /// Whether the link holds the secret `id`.
    pub(crate) fn holds(&self, id: &SecretId) -> bool {
        let link = self.inner.link.lock().unwrap();
        link.as_ref()
            .is_some_and(|l| l.secrets.lock().unwrap().iter().any(|(have, _)| have == id))
    }

    /// The secrets the link for `profile` holds, to reconnect it with.
    pub(crate) fn held_secrets(&self, profile: &str) -> Vec<(SecretId, Secret)> {
        let link = self.inner.link.lock().unwrap();
        match link.as_ref() {
            Some(l) if l.profile.id == profile => l.secrets.lock().unwrap().clone(),
            _ => Vec::new(),
        }
    }

    /// The last key `profile`'s server presented that was not taken (a probe's, or one that
    /// did not match the pin): the one a user may confirm and pin. A key another server of the
    /// profile presented, before its server changed, is not one.
    pub fn presented(&self, profile: &Profile) -> Option<String> {
        let presented = self.inner.presented.lock().unwrap();
        presented
            .as_ref()
            .filter(|(id, server, _)| *id == profile.id && *server == profile.server)
            .map(|(_, _, key)| key.clone())
    }

    /// The id of the profile whose link is up or being tried.
    pub fn connected_profile(&self) -> Option<String> {
        let link = self.inner.link.lock().unwrap();
        link.as_ref().map(|l| l.profile.id.clone())
    }

    /// Runs a server, in place of the one there is, and returns where it listens.
    pub async fn serve(
        &self,
        config: server::Config,
        host: &str,
        port: &str,
    ) -> Result<SocketAddr, EngineError> {
        self.stop_server().await;
        let failed = |e: server::Error| EngineError::Server(e.to_string());
        let server = server::Server::new(config).map_err(failed)?;
        let mut statuses = server.status_changes();
        let mut sessions = server.session_changes();
        server.start(host, port).await.map_err(failed)?;
        let addr = server
            .local_addr()
            .ok_or_else(|| EngineError::Server("no listener".into()))?;
        let weak = Arc::downgrade(&self.inner);
        let on_status = tokio::spawn({
            let weak = weak.clone();
            async move {
                while let Some(status) = statuses.next().await {
                    let stopped = matches!(status, server::Status::Stopped { .. });
                    match weak.upgrade() {
                        Some(inner) => inner.emit_status(None),
                        None => return,
                    }
                    if stopped {
                        return;
                    }
                }
            }
        });
        let on_sessions = tokio::spawn(async move {
            while let Some(list) = sessions.next().await {
                let Some(inner) = weak.upgrade() else { return };
                let sessions = list.into_iter().map(session).collect();
                inner.emit(EventKind::Sessions(SessionsReply { sessions }));
            }
        });
        *self.inner.served.lock().unwrap() = Some(Arc::new(Served {
            server,
            watchers: vec![on_status, on_sessions],
        }));
        Ok(addr)
    }

    /// Stops the server, if there is one; its status stays, as stopped.
    pub async fn stop_server(&self) {
        let served = self.inner.served.lock().unwrap().clone();
        if let Some(served) = served {
            served.server.close();
            let _ = tokio::time::timeout(Duration::from_secs(5), served.server.wait()).await;
            self.inner.emit_status(None);
        }
    }

    /// The fingerprint of the server the engine runs.
    pub fn server_fingerprint(&self) -> Option<String> {
        let served = self.inner.served.lock().unwrap();
        served.as_ref().map(|s| s.server.fingerprint().to_owned())
    }

    /// The engine's status, per role.
    pub fn status(&self) -> StatusReply {
        self.inner.status(None)
    }

    /// The link's mappings and their counters.
    pub fn mappings(&self) -> MappingsReply {
        MappingsReply {
            mappings: self.inner.mappings(),
        }
    }

    /// The link's VPN: off with no link, or a link whose profile does not ask for one.
    pub fn vpn(&self) -> VpnReply {
        self.inner.vpn()
    }

    /// The server's sessions and their counters.
    pub fn sessions(&self) -> SessionsReply {
        SessionsReply {
            sessions: self.inner.sessions(),
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.sampler.abort();
        if let Some(link) = self.inner.link.lock().unwrap().take() {
            link.client.close();
        }
        if let Some(served) = self.inner.served.lock().unwrap().take() {
            served.server.close();
            for w in &served.watchers {
                w.abort();
            }
        }
    }
}

impl Inner {
    fn emit(&self, event: EventKind) {
        // No reader is not an error: events are for whoever watches.
        let _ = self.events.send(Event::new(event));
    }

    /// Sends the status, with `client` as the link's when the caller has it from the change
    /// it is reporting.
    fn emit_status(&self, client: Option<ClientStatus>) {
        let status = self.status(client);
        self.emit(EventKind::Status(status));
    }

    fn status(&self, client: Option<ClientStatus>) -> StatusReply {
        let link = self.link.lock().unwrap().clone();
        let client = match link {
            Some(link) => match link.refused.lock().unwrap().clone() {
                Some(error) => Some(ClientStatus::Stopped { error: Some(error) }),
                None => Some(client.unwrap_or_else(|| client_status(link.client.status()))),
            },
            None => self.last_client.lock().unwrap().clone(),
        };
        let served = self.served.lock().unwrap().clone();
        StatusReply {
            client,
            server: served.map(|s| server_status(s.server.status())),
        }
    }

    /// A link that ends, stopped or stopping by itself, is gone: its secrets wiped, its client
    /// dropped, and its last status (the engine's refusal first) kept.
    fn end_link(&self, link: &Arc<Link>, error: Option<String>) {
        link.secrets.lock().unwrap().clear();
        let error = link.refused.lock().unwrap().clone().or(error);
        *self.last_client.lock().unwrap() = Some(ClientStatus::Stopped { error });
        let mut current = self.link.lock().unwrap();
        if current.as_ref().is_some_and(|l| Arc::ptr_eq(l, link)) {
            *current = None;
        }
    }

    fn mappings(&self) -> Vec<Mapping> {
        let link = self.link.lock().unwrap().clone();
        link.map(|l| l.client.mappings().into_iter().map(mapping).collect())
            .unwrap_or_default()
    }

    fn vpn(&self) -> VpnReply {
        let link = self.link.lock().unwrap().clone();
        match link {
            Some(l) => crate::vpn::reply(Some(&l.profile), Some(&l.client), l.probe),
            None => crate::vpn::reply(None, None, false),
        }
    }

    fn sessions(&self) -> Vec<Session> {
        let served = self.served.lock().unwrap().clone();
        served
            .map(|s| s.server.sessions().into_iter().map(session).collect())
            .unwrap_or_default()
    }
}

/// Follows a link's status: sends each change, and stops the link at a host key it did not
/// take, sending it as `fingerprint.unpinned` (a probe) or `fingerprint.mismatch`.
async fn watch_link(weak: Weak<Inner>, link: Arc<Link>, mut changes: client::StatusChanges) {
    while let Some(status) = changes.next().await {
        let Some(inner) = weak.upgrade() else { return };
        let key = link.client.host_key();
        let fingerprint = |presented: String| FingerprintEvent {
            profile: link.profile.id.clone(),
            server: link.profile.server.clone(),
            pinned: (!link.profile.fingerprint.is_empty())
                .then(|| link.profile.fingerprint.clone()),
            presented,
        };
        match (&status, key) {
            (client::Status::Retrying { .. } | client::Status::Stopped { .. }, Some(key))
                if !key.accepted && link.refused.lock().unwrap().is_none() =>
            {
                let why = if link.probe {
                    format!(
                        "the server's fingerprint {} is not pinned: confirm it and pin it to connect",
                        key.fingerprint
                    )
                } else {
                    format!(
                        "the server presented fingerprint {}, not the pinned {}: refused",
                        key.fingerprint, link.profile.fingerprint
                    )
                };
                *link.refused.lock().unwrap() = Some(why);
                link.client.close();
                *inner.presented.lock().unwrap() = Some((
                    link.profile.id.clone(),
                    link.profile.server.clone(),
                    key.fingerprint.clone(),
                ));
                let event = fingerprint(key.fingerprint);
                inner.emit(if link.probe {
                    EventKind::FingerprintUnpinned(event)
                } else {
                    EventKind::FingerprintMismatch(event)
                });
            }
            _ => {}
        }
        if let client::Status::Stopped { error } = &status {
            inner.end_link(&link, error.clone());
            inner.emit_status(None);
            return;
        }
        inner.emit_status(Some(client_status(status)));
    }
}

/// Samples the counters every `every` and sends their change as a `traffic` event, and a
/// `mappings` event when the mapping list changed otherwise than in its counters.
async fn sample(weak: Weak<Inner>, every: Duration) {
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut mapping_deltas = Deltas::default();
    let mut session_deltas = Deltas::default();
    let mut last_shape: Vec<Mapping> = Vec::new();
    let mut last_vpn = VpnReply::default();
    loop {
        tick.tick().await;
        let Some(inner) = weak.upgrade() else { return };
        let vpn = inner.vpn();
        if vpn != last_vpn {
            inner.emit(EventKind::Vpn(Box::new(vpn.clone())));
            last_vpn = vpn;
        }
        let mappings = inner.mappings();
        let shape: Vec<Mapping> = mappings.iter().map(without_counters).collect();
        if shape != last_shape {
            inner.emit(EventKind::Mappings(MappingsReply {
                mappings: mappings.clone(),
            }));
            last_shape = shape;
        }
        let sessions = inner.sessions();
        let mappings: Vec<MappingTraffic> = mappings
            .into_iter()
            .map(|m| {
                let key = m.id.clone().unwrap_or_else(|| m.remote.clone());
                let (sent, received) = mapping_deltas.step(key, (m.bytes_sent, m.bytes_received));
                MappingTraffic {
                    id: m.id,
                    remote: m.remote,
                    connections: m.connections,
                    sent,
                    received,
                }
            })
            .collect();
        let sessions: Vec<SessionTraffic> = sessions
            .into_iter()
            .map(|s| {
                let (sent, received) = session_deltas.step(s.id, (s.bytes_sent, s.bytes_received));
                SessionTraffic {
                    id: s.id,
                    connections: s.connections,
                    sent,
                    received,
                }
            })
            .collect();
        mapping_deltas.end_sample();
        session_deltas.end_sample();
        if mappings.is_empty() && sessions.is_empty() {
            continue;
        }
        inner.emit(EventKind::Traffic(Traffic {
            interval_ms: u32::try_from(inner.sample_every.as_millis()).unwrap_or(u32::MAX),
            mappings,
            sessions,
        }));
    }
}

/// Each item's (sent, received) totals at the last sample, to turn the next into deltas.
struct Deltas<K> {
    last: HashMap<K, (u64, u64)>,
    now: HashMap<K, (u64, u64)>,
}

impl<K> Default for Deltas<K> {
    fn default() -> Self {
        Deltas {
            last: HashMap::new(),
            now: HashMap::new(),
        }
    }
}

impl<K: std::hash::Hash + Eq> Deltas<K> {
    /// The change in `key`'s totals since the last sample. A counter that went back (a new
    /// client in its place) counts from zero.
    fn step(&mut self, key: K, totals: (u64, u64)) -> (u64, u64) {
        let (sent, received) = self.last.get(&key).copied().unwrap_or_default();
        let change = |was: u64, is: u64| if is >= was { is - was } else { is };
        self.now.insert(key, totals);
        (change(sent, totals.0), change(received, totals.1))
    }

    /// Ends a sample: the items not seen in it are forgotten.
    fn end_sample(&mut self) {
        self.last = std::mem::take(&mut self.now);
    }
}

fn without_counters(m: &Mapping) -> Mapping {
    Mapping {
        connections: 0,
        bytes_sent: 0,
        bytes_received: 0,
        ..m.clone()
    }
}

fn client_status(status: client::Status) -> ClientStatus {
    match status {
        client::Status::Idle => ClientStatus::Idle,
        client::Status::Connecting => ClientStatus::Connecting,
        client::Status::Connected { latency } => ClientStatus::Connected {
            latency_ms: millis(latency),
        },
        client::Status::Retrying { attempt, next } => ClientStatus::Retrying {
            attempt,
            next_in_ms: millis(next.saturating_duration_since(Instant::now())),
        },
        client::Status::Stopped { error } => ClientStatus::Stopped { error },
        // A status this build does not know yet: shown as still trying.
        _ => ClientStatus::Connecting,
    }
}

fn server_status(status: server::Status) -> ServerStatus {
    match status {
        server::Status::Idle => ServerStatus::Idle,
        server::Status::Listening { addr } => ServerStatus::Listening {
            addr: addr.to_string(),
        },
        server::Status::Stopped { error } => ServerStatus::Stopped { error },
        _ => ServerStatus::Idle,
    }
}

fn mapping(m: client::MappingStats) -> Mapping {
    let (state, error) = match m.state {
        client::MappingState::Active => (MappingState::Active, None),
        client::MappingState::Failed(why) => (MappingState::Failed, Some(why)),
        _ => (MappingState::Failed, None),
    };
    Mapping {
        id: m.id,
        remote: m.remote,
        state,
        error,
        bound: m.bound,
        connections: m.connections,
        bytes_sent: m.bytes_sent,
        bytes_received: m.bytes_received,
    }
}

fn session(s: server::SessionStats) -> Session {
    Session {
        id: s.id,
        user: s.user,
        addr: s.addr,
        since: s
            .since
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        remotes: s.remotes,
        connections: s.connections,
        bytes_sent: s.bytes_sent,
        bytes_received: s.bytes_received,
    }
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}
