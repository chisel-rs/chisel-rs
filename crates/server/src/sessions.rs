//! The server's sessions as the embedding API lists them (decision 0010 §4, slice G0): who is
//! connected, from where, with which remotes, and what their tunnelled connections carry.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::SystemTime;

use chisel_tunnel::stats::Traffic;
use tokio::sync::watch;

/// A configured session, from [`Server::sessions`](crate::Server::sessions).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SessionStats {
    /// The session's number, as Go's `session#N` log lines show it.
    pub id: u64,
    /// The user it signed in as; `None` when the server has no users.
    pub user: Option<String>,
    /// The client's address.
    pub addr: String,
    /// When its config was accepted.
    pub since: SystemTime,
    /// The remotes it asked for, as Go's `Open` line shows them.
    pub remotes: Vec<String>,
    /// TCP connections it tunnels now: forward and reverse remotes, dynamic mappings and VPN
    /// flows. UDP flows and the QUIC path are not counted yet.
    pub connections: u64,
    /// Bytes of those connections sent into the tunnel, towards the client.
    pub bytes_sent: u64,
    /// Bytes of those connections received from the client.
    pub bytes_received: u64,
}

/// A server's session list as it changes, from
/// [`Server::session_changes`](crate::Server::session_changes).
#[derive(Debug)]
pub struct SessionChanges {
    rx: watch::Receiver<()>,
    registry: Weak<Registry>,
}

impl SessionChanges {
    /// The sessions: the list at subscription first, then the list after each session that
    /// comes or goes. A reader that falls behind gets the latest list. `None` once the server
    /// is dropped.
    pub async fn next(&mut self) -> Option<Vec<SessionStats>> {
        self.rx.changed().await.ok()?;
        self.rx.borrow_and_update();
        Some(self.registry.upgrade()?.list())
    }
}

/// What the registry keeps of a session.
#[derive(Debug)]
pub(crate) struct Entry {
    pub id: u64,
    pub user: Option<String>,
    pub addr: String,
    pub since: SystemTime,
    pub remotes: Vec<String>,
    pub traffic: Arc<Traffic>,
}

/// The configured sessions of one server.
#[derive(Debug)]
pub(crate) struct Registry {
    sessions: Mutex<BTreeMap<u64, Entry>>,
    changed: watch::Sender<()>,
}

impl Default for Registry {
    fn default() -> Self {
        Registry {
            sessions: Mutex::default(),
            changed: watch::Sender::new(()),
        }
    }
}

impl Registry {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<u64, Entry>> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// List `entry` until the returned registration drops.
    pub fn register(self: &Arc<Self>, entry: Entry) -> Registered {
        let id = entry.id;
        self.lock().insert(id, entry);
        self.changed.send_replace(());
        Registered {
            registry: self.clone(),
            id,
        }
    }

    /// Every session, by number, with its counters read now.
    pub fn list(&self) -> Vec<SessionStats> {
        let sessions = self.lock();
        let stats = sessions.values().map(|e| SessionStats {
            id: e.id,
            user: e.user.clone(),
            addr: e.addr.clone(),
            since: e.since,
            remotes: e.remotes.clone(),
            connections: e.traffic.open(),
            bytes_sent: e.traffic.sent(),
            bytes_received: e.traffic.received(),
        });
        stats.collect()
    }

    /// Changes from now on, starting with the list now.
    pub fn subscribe(self: &Arc<Self>) -> SessionChanges {
        let mut rx = self.changed.subscribe();
        rx.mark_changed();
        SessionChanges {
            rx,
            registry: Arc::downgrade(self),
        }
    }
}

/// A listed session; it leaves the list when this drops.
#[derive(Debug)]
pub(crate) struct Registered {
    registry: Arc<Registry>,
    id: u64,
}

impl Drop for Registered {
    fn drop(&mut self) {
        self.registry.lock().remove(&self.id);
        self.registry.changed.send_replace(());
    }
}
