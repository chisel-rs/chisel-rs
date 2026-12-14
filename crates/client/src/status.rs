//! The client's status (decision 0010 §4, slice G0): what it is doing now, and a stream of
//! its changes, for a GUI or any embedder that shows a link's state.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chisel_core::latest::{Follower, Latest};

/// What a client is doing, from [`Client::status`](crate::Client::status).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Status {
    /// Not started.
    Idle,
    /// Connecting to the server, or waiting for the hop of a chain it connects through.
    Connecting,
    /// Connected: the tunnel is up.
    Connected {
        /// From the SSH connection to the server's answer to the config: what Go's
        /// `Connected (Latency …)` line reports.
        latency: Duration,
    },
    /// The connection failed or ended; another attempt follows.
    Retrying {
        /// The retries since the last stable connection, from 1 (Go's `Attempt: n/max`).
        attempt: u32,
        /// When the next attempt starts.
        next: Instant,
    },
    /// Stopped for good: this is the last status.
    Stopped {
        /// The text of the error [`Client::wait`](crate::Client::wait) returns; `None` after
        /// [`Client::close`](crate::Client::close).
        error: Option<String>,
    },
}

/// A client's status changes, from
/// [`Client::status_changes`](crate::Client::status_changes).
#[derive(Debug)]
pub struct StatusChanges {
    status: Follower<Status>,
}

impl StatusChanges {
    /// The next status: the one at subscription first, then each change. A reader that
    /// falls behind skips to the latest. `None` once the client is dropped.
    pub async fn next(&mut self) -> Option<Status> {
        self.status.next().await
    }
}

/// The host key a server presented, from [`Client::host_key`](crate::Client::host_key): so an
/// embedder that pins fingerprints can tell a refused key from any other failure, and show a
/// first key for the user to confirm.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HostKey {
    /// Its SHA256 fingerprint, in the form [`Config::fingerprint`](crate::Config::fingerprint)
    /// takes.
    pub fingerprint: String,
    /// Whether the client took it: it matched the pinned fingerprint, or none is pinned.
    pub accepted: bool,
}

/// Where the handshake records the last host key the server presented.
pub(crate) type HostKeySlot = Arc<Mutex<Option<HostKey>>>;

/// Where a client publishes its status.
pub(crate) type Publisher = Latest<Status>;

/// A client's status before it starts.
pub(crate) fn idle() -> Publisher {
    Latest::new(Status::Idle)
}

/// Changes from now on, starting with the status now.
pub(crate) fn changes(publisher: &Publisher) -> StatusChanges {
    StatusChanges {
        status: publisher.follow(),
    }
}
