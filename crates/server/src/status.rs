//! The server's status (decision 0010 §4, slice G0, by symmetry with the client's, 0017): what
//! it is doing now, and a stream of its changes.

use std::net::SocketAddr;

use tokio::sync::watch;

/// What a server is doing, from [`Server::status`](crate::Server::status).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Status {
    /// Not started.
    Idle,
    /// Listening for clients.
    Listening {
        /// Where it listens, as [`Server::local_addr`](crate::Server::local_addr) says.
        addr: SocketAddr,
    },
    /// Stopped for good: this is the last status. Sessions may outlive it, as in Go.
    Stopped {
        /// The text of the error [`Server::start`](crate::Server::start) or
        /// [`Server::wait`](crate::Server::wait) returned; `None` after a shutdown or close.
        error: Option<String>,
    },
}

/// A server's status changes, from
/// [`Server::status_changes`](crate::Server::status_changes).
#[derive(Debug)]
pub struct StatusChanges {
    rx: watch::Receiver<Status>,
}

impl StatusChanges {
    /// The next status: the one at subscription first, then each change. A reader that
    /// falls behind skips to the latest. `None` once the server is dropped.
    pub async fn next(&mut self) -> Option<Status> {
        self.rx.changed().await.ok()?;
        Some(self.rx.borrow_and_update().clone())
    }
}

/// Where a server publishes its status.
#[derive(Debug)]
pub(crate) struct Publisher(watch::Sender<Status>);

impl Default for Publisher {
    fn default() -> Self {
        Publisher(watch::Sender::new(Status::Idle))
    }
}

impl Publisher {
    /// The status now.
    pub fn now(&self) -> Status {
        self.0.borrow().clone()
    }

    /// Changes from now on, starting with the status now.
    pub fn subscribe(&self) -> StatusChanges {
        let mut rx = self.0.subscribe();
        rx.mark_changed();
        StatusChanges { rx }
    }

    /// Publish `status`, unless it is the status already.
    pub fn set(&self, status: Status) {
        self.0.send_if_modified(|now| {
            let changed = *now != status;
            if changed {
                *now = status;
            }
            changed
        });
    }
}
