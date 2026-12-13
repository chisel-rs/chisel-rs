//! The server's status (decision 0010 §4, slice G0, by symmetry with the client's, 0017): what
//! it is doing now, and a stream of its changes.

use std::net::SocketAddr;

use chisel_core::latest::{Follower, Latest};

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
    status: Follower<Status>,
}

impl StatusChanges {
    /// The next status: the one at subscription first, then each change. A reader that
    /// falls behind skips to the latest. `None` once the server is dropped.
    pub async fn next(&mut self) -> Option<Status> {
        self.status.next().await
    }
}

/// Where a server publishes its status.
pub(crate) type Publisher = Latest<Status>;

/// A server's status before it starts.
pub(crate) fn idle() -> Publisher {
    Latest::new(Status::Idle)
}

/// Changes from now on, starting with the status now.
pub(crate) fn changes(publisher: &Publisher) -> StatusChanges {
    StatusChanges {
        status: publisher.follow(),
    }
}
