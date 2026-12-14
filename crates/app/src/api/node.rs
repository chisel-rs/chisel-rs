//! The engine's side of the control API: status, mappings, sessions and their counters, in the
//! terms of the embedding API's `Client` and `Server` (decision 0010 §4, slice G0, B-514).

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// The engine's status, per role: `null` for a role it does not run (decision 0017: a node may
/// dial, accept, or both).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct StatusReply {
    pub client: Option<ClientStatus>,
    pub server: Option<ServerStatus>,
}

/// A client's status, as `chisel_rs::client::Status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum ClientStatus {
    /// Made, not started.
    Idle,
    /// Dialling the server, the first time.
    Connecting,
    /// Connected; the last keepalive's round trip.
    Connected { latency_ms: u64 },
    /// The connection failed, and this attempt starts in `next_in_ms`.
    Retrying { attempt: u32, next_in_ms: u64 },
    /// Stopped for good: asked to, or with this error.
    Stopped { error: Option<String> },
}

/// A server's status, as `chisel_rs::server::Status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum ServerStatus {
    /// Made, not started.
    Idle,
    /// Accepting on this address.
    Listening { addr: String },
    /// Stopped for good: asked to, or with this error.
    Stopped { error: Option<String> },
}

/// A client's mappings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct MappingsReply {
    pub mappings: Vec<Mapping>,
}

/// A mapping, as `chisel_rs::client::MappingStats`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct Mapping {
    /// The dynamic mapping's id; `null` for a remote given at start.
    pub id: Option<String>,
    /// The remote, as given.
    pub remote: String,
    pub state: MappingState,
    /// Why it failed, when it did.
    pub error: Option<String>,
    /// Where a reverse mapping's server listener is bound.
    pub bound: Option<String>,
    /// TCP connections open now.
    pub connections: u64,
    /// Bytes its connections sent into the tunnel.
    pub bytes_sent: u64,
    /// Bytes its connections received from the tunnel.
    pub bytes_received: u64,
}

/// Whether the server holds a mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
pub enum MappingState {
    Active,
    /// Not held; retried on the next reconnect.
    Failed,
}

/// A server's sessions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct SessionsReply {
    pub sessions: Vec<Session>,
}

/// A session, as `chisel_rs::server::SessionStats`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct Session {
    /// The session's number, as the log's `session#N`.
    pub id: u64,
    /// The user it signed in as; `null` when the server has no users.
    pub user: Option<String>,
    /// The client's address.
    pub addr: String,
    /// When its config was accepted.
    pub since: u64,
    /// The remotes it asked for.
    pub remotes: Vec<String>,
    /// TCP connections it tunnels now.
    pub connections: u64,
    /// Bytes sent into the tunnel, towards the client.
    pub bytes_sent: u64,
    /// Bytes received from the client.
    pub bytes_received: u64,
}

/// The counters' change over the last `interval_ms` (decision 0010 §4: sampled, sent as deltas).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct Traffic {
    pub interval_ms: u32,
    pub mappings: Vec<MappingTraffic>,
    pub sessions: Vec<SessionTraffic>,
}

/// One mapping's counters over the interval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct MappingTraffic {
    /// The mapping, by its id, or by its remote when it has none.
    pub id: Option<String>,
    pub remote: String,
    /// Connections open now (a level, not a delta).
    pub connections: u64,
    /// Bytes sent and received in the interval.
    pub sent: u64,
    pub received: u64,
}

/// One session's counters over the interval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct SessionTraffic {
    pub id: u64,
    /// Connections open now (a level, not a delta).
    pub connections: u64,
    /// Bytes sent and received in the interval.
    pub sent: u64,
    pub received: u64,
}

/// A server's host key, as a profile's link met it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct FingerprintEvent {
    /// The profile's id.
    pub profile: String,
    /// Its server.
    pub server: String,
    /// The fingerprint the profile pins; `null` when it pins none.
    pub pinned: Option<String>,
    /// The SHA256 fingerprint of the key the server presented.
    pub presented: String,
}
