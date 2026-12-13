//! The fleet's side of the control API: what the MVP's browser shows and does (decision 0023
//! §6.3, §6.4, §12.1). Nodes and their status reports (0021 §5), releases and their approvals,
//! the rollout by wave; pause, resume and a halt request. Nothing here signs: signing stays in an
//! operator's CLI (0010 §15.3).

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// The fleets the caller may see.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct FleetsReply {
    pub fleets: Vec<Fleet>,
}

/// A fleet, as the control plane keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct Fleet {
    pub id: String,
    pub name: String,
    pub created: u64,
}

/// A fleet's nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct NodesReply {
    pub nodes: Vec<Node>,
}

/// One node, and its reports over the retention period, newest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct NodeReply {
    pub node: Node,
    pub history: Vec<NodeReport>,
}

/// A node record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct Node {
    /// The node key's fingerprint, `SHA256:…`.
    pub node: String,
    pub name: String,
    pub first_seen: u64,
    /// `null` until it first reports.
    pub last_seen: Option<u64>,
    /// Its latest status report.
    pub report: Option<NodeReport>,
}

/// A status report (0021 §5): metadata about what the node runs, never its config.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct NodeReport {
    /// When it was received.
    pub at: u64,
    /// The release and leaf it runs; `null` before its first release.
    pub release: Option<u64>,
    pub leaf: Option<String>,
    /// Its generation in force (0015 §8).
    pub generation: u64,
    /// Its config in force is not its release's view.
    pub drifted: bool,
    /// It has seen no valid header for longer than its `stale_after`.
    pub stale: bool,
    pub last_apply: Option<LastApply>,
}

/// How the node's last apply went.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct LastApply {
    pub release: u64,
    pub outcome: ApplyOutcome,
    /// The node's refusal code (0015 §4), and its text.
    pub code: Option<String>,
    pub text: Option<String>,
    pub at: u64,
}

/// What an apply came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
pub enum ApplyOutcome {
    Applied,
    Confirmed,
    Refused,
    RolledBack,
}

/// A fleet's releases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ReleasesReply {
    pub releases: Vec<Release>,
}

/// A release, or a candidate for one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct Release {
    pub release: u64,
    pub state: ReleaseState,
    /// The operator who proposed it.
    pub proposer: String,
    pub note: Option<String>,
    pub proposed: u64,
    pub nodes_changed: u64,
    /// The approvals each changed group needs, and who has signed.
    pub approvals: Vec<Approval>,
    /// A halt, requested or signed.
    pub halt: Option<Halt>,
}

/// Where a release is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
pub enum ReleaseState {
    /// Proposed, waiting for its approvals.
    Candidate,
    /// In the store, rolling out.
    Published,
    /// Withheld from nodes that have not fetched it.
    Paused,
    /// A signed halt is in force.
    Halted,
}

/// One group's approvals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct Approval {
    pub group: String,
    pub needed: u32,
    /// The fingerprints of the keys that have signed.
    pub signers: Vec<String>,
}

/// A halt: requested from a browser, then signed from a CLI (0023 §6.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct Halt {
    pub action: HaltAction,
    /// The operator who requested it; `null` for a halt signed with no request.
    pub requested_by: Option<String>,
    pub at: u64,
    /// A signer has completed it.
    pub signed: bool,
}

/// A halt's action (0021 §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
pub enum HaltAction {
    /// Nodes that have not applied the release never do.
    Stop,
    /// And nodes that have return to the generation before it.
    Revert,
}

/// One release, with the service's compile of what it changes, and its risk (0023 §6.1 item 2:
/// the authoritative diff is each approver's CLI's own).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ReleaseReply {
    pub release: Release,
    pub changes: Vec<GroupChange>,
    pub risk: Risk,
}

/// The nodes a release changes in one group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct GroupChange {
    pub group: String,
    pub nodes: u64,
}

/// The MVP's risk panel (0023 §6.1 item 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct Risk {
    pub nodes_changed: u64,
    /// The release tool's `--max-changed`, when set.
    pub max_changed: Option<u64>,
    /// Changed nodes unreachable or stale now.
    pub unreachable: u64,
    pub stale: u64,
    pub access_widened: bool,
    pub lockout_risk: bool,
}

/// A release's rollout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct RolloutReply {
    pub rollout: Rollout,
}

/// A release's rollout, by wave (0023 §6.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct Rollout {
    pub release: u64,
    /// Who holds a node to its wave.
    pub enforced_by: WaveEnforcement,
    /// A node that cannot fetch the release before this does not apply it.
    pub not_after: Option<u64>,
    pub paused: bool,
    pub waves: Vec<Wave>,
    /// Each node that needs a look, singly.
    pub exceptions: Vec<Exception>,
}

/// Who holds a node to its wave.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
pub enum WaveEnforcement {
    /// The node, from its signed leaf (0021 §6).
    Nodes,
    /// The service, by what it publishes: weaker, and shown as such (0023 §6.4).
    Service,
}

/// One wave.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct Wave {
    pub wave: u32,
    pub not_before: Option<u64>,
    pub counts: RolloutCounts,
}

/// A wave's nodes, by state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct RolloutCounts {
    pub pending: u64,
    pub fetched: u64,
    pub applied: u64,
    pub confirmed: u64,
    pub refused: u64,
    pub rolled_back: u64,
    pub stale: u64,
    pub unreachable: u64,
}

/// A node that needs a look.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct Exception {
    pub node: String,
    pub name: String,
    pub wave: u32,
    pub state: NodeState,
    /// The node's refusal code (0015 §4), and its text.
    pub code: Option<String>,
    pub text: Option<String>,
    pub since: u64,
}

/// Where a node is in a rollout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
pub enum NodeState {
    Pending,
    Fetched,
    Applied,
    Confirmed,
    Refused,
    RolledBack,
    Stale,
    Unreachable,
}

/// A halt request's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct HaltReply {
    pub halt: Halt,
}

/// A node of a watched fleet reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct NodeEvent {
    pub fleet: String,
    pub node: String,
    pub report: NodeReport,
}

/// A rollout of a watched fleet moved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct RolloutEvent {
    pub fleet: String,
    pub rollout: Rollout,
}

/// A release of a watched fleet changed state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ReleaseEvent {
    pub fleet: String,
    pub release: Release,
}
