//! The VPN's side of the control API (decision 0010 §6.3, §7, crs-jnep.7).

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// A network the link does not route, and why: a route the user asked for, or one the server
/// may grant, overlaps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct SkippedRoute {
    /// The network left out.
    pub network: String,
    /// The route it overlaps: one of the include list, or `0.0.0.0/0` or `::/0` for everything.
    pub overlaps: String,
    pub reason: SkipReason,
}

/// Why a network is not routed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum SkipReason {
    /// The user's exclude list holds it.
    Excluded,
    /// This node offers it (either range of a translated offer): it is the node's own network,
    /// so routing it into the VPN would take it away from the node.
    OwnNetwork { offer: String },
}
