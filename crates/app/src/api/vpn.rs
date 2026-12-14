//! The VPN's side of the control API (decision 0010 §6.3, §7, crs-jnep.7).

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::profile::VpnMode;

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

/// The VPN of the link, as `vpn.get` answers and the `vpn` event sends: what was asked, what
/// the server granted, what was left out, and the offers.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
pub struct VpnReply {
    /// The profile whose link this is; `None` with no link.
    pub profile: Option<String>,
    pub state: VpnState,
    /// Why it is refused, failed or unavailable, as the server or the client said.
    pub reason: Option<String>,
    /// The mode the profile asks for.
    pub asked: VpnMode,
    /// The mode in effect, once on.
    pub mode: Option<VpnMode>,
    /// Why packets were asked for and streams are carried: never a silent fallback.
    pub fallback: Option<String>,
    pub address4: Option<String>,
    pub address6: Option<String>,
    pub mtu: Option<u32>,
    /// The routes the server granted.
    pub routes: Vec<String>,
    /// The networks the link left out of what it asked for, and why.
    pub skipped: Vec<SkippedRoute>,
    /// The resolvers granted for every name.
    pub dns: Vec<String>,
    /// The resolvers granted for names under a suffix.
    pub split: Vec<SplitDns>,
    /// The SOCKS proxy into the VPN, on loopback.
    pub socks: Option<String>,
    /// The networks this node offers, and what the server decided on each.
    pub offers: Vec<OfferState>,
}

/// Where the VPN is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
pub enum VpnState {
    /// Not asked for: no link, or a profile whose VPN is off.
    #[default]
    Off,
    /// Asked for, and the link is (re)connecting.
    Connecting,
    /// Granted on the current connection.
    On,
    /// Every route asked for is excluded or this node's own: nothing is asked.
    NothingToRoute,
    /// The server does not serve a VPN (Go chisel, or chisel-rs without `--vpn`).
    Unavailable,
    /// The server refused it, for `reason`.
    Refused,
    /// Setting it up failed, for `reason`.
    Failed,
}

/// Resolvers for the names at or under a suffix (decision 0013 §15.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct SplitDns {
    pub domain: String,
    pub resolvers: Vec<String>,
}

/// One network this node offers, and the server's decision on it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct OfferState {
    /// The offer as the profile writes it.
    pub offer: String,
    /// The network the server and every other node see.
    pub network: String,
    /// For a translated offer, the real range on this node's side (decision 0013 §17).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub real: Option<String>,
    pub state: OfferDecision,
    /// For a refusal: the server's code (`not-authorised`, `overlap`, `invalid`) and reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub reason: Option<String>,
}

/// What the server decided on an offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
pub enum OfferDecision {
    /// Not decided yet: the link is (re)connecting.
    Pending,
    Accepted,
    Refused,
}
