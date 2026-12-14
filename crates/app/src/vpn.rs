//! The VPN's route plan (decision 0010 §6.3, §7): what a link asks the server for, and which
//! networks it leaves out and why. A route is never asked for over the user's own network:
//! the exclude list, and every network this node offers (both ranges of a translated offer,
//! 0013 §17), are cut out of the include list, or out of everything when it is empty. The
//! server grants each asked route narrowed to its policy (0007 §3), so nothing it grants can
//! cover a network left out here.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use chisel_rs::client;
use chisel_rs::client::vpn::{L3Mode, Offer, OfferError, OfferStatus, Route, VpnError};

use crate::api::{
    OfferDecision, OfferState, SkipReason, SkippedRoute, SplitDns, VpnReply, VpnState,
};
use crate::profile::{Profile, ProfileError, Vpn, VpnMode};

/// The most routes a plan asks for: cutting a network out of a wide one splits it, one
/// prefix per bit between them.
pub const MAX_ASKED: usize = 1024;

/// What a link asks for, and what it leaves out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Ask for every route the server's policy allows: nothing is left out.
    pub everything: bool,
    /// The routes to ask for, when not `everything`; empty asks for nothing at all.
    pub ask: Vec<Route>,
    /// The networks left out, by network.
    pub skipped: Vec<SkippedRoute>,
}

/// The plan for `vpn`'s settings, which must have passed the profile's checks.
pub fn plan(vpn: &Vpn) -> Result<Plan, ProfileError> {
    let bad = |why: String| ProfileError::Invalid(why);
    let include = nets(&vpn.include)?;
    let mut left_out: Vec<(Net, SkipReason)> = nets(&vpn.exclude)?
        .into_iter()
        .map(|net| (net, SkipReason::Excluded))
        .collect();
    for o in &vpn.offers {
        let offer: chisel_core::offers::Offer = o
            .parse()
            .map_err(|e| bad(format!("VPN offer {o:?}: {e}")))?;
        for net in [offer.net, offer.real_net()] {
            let net = Net::parse(&net.to_string()).expect("an offer's range is a network");
            let own = SkipReason::OwnNetwork { offer: o.clone() };
            if !left_out
                .iter()
                .any(|(have, why)| *have == net && *why == own)
            {
                left_out.push((net, own));
            }
        }
    }
    if left_out.is_empty() {
        return Ok(Plan {
            everything: include.is_empty(),
            ask: include.iter().map(Net::route).collect(),
            skipped: Vec::new(),
        });
    }
    let wanted = if include.is_empty() {
        vec![Net::everything(false), Net::everything(true)]
    } else {
        include
    };
    let mut ask = Vec::new();
    for want in &wanted {
        let mut pieces = vec![*want];
        for (out, _) in &left_out {
            pieces = pieces.iter().flat_map(|p| p.without(out)).collect();
            if ask.len() + pieces.len() > MAX_ASKED {
                return Err(bad(format!(
                    "the VPN would ask for more than {MAX_ASKED} routes once the excluded and \
                     offered networks are cut out: narrow the include list"
                )));
            }
        }
        ask.extend(pieces);
    }
    let mut skipped: Vec<(Net, SkippedRoute)> = Vec::new();
    for (out, reason) in &left_out {
        for want in wanted.iter().filter(|w| w.overlaps(out)) {
            let network = if out.len >= want.len { *out } else { *want };
            skipped.push((
                network,
                SkippedRoute {
                    network: network.to_string(),
                    overlaps: want.to_string(),
                    reason: reason.clone(),
                },
            ));
        }
    }
    skipped.sort_by(|a, b| (a.0, &a.1.overlaps).cmp(&(b.0, &b.1.overlaps)));
    skipped.dedup_by(|a, b| a.1 == b.1);
    Ok(Plan {
        everything: false,
        ask: ask.iter().map(Net::route).collect(),
        skipped: skipped.into_iter().map(|(_, s)| s).collect(),
    })
}

/// Each route of `list` as a network, or a refusal naming the first that is not one.
fn nets(list: &[String]) -> Result<Vec<Net>, ProfileError> {
    list.iter()
        .map(|r| Net::parse(r).ok_or_else(|| ProfileError::Invalid(format!("VPN route {r:?}"))))
        .collect()
}

/// A network as bits: its family, its first address and its prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Net {
    v6: bool,
    bits: u128,
    len: u8,
}

impl Net {
    fn parse(text: &str) -> Option<Net> {
        let route: Route = text.parse().ok()?;
        let (v6, bits) = match route.addr() {
            IpAddr::V4(a) => (false, u128::from(u32::from(a))),
            IpAddr::V6(a) => (true, u128::from(a)),
        };
        Some(Net {
            v6,
            bits,
            len: route.prefix_len(),
        })
    }

    fn everything(v6: bool) -> Net {
        Net {
            v6,
            bits: 0,
            len: 0,
        }
    }

    fn width(&self) -> u8 {
        if self.v6 { 128 } else { 32 }
    }

    /// Whether `other` lies inside this network.
    fn covers(&self, other: &Net) -> bool {
        self.v6 == other.v6
            && self.len <= other.len
            && (self.len == 0 || (self.bits ^ other.bits) >> (self.width() - self.len) == 0)
    }

    fn overlaps(&self, other: &Net) -> bool {
        self.covers(other) || other.covers(self)
    }

    /// This network with `out` cut out: itself, nothing, or one prefix per bit between them.
    fn without(&self, out: &Net) -> Vec<Net> {
        if !self.overlaps(out) {
            return vec![*self];
        }
        if out.covers(self) {
            return Vec::new();
        }
        let half = self.len + 1;
        let bit = 1u128 << (self.width() - half);
        let low = Net { len: half, ..*self };
        let high = Net {
            bits: self.bits | bit,
            len: half,
            ..*self
        };
        let (near, far) = if low.covers(out) {
            (low, high)
        } else {
            (high, low)
        };
        let mut rest = vec![far];
        rest.extend(near.without(out));
        rest
    }

    fn route(&self) -> Route {
        self.to_string()
            .parse()
            .expect("a network's text is a route")
    }
}

impl std::fmt::Display for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let addr = if self.v6 {
            IpAddr::V6(Ipv6Addr::from(self.bits))
        } else {
            IpAddr::V4(Ipv4Addr::from(self.bits as u32))
        };
        write!(f, "{addr}/{}", self.len)
    }
}

/// Why streams are carried when packets were asked for: the in-process engine has no packet
/// device (decision 0010 §4, engine hosts), so the library's `auto` falls back.
pub const FALLBACK: &str = "packets need a packet device, and this engine runs the VPN in \
    userspace: it carries streams (the system VPN comes with the daemon)";

/// The VPN of a link of `profile` (none: no link) run by `client`, which a `probe` link only
/// uses to learn the server's key.
pub(crate) fn reply(
    profile: Option<&Profile>,
    client: Option<&client::Client>,
    probe: bool,
) -> VpnReply {
    let Some(profile) = profile else {
        return VpnReply::default();
    };
    let off = VpnReply {
        profile: Some(profile.id.clone()),
        asked: profile.vpn.as_ref().map(|v| v.mode).unwrap_or_default(),
        ..VpnReply::default()
    };
    let Some(settings) = profile.vpn.as_ref().filter(|v| v.on && !probe) else {
        return off;
    };
    let mut reply = VpnReply {
        socks: settings.socks.clone(),
        offers: settings
            .offers
            .iter()
            .map(|o| offer_state(o, None))
            .collect(),
        ..off
    };
    let plan = match plan(settings) {
        Ok(plan) => plan,
        Err(e) => {
            reply.state = VpnState::Failed;
            reply.reason = Some(e.to_string());
            return reply;
        }
    };
    reply.skipped = plan.skipped;
    if !plan.everything && plan.ask.is_empty() {
        reply.state = VpnState::NothingToRoute;
        return reply;
    }
    let Some(client) = client else {
        reply.state = VpnState::Connecting;
        return reply;
    };
    match client.vpn() {
        None => reply.state = VpnState::Connecting,
        Some(Ok(setup)) => {
            reply.state = VpnState::On;
            let mode = if setup.mode == L3Mode::L3 {
                VpnMode::Packets
            } else {
                VpnMode::Streams
            };
            reply.mode = Some(mode);
            if settings.mode == VpnMode::Packets && mode == VpnMode::Streams {
                reply.fallback = Some(FALLBACK.into());
            }
            reply.address4 = setup.address4.map(|a| a.to_string());
            reply.address6 = setup.address6.map(|a| a.to_string());
            reply.mtu = u32::try_from(setup.mtu).ok();
            reply.routes = setup.routes.iter().map(ToString::to_string).collect();
            reply.dns = setup.dns.iter().map(ToString::to_string).collect();
            reply.split = setup
                .split
                .iter()
                .map(|(domain, resolvers)| SplitDns {
                    domain: domain.clone(),
                    resolvers: resolvers.iter().map(ToString::to_string).collect(),
                })
                .collect();
        }
        Some(Err(e)) => {
            reply.state = match e {
                VpnError::NotNegotiated => VpnState::Unavailable,
                VpnError::Refused(_) => VpnState::Refused,
                _ => VpnState::Failed,
            };
            reply.reason = Some(e.to_string());
        }
    }
    let decided = client.offers();
    reply.offers = settings
        .offers
        .iter()
        .map(|o| offer_state(o, decided.as_ref()))
        .collect();
    reply
}

/// The offer `written` in a profile, with what the server `decided` on the connection's offers.
fn offer_state(written: &str, decided: Option<&Result<OfferStatus, OfferError>>) -> OfferState {
    let parsed: Option<chisel_core::offers::Offer> = written.parse().ok();
    let mut state = OfferState {
        offer: written.into(),
        network: parsed
            .as_ref()
            .map_or_else(|| written.into(), |o| o.net.to_string()),
        real: parsed
            .as_ref()
            .filter(|o| o.is_translated())
            .map(|o| o.real_net().to_string()),
        state: OfferDecision::Pending,
        code: None,
        reason: None,
    };
    let offer: Option<Offer> = written.parse().ok();
    match (decided, offer) {
        (Some(Ok(status)), Some(offer)) => {
            if status.accepted.contains(&offer) {
                state.state = OfferDecision::Accepted;
            } else if let Some(refused) = status.refused.iter().find(|r| r.offer == offer) {
                state.state = OfferDecision::Refused;
                state.code = Some(refused.code.clone());
                state.reason = Some(refused.reason.clone());
            }
        }
        (Some(Err(e)), _) => {
            state.state = OfferDecision::Refused;
            state.reason = Some(e.to_string());
        }
        _ => {}
    }
    state
}
