//! The VPN's route plan (decision 0010 §6.3, §7): what a link asks the server for, and which
//! networks it leaves out and why. A route is never asked for over the user's own network:
//! the exclude list, and every network this node offers (both ranges of a translated offer,
//! 0013 §17), are cut out of the include list, or out of everything when it is empty. The
//! server grants each asked route narrowed to its policy (0007 §3), so nothing it grants can
//! cover a network left out here.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use chisel_rs::client::vpn::Route;

use crate::api::{SkipReason, SkippedRoute};
use crate::profile::{ProfileError, Vpn};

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
