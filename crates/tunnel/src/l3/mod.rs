//! The L3 packet engine (decision 0019 §6): what a node checks on every IP packet a peer sends
//! it, and on every packet bound for the peer from the kernel, before the packet reaches a TUN or
//! another lane. Nothing the sender says about itself is trusted.
//!
//! Pure code: no I/O, no clock of its own (the caller passes `now`), bounded work per packet.
//! The server and client wire it into their lanes. In order, for a packet **from** the
//! peer ([`Engine::from_peer`]):
//!
//! 1. [`header::parse`]: the header validator (IPv4/IPv6, no options, no fragments, no routing
//!    headers, lengths that agree);
//! 2. [`Sources`]: the anti-spoofing check on the source address;
//! 3. [`Protocols`]: the protocol filter, TCP, UDP, ICMP and ICMPv6 by default.
//!
//! and for a packet **toward** the peer from the kernel ([`Engine::to_peer`]): the same header and
//! protocol checks, then the stateful rule: only a reply to a flow the peer started
//! ([`FlowTable`]), or what an `inbound` rule permits. Every drop is counted, by reason
//! ([`Counters`]); a malformed packet is never a protocol error and never closes the lane.

pub mod flows;
pub mod header;
pub mod icmp;
pub mod local;
pub mod policy;

pub use flows::{FlowTable, Limits};
pub use header::{DropReason, Parsed, Protocols, Sources, parse};
pub use icmp::{ErrorLimit, Narrowing, send_or_answer, too_big};
pub use policy::{Bucket, DropLog, Policy, Rate, SessionLimits};

/// The smallest MTU an L3 session runs with: IPv6's minimum (decision 0019 §2). A path whose
/// datagrams cannot carry it gets no L3 session.
pub const MIN_MTU: usize = 1280;

use std::time::Instant;

/// What the engine has accepted and dropped, per reason.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Counters {
    dropped: [u64; DropReason::ALL.len()],
    /// Packets from the peer that passed.
    pub from_peer: u64,
    /// Packets toward the peer that passed.
    pub to_peer: u64,
}

impl Counters {
    /// How many packets were dropped for `reason`.
    pub fn dropped(&self, reason: DropReason) -> u64 {
        self.dropped[reason.index()]
    }

    /// How many packets were dropped in all.
    pub fn dropped_total(&self) -> u64 {
        self.dropped.iter().sum()
    }
}

/// One session's packet checks.
#[derive(Debug)]
pub struct Engine {
    sources: Sources,
    protocols: Protocols,
    /// The flows the peer started.
    flows: FlowTable,
    /// The flows the network started toward the peer by an `inbound` rule (§6.5).
    inbound: FlowTable,
    /// The session's rate, from the peer and toward it (§6.6).
    rate: Option<[Bucket; 2]>,
    counters: Counters,
}

/// The rate bucket of each direction.
const FROM_PEER: usize = 0;
const TO_PEER: usize = 1;

impl Engine {
    /// An engine for a session whose peer may send from `sources` and carry `protocols`.
    pub fn new(sources: Sources, protocols: Protocols, limits: Limits) -> Engine {
        Engine {
            sources,
            protocols,
            flows: FlowTable::new(limits),
            inbound: FlowTable::new(limits),
            rate: None,
            counters: Counters::default(),
        }
    }

    /// Checks 1 to 3, uncounted.
    fn checks_from_peer(&self, packet: &[u8]) -> Result<Parsed, DropReason> {
        let parsed = parse(packet)?;
        if !self.sources.allows(parsed.src) {
            return Err(DropReason::Spoofed);
        }
        self.protocols.check(&parsed)?;
        Ok(parsed)
    }

    /// The header and protocol checks of a packet toward the peer, uncounted.
    fn checks_to_peer(&self, packet: &[u8]) -> Result<Parsed, DropReason> {
        let parsed = parse(packet)?;
        self.protocols.check(&parsed)?;
        Ok(parsed)
    }

    /// The protocols and rate the policy says changed since the last packet (a reload).
    fn take_limits(&mut self, policy: &mut impl Policy, now: Instant) {
        if let Some(limits) = policy.limits() {
            self.protocols = limits.protocols;
            self.set_rate(limits.rate, now);
        }
    }

    /// Check 6: whether a packet of `len` bytes is within the rate of direction `way`.
    fn within_rate(&mut self, way: usize, len: usize, now: Instant) -> Result<(), DropReason> {
        match self
            .rate
            .as_mut()
            .map(|buckets| buckets[way].take(len, now))
        {
            Some(false) => Err(DropReason::RateLimited),
            _ => Ok(()),
        }
    }

    /// Checks 1 to 3 of §6 on a packet from the peer. A pass does not record the flow: the caller
    /// does that with [`Engine::record_outbound`] once the checks it owns (the `allow` list) pass too.
    pub fn from_peer(&mut self, packet: &[u8]) -> Result<Parsed, DropReason> {
        let checked = self.checks_from_peer(packet);
        self.count(checked, |c| &mut c.from_peer)
    }

    /// Records the flow a packet from the peer opens or continues.
    pub fn record_outbound(&mut self, packet: &Parsed, now: Instant) {
        self.flows.outbound(packet, now);
    }

    /// Check 5 of §6 on a packet toward the peer from the kernel: valid, a protocol the session
    /// carries, and a reply to a recorded flow (or an ICMP error related to one), or a new flow
    /// that `reach` permits.
    pub fn to_peer(
        &mut self,
        packet: &[u8],
        now: Instant,
        reach: impl FnOnce(&Parsed) -> bool,
    ) -> Result<Parsed, DropReason> {
        let checked = self.checks_to_peer(packet).and_then(|parsed| {
            if self.flows.inbound(&parsed, now) || reach(&parsed) {
                Ok(parsed)
            } else {
                Err(DropReason::Unsolicited)
            }
        });
        self.count(checked, |c| &mut c.to_peer)
    }

    /// Counts the outcome: a pass in `passed`, a drop under its reason.
    fn count(
        &mut self,
        outcome: Result<Parsed, DropReason>,
        passed: impl FnOnce(&mut Counters) -> &mut u64,
    ) -> Result<Parsed, DropReason> {
        match &outcome {
            Ok(_) => *passed(&mut self.counters) += 1,
            Err(reason) => self.counters.dropped[reason.index()] += 1,
        }
        outcome
    }

    /// The counters so far.
    pub fn counters(&self) -> &Counters {
        &self.counters
    }

    /// The flows kept now.
    pub fn flows(&self) -> &FlowTable {
        &self.flows
    }

    /// The protocols the session carries from now on (a reload of `vpn.protocols`).
    pub fn set_protocols(&mut self, protocols: Protocols) {
        self.protocols = protocols;
    }

    /// The session's rate from now on (a reload of `vpn.rate`); `None`: no limit. The same
    /// rate as before keeps its bucket.
    pub fn set_rate(&mut self, rate: Option<Rate>, now: Instant) {
        let kept = self.rate.as_ref().map(|b| b[FROM_PEER].rate());
        if kept != rate {
            self.rate = rate.map(|r| [Bucket::new(r, now), Bucket::new(r, now)]);
        }
    }

    /// All of §6 on a packet from the peer: the rate, checks 1 to 3, then a reply to a flow
    /// the network started by an `inbound` rule that still holds, or `policy.allow` (check 4),
    /// which records the flow it opens.
    pub fn admit_from_peer(
        &mut self,
        packet: &[u8],
        now: Instant,
        policy: &mut impl Policy,
    ) -> Result<Parsed, DropReason> {
        let judged = self.judge_from_peer(packet, now, policy);
        self.count(judged, |c| &mut c.from_peer)
    }

    fn judge_from_peer(
        &mut self,
        packet: &[u8],
        now: Instant,
        policy: &mut impl Policy,
    ) -> Result<Parsed, DropReason> {
        self.take_limits(policy, now);
        self.within_rate(FROM_PEER, packet.len(), now)?;
        let parsed = self.checks_from_peer(packet)?;
        if self.inbound.inbound(&parsed, now) {
            let holds = match parsed.quoted {
                // An error goes to the quoted flow's other end alone, while the grant holds.
                Some(quoted) => {
                    parsed.dst == quoted.src && policy.inbound(&Parsed::of_flow(quoted))
                }
                None => policy.inbound(&parsed.reversed()),
            };
            if holds {
                return Ok(parsed);
            }
        }
        policy.allow(&parsed)?;
        self.flows.outbound(&parsed, now);
        Ok(parsed)
    }

    /// All of §6 on a packet toward the peer from the kernel: the rate, the header and
    /// protocol checks, then a reply to a flow the peer started that its `allow` still
    /// covers (or an ICMP error about one), a new flow `policy.inbound` permits, which is
    /// recorded so the peer's replies pass, or an ICMP error about the peer's reply in one.
    pub fn admit_to_peer(
        &mut self,
        packet: &[u8],
        now: Instant,
        policy: &mut impl Policy,
    ) -> Result<Parsed, DropReason> {
        let judged = self.judge_to_peer(packet, now, policy);
        self.count(judged, |c| &mut c.to_peer)
    }

    fn judge_to_peer(
        &mut self,
        packet: &[u8],
        now: Instant,
        policy: &mut impl Policy,
    ) -> Result<Parsed, DropReason> {
        self.take_limits(policy, now);
        self.within_rate(TO_PEER, packet.len(), now)?;
        let parsed = self.checks_to_peer(packet)?;
        if self.flows.inbound(&parsed, now) {
            if parsed.quoted.is_none() {
                policy.allow(&parsed.reversed())?;
            }
            return Ok(parsed);
        }
        if let Some(quoted) = parsed.quoted {
            // An error about the peer's reply in a flow the network started (a router's
            // packet-too-big, say), while the flow's `inbound` rule holds.
            let flow = quoted.reversed();
            let ours = parsed.dst == quoted.src
                && self.inbound.live(flow, false, now)
                && policy.inbound(&Parsed::of_flow(flow));
            return if ours {
                Ok(parsed)
            } else {
                Err(DropReason::Unsolicited)
            };
        }
        if policy.inbound(&parsed) {
            self.inbound.outbound(&parsed, now);
            return Ok(parsed);
        }
        Err(DropReason::Unsolicited)
    }
}

#[cfg(test)]
mod tests;
