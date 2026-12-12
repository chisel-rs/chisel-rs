//! The L3 packet engine (decision 0019 §6): what a node checks on every IP packet a peer sends
//! it, and on every packet bound for the peer from the kernel, before the packet reaches a TUN or
//! another lane. Nothing the sender says about itself is trusted.
//!
//! Pure code: no I/O, no clock of its own (the caller passes `now`), bounded work per packet.
//! It is not wired into a data path yet (slice L3 does that). In order, for a packet **from** the
//! peer ([`Engine::from_peer`]):
//!
//! 1. [`header::parse`]: the header validator (IPv4/IPv6, no options, no fragments, no routing
//!    headers, lengths that agree);
//! 2. [`Sources`]: the anti-spoofing check on the source address;
//! 3. [`Protocols`]: the protocol filter, TCP, UDP, ICMP and ICMPv6 by default.
//!
//! and for a packet **toward** the peer from the kernel ([`Engine::to_peer`]): the same header and
//! protocol checks, then the stateful rule: only a reply to a flow the peer started
//! ([`FlowTable`]), or what a `reach` rule permits. Every drop is counted, by reason
//! ([`Counters`]); a malformed packet is never a protocol error and never closes the lane.

pub mod flows;
pub mod header;

pub use flows::{FlowTable, Limits};
pub use header::{DropReason, Parsed, Protocols, Sources, parse};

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
    flows: FlowTable,
    counters: Counters,
}

impl Engine {
    /// An engine for a session whose peer may send from `sources` and carry `protocols`.
    pub fn new(sources: Sources, protocols: Protocols, limits: Limits) -> Engine {
        Engine {
            sources,
            protocols,
            flows: FlowTable::new(limits),
            counters: Counters::default(),
        }
    }

    /// Checks 1 to 3 of §6 on a packet from the peer. A pass does not record the flow: the caller
    /// does that with [`Engine::record_outbound`] once the checks it owns (the `allow` list) pass too.
    pub fn from_peer(&mut self, packet: &[u8]) -> Result<Parsed, DropReason> {
        let checked = parse(packet).and_then(|parsed| {
            if !self.sources.allows(parsed.src) {
                return Err(DropReason::Spoofed);
            }
            self.protocols.check(&parsed)?;
            Ok(parsed)
        });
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
        let checked = parse(packet).and_then(|parsed| {
            self.protocols.check(&parsed)?;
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
}

#[cfg(test)]
mod tests;
