//! Checks 4 to 6 of decision 0019 §6 as the engine sees them: the node's own policy behind a
//! trait ([`Policy`]: `allow`, the internal-address rule and `reach`), the per-session rate
//! ([`Bucket`]) and the rate-limited log of drops ([`DropLog`]). The node's files decide; the
//! engine asks.

use std::time::{Duration, Instant};

pub use chisel_core::vpn::l3::Rate;

use super::header::{DropReason, Parsed};

/// What a node's own files say about one packet, as they stand now (a reload applies to the
/// next packet).
pub trait Policy {
    /// Check 4: whether the peer may send `packet` to its destination: its `allow` list and
    /// the internal-address rule, the node's own addresses included. `Err` is
    /// [`DropReason::Internal`] or [`DropReason::Denied`].
    fn allow(&mut self, packet: &Parsed) -> Result<(), DropReason>;

    /// Check 5: whether the network behind the node may start the flow `packet`, toward the
    /// peer, opens: a `reach` rule.
    fn reach(&mut self, packet: &Parsed) -> bool;
}

/// A token bucket over packets and bytes (check 6): a burst of one second's worth passes,
/// then the rate.
#[derive(Debug, Clone)]
pub struct Bucket {
    rate: Rate,
}

impl Bucket {
    /// A full bucket for `rate`.
    pub fn new(rate: Rate, now: Instant) -> Bucket {
        let _ = now;
        Bucket { rate }
    }

    /// The rate it keeps.
    pub fn rate(&self) -> Rate {
        self.rate
    }

    /// Whether a packet of `len` bytes passes at `now`; one that does not takes nothing.
    pub fn take(&mut self, len: usize, now: Instant) -> bool {
        let _ = (len, now);
        todo!()
    }
}

/// How often the drop log speaks at most.
pub const DROP_LOG_INTERVAL: Duration = Duration::from_secs(10);

/// The log of a session's drops: one line per [`DROP_LOG_INTERVAL`] at most, which counts the
/// drops it did not report, so a flood cannot flood the log.
#[derive(Debug, Default)]
pub struct DropLog {
    last: Option<Instant>,
    unreported: u64,
}

impl DropLog {
    /// Notes a drop for `reason` at `now`: `Some(line)` when it is time to say so.
    pub fn notice(&mut self, reason: DropReason, now: Instant) -> Option<String> {
        let _ = (reason, now, self.last, self.unreported);
        todo!()
    }
}
