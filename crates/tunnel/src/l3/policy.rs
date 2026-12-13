//! Checks 4 to 6 of decision 0019 §6 as the engine sees them: the node's own policy behind a
//! trait ([`Policy`]: `allow`, the internal-address rule and `inbound`), the per-session rate
//! ([`Bucket`]) and the rate-limited log of drops ([`DropLog`]). The node's files decide; the
//! engine asks.

use std::time::{Duration, Instant};

pub use chisel_core::vpn::l3::Rate;

use super::header::{DropReason, Parsed, Protocols};

/// What a node's own files say about one packet, as they stand now (a reload applies to the
/// next packet).
pub trait Policy {
    /// Check 4: whether the peer may send `packet` to its destination: its `allow` list and
    /// the internal-address rule, the node's own addresses included. `Err` is
    /// [`DropReason::Internal`] or [`DropReason::Denied`].
    fn allow(&mut self, packet: &Parsed) -> Result<(), DropReason>;

    /// Check 5: whether the network behind the node may start the flow `packet`, toward the
    /// peer, opens: an `inbound` entry of the peer's (never `reach`, a grant to the peer).
    fn inbound(&mut self, packet: &Parsed) -> bool;

    /// The session's protocols and rate when they changed since the last call (a reload);
    /// `None`: unchanged. Asked before each packet is judged.
    fn limits(&mut self) -> Option<SessionLimits> {
        None
    }
}

/// What a reload may change in a session besides its policy (§6.3, §6.6).
#[derive(Debug, Clone, Default)]
pub struct SessionLimits {
    /// The protocols the session carries.
    pub protocols: Protocols,
    /// Its rate; `None`: no limit.
    pub rate: Option<Rate>,
}

/// A token bucket over packets and bytes (check 6): a burst of one second's worth passes,
/// then the rate.
///
/// Kept as the time each dimension is paid up to (a generic cell rate algorithm): a packet
/// passes when paying for it leaves the debt within [`BURST`].
#[derive(Debug, Clone)]
pub struct Bucket {
    rate: Rate,
    packets_due: Instant,
    bytes_due: Instant,
}

/// What a bucket lets through at once: one second's worth.
pub const BURST: Duration = Duration::from_secs(1);

/// The debt paid up to `due` after charging `units` at `per_second` at `now`; `None` when
/// that is more than a burst ahead of `now`.
fn charge(due: Instant, now: Instant, units: u64, per_second: u64) -> Option<Instant> {
    let nanos = u128::from(units) * 1_000_000_000 / u128::from(per_second.max(1));
    let cost = Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX));
    let due = due.max(now).checked_add(cost)?;
    (due.saturating_duration_since(now) <= BURST).then_some(due)
}

impl Bucket {
    /// A full bucket for `rate`.
    pub fn new(rate: Rate, now: Instant) -> Bucket {
        Bucket {
            rate,
            packets_due: now,
            bytes_due: now,
        }
    }

    /// The rate it keeps.
    pub fn rate(&self) -> Rate {
        self.rate
    }

    /// Whether a packet of `len` bytes passes at `now`; one that does not takes nothing.
    pub fn take(&mut self, len: usize, now: Instant) -> bool {
        let len = u64::try_from(len).unwrap_or(u64::MAX);
        let packets = match self.rate.packets {
            Some(rate) => match charge(self.packets_due, now, 1, rate) {
                Some(due) => Some(due),
                None => return false,
            },
            None => None,
        };
        let bytes = match self.rate.bytes {
            Some(rate) => match charge(self.bytes_due, now, len, rate) {
                Some(due) => Some(due),
                None => return false,
            },
            None => None,
        };
        if let Some(due) = packets {
            self.packets_due = due;
        }
        if let Some(due) = bytes {
            self.bytes_due = due;
        }
        true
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
        if self
            .last
            .is_some_and(|last| now.saturating_duration_since(last) < DROP_LOG_INTERVAL)
        {
            self.unreported += 1;
            return None;
        }
        self.last = Some(now);
        Some(match std::mem::take(&mut self.unreported) {
            0 => format!("L3 packet dropped: {}", reason.name()),
            n => format!(
                "L3 packet dropped: {} ({n} more dropped since the last line)",
                reason.name()
            ),
        })
    }
}
