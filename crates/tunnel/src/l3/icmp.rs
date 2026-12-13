//! The ICMP errors a node writes itself (decision 0019 §7): ICMPv6 "packet too big", or ICMP
//! "fragmentation needed" for IPv4, for a packet over its lane's budget, so the kernel that sent
//! it lowers its path MTU. The error is generated at the TUN, so nothing on the way can filter
//! it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use chisel_core::vpn::icmp::{icmpv4_packet, icmpv6_packet};

use super::MIN_MTU;
use super::header::parse;
use crate::quic_flows::{Lane, Sent};

const HEADER: usize = 40;
const PACKET_TOO_BIG: u8 = 2;
const DESTINATION_UNREACHABLE: u8 = 3;
const FRAGMENTATION_NEEDED: u8 = 4;
/// The IPv4 header's "don't fragment" flag, in its flags and fragment offset word.
const DONT_FRAGMENT: u8 = 0x40;
/// The most an ICMPv4 error may be (RFC 1812 §4.3.2.3).
const IPV4_ERROR_MAX: usize = 576;

/// The error answering `packet`, which is over `mtu`, from its destination to its source: for
/// IPv6 a "packet too big" quoting as much of it as 1280 bytes hold, for IPv4 a "fragmentation
/// needed" (RFC 1191) within 576, only if it has DF set. `None` when there is to be no answer:
/// an IPv4 packet without DF (decision 0019 never fragments an inner packet, so it is dropped,
/// unanswered, as RFC 1191 asks of a router only for DF packets), `mtu` is under 1280,
/// which the session's IPv6 cannot run with (RFC 8201 §4), or (RFC 4443 §2.4, RFC 1122
/// §3.2.2) it is not a valid packet, it is itself an ICMP error, or its source or destination is
/// not one host.
pub fn too_big(packet: &[u8], mtu: u32) -> Option<Vec<u8>> {
    if (mtu as usize) < MIN_MTU {
        return None;
    }
    let parsed = parse(packet).ok()?;
    if parsed.is_icmp_error() {
        return None;
    }
    match (parsed.src, parsed.dst) {
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let one_host = |a: Ipv6Addr| !a.is_unspecified() && !a.is_multicast();
            if !one_host(src) || !one_host(dst) {
                return None;
            }
            let quoted = &packet[..packet.len().min(MIN_MTU - HEADER - 8)];
            let mut body = vec![PACKET_TOO_BIG, 0, 0, 0];
            body.extend_from_slice(&mtu.to_be_bytes());
            body.extend_from_slice(quoted);
            Some(icmpv6_packet(dst, src, body))
        }
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            if packet[6] & DONT_FRAGMENT == 0 {
                return None;
            }
            let one_host =
                |a: Ipv4Addr| !a.is_unspecified() && !a.is_broadcast() && !a.is_multicast();
            if !one_host(src) || !one_host(dst) {
                return None;
            }
            let quoted = &packet[..packet.len().min(IPV4_ERROR_MAX - 20 - 8)];
            let mtu = u16::try_from(mtu).unwrap_or(u16::MAX);
            let mut body = vec![DESTINATION_UNREACHABLE, FRAGMENTATION_NEEDED, 0, 0, 0, 0];
            body.extend_from_slice(&mtu.to_be_bytes());
            body.extend_from_slice(quoted);
            Some(icmpv4_packet(dst, src, body))
        }
        _ => None,
    }
}

/// How many ICMPv6 errors a node may write (RFC 4443 §2.4(f)): a token bucket, so a source of
/// oversize packets cannot draw an error for each.
#[derive(Debug)]
pub struct ErrorLimit {
    /// When the bucket is full again: each error written puts it one interval further off.
    full_at: Instant,
}

impl ErrorLimit {
    /// The most errors at once.
    pub const BURST: u32 = 32;
    /// The errors a second that follow.
    pub const PER_SECOND: u32 = 100;

    /// A full bucket at `now`.
    pub fn new(now: Instant) -> ErrorLimit {
        ErrorLimit { full_at: now }
    }

    /// Whether an error may be written at `now`; it is then counted as written.
    pub fn allow(&mut self, now: Instant) -> bool {
        let interval = Duration::from_secs(1) / Self::PER_SECOND;
        let full_at = self.full_at.max(now);
        let allowed = full_at - now <= interval * (Self::BURST - 1);
        if allowed {
            self.full_at = full_at + interval;
        }
        allowed
    }
}

/// Sends `packet` on `lane`; one over the lane's budget is not sent, and its "packet too big"
/// comes back for the device it came from, when `allow` lets one more error be written.
pub fn send_or_answer(
    lane: &Lane,
    packet: &[u8],
    allow: impl FnOnce() -> bool,
) -> (Sent, Option<Vec<u8>>) {
    let sent = lane.send(packet);
    let answer = (sent == Sent::TooBig)
        .then(|| u32::try_from(lane.max_packet()?).ok())
        .flatten()
        .and_then(|mtu| too_big(packet, mtu))
        .filter(|_| allow());
    (sent, answer)
}

/// Notices, once a lane, that its path has shrunk so far that it no longer carries IPv6's
/// minimum MTU: what is over its budget can then only be dropped, with no answer.
#[derive(Debug, Default)]
pub struct Narrowing(bool);

impl Narrowing {
    /// What to log, the first time `sent` says so of `lane`.
    pub fn notice(&mut self, lane: &Lane, sent: Sent) -> Option<&'static str> {
        let narrow = sent == Sent::TooBig && lane.max_packet().is_some_and(|max| max < MIN_MTU);
        let first = narrow && !std::mem::replace(&mut self.0, true);
        first.then_some("L3 path too small for IPv6 now: packets over its datagrams are dropped")
    }
}
