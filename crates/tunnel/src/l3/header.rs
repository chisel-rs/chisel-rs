//! The header validator, the source check and the protocol filter (decision 0019 §6.1 to §6.3).

use std::net::IpAddr;

use chisel_core::prefix::Prefix;

/// TCP's IP protocol number.
pub const TCP: u8 = 6;
/// UDP's IP protocol number.
pub const UDP: u8 = 17;
/// ICMP's IP protocol number (IPv4 only).
pub const ICMP: u8 = 1;
/// ICMPv6's next-header number (IPv6 only).
pub const ICMPV6: u8 = 58;

/// The ICMP message types the engine tells apart, for one IP family.
#[derive(Debug, Clone, Copy)]
pub(super) struct IcmpTypes {
    pub request: u8,
    pub reply: u8,
    /// Errors that quote the packet that caused them (path-MTU discovery and unreachables).
    pub errors: &'static [u8],
    /// Everything a session carries by default: echo and `errors`.
    pub allowed: &'static [u8],
}

const ICMP4_TYPES: IcmpTypes = IcmpTypes {
    request: 8,
    reply: 0,
    errors: &[3, 11, 12],
    allowed: &[0, 8, 3, 11, 12],
};

const ICMP6_TYPES: IcmpTypes = IcmpTypes {
    request: 128,
    reply: 129,
    errors: &[1, 2, 3, 4],
    allowed: &[128, 129, 1, 2, 3, 4],
};

impl IcmpTypes {
    pub(super) fn of(v6: bool) -> &'static IcmpTypes {
        if v6 { &ICMP6_TYPES } else { &ICMP4_TYPES }
    }
}

/// Why a packet was dropped. Each is counted on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DropReason {
    /// Does not parse: bad version, lengths that disagree, a truncated header.
    Malformed,
    /// IPv4 options (and so source routing).
    Options,
    /// Any fragment, first or not.
    Fragment,
    /// An IPv6 routing header.
    RoutingHeader,
    /// A source address the session was not assigned.
    Spoofed,
    /// A protocol, or an ICMP type, the session does not carry.
    Protocol,
    /// Toward the peer: not a reply to a flow it started.
    Unsolicited,
    /// A destination the internal-address rule keeps from the peer: loopback, link-local,
    /// metadata, multicast, or an address of the node itself (§6.4).
    Internal,
    /// A destination the peer's `allow` list does not cover (§6.4).
    Denied,
    /// Over the session's packet or byte rate (§6.6).
    RateLimited,
}

impl DropReason {
    /// Every reason, in a fixed order.
    pub const ALL: [DropReason; 10] = [
        DropReason::Malformed,
        DropReason::Options,
        DropReason::Fragment,
        DropReason::RoutingHeader,
        DropReason::Spoofed,
        DropReason::Protocol,
        DropReason::Unsolicited,
        DropReason::Internal,
        DropReason::Denied,
        DropReason::RateLimited,
    ];

    /// A short name for logs and counters.
    pub fn name(self) -> &'static str {
        match self {
            DropReason::Malformed => "malformed",
            DropReason::Options => "ip-options",
            DropReason::Fragment => "fragment",
            DropReason::RoutingHeader => "routing-header",
            DropReason::Spoofed => "spoofed-source",
            DropReason::Protocol => "protocol",
            DropReason::Unsolicited => "unsolicited",
            DropReason::Internal => "internal-address",
            DropReason::Denied => "not-allowed",
            DropReason::RateLimited => "rate-limit",
        }
    }

    /// The reason's place in [`DropReason::ALL`].
    pub(super) fn index(self) -> usize {
        self as usize
    }
}

/// A packet's header, validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    pub src: IpAddr,
    pub dst: IpAddr,
    /// The upper-layer protocol: the IPv4 protocol, or the IPv6 next header after the
    /// extension headers.
    pub proto: u8,
    /// TCP/UDP ports; for an ICMP echo the identifier, request as `(id, 0)` and reply as `(0, id)`
    /// so a reply is the reverse of its request; 0 otherwise.
    pub src_port: u16,
    pub dst_port: u16,
    /// The ICMP or ICMPv6 type and code.
    pub icmp: Option<(u8, u8)>,
    /// For an ICMP error: the packet it quotes, as `(proto, src, src_port, dst, dst_port)`.
    pub quoted: Option<Tuple>,
    /// Where the upper-layer header starts.
    pub l4_offset: usize,
}

impl Parsed {
    /// The flow tuple of this packet.
    pub fn tuple(&self) -> Tuple {
        Tuple {
            proto: self.proto,
            src: self.src,
            src_port: self.src_port,
            dst: self.dst,
            dst_port: self.dst_port,
        }
    }
    /// What the policy reads of a packet of the flow `tuple`, such as the one an ICMP error
    /// quotes.
    pub fn of_flow(tuple: Tuple) -> Parsed {
        Parsed {
            src: tuple.src,
            dst: tuple.dst,
            proto: tuple.proto,
            src_port: tuple.src_port,
            dst_port: tuple.dst_port,
            icmp: None,
            quoted: None,
            l4_offset: 0,
        }
    }

    /// The packet a reply to this one would be, as far as the policy reads it: the addresses
    /// and the ports swapped (an echo's identifier with them), the ICMP type kept.
    pub fn reversed(&self) -> Parsed {
        Parsed {
            src: self.dst,
            dst: self.src,
            src_port: self.dst_port,
            dst_port: self.src_port,
            quoted: None,
            ..self.clone()
        }
    }

    /// Whether the packet is an ICMP or ICMPv6 error, which quotes the packet that caused it.
    pub fn is_icmp_error(&self) -> bool {
        let v6 = self.src.is_ipv6();
        let kind = self.icmp.map(|(kind, _)| kind);
        kind.is_some_and(|kind| match v6 {
            true => kind < ICMP6_TYPES.request,
            false => matches!(kind, 3 | 4 | 5 | 11 | 12),
        })
    }
}

/// A flow's 5-tuple as one packet shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Tuple {
    pub proto: u8,
    pub src: IpAddr,
    pub src_port: u16,
    pub dst: IpAddr,
    pub dst_port: u16,
}

impl Tuple {
    /// The tuple of the packets that answer this one.
    pub fn reversed(self) -> Tuple {
        Tuple {
            proto: self.proto,
            src: self.dst,
            src_port: self.dst_port,
            dst: self.src,
            dst_port: self.src_port,
        }
    }
}

/// Validates `packet`'s header (§6.1): bounded work, no checksum.
pub fn parse(packet: &[u8]) -> Result<Parsed, DropReason> {
    let ip = match packet.first().map(|b| b >> 4) {
        Some(4) => ipv4(packet)?,
        Some(6) => ipv6(packet)?,
        _ => return Err(DropReason::Malformed),
    };
    let upper = upper(ip.v6, ip.proto, &packet[ip.l4_offset..])?;
    Ok(Parsed {
        src: ip.src,
        dst: ip.dst,
        proto: ip.proto,
        src_port: upper.ports.0,
        dst_port: upper.ports.1,
        icmp: upper.icmp,
        quoted: upper.quoted,
        l4_offset: ip.l4_offset,
    })
}

/// Largest number of IPv6 extension headers walked.
const MAX_EXTENSION_HEADERS: usize = 8;

/// IPv6 next-header numbers of the extension headers.
const HOP_BY_HOP: u8 = 0;
const ROUTING: u8 = 43;
const FRAGMENT: u8 = 44;
const DESTINATION: u8 = 60;

/// What the IP header gives the upper layer's parser.
struct Header {
    v6: bool,
    src: IpAddr,
    dst: IpAddr,
    proto: u8,
    l4_offset: usize,
}

fn ipv4(packet: &[u8]) -> Result<Header, DropReason> {
    if packet.len() < 20 {
        return Err(DropReason::Malformed);
    }
    let ihl = usize::from(packet[0] & 15) * 4;
    let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if ihl < 20 || total != packet.len() || ihl > packet.len() {
        return Err(DropReason::Malformed);
    }
    if ihl > 20 {
        return Err(DropReason::Options);
    }
    // More-fragments, or a fragment offset: the reserved and don't-fragment bits do not count.
    if u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0 {
        return Err(DropReason::Fragment);
    }
    let src = IpAddr::from(<[u8; 4]>::try_from(&packet[12..16]).expect("4 bytes"));
    let dst = IpAddr::from(<[u8; 4]>::try_from(&packet[16..20]).expect("4 bytes"));
    Ok(Header {
        v6: false,
        src,
        dst,
        proto: packet[9],
        l4_offset: 20,
    })
}

fn ipv6(packet: &[u8]) -> Result<Header, DropReason> {
    if packet.len() < 40
        || usize::from(u16::from_be_bytes([packet[4], packet[5]])) != packet.len() - 40
    {
        return Err(DropReason::Malformed);
    }
    let src = IpAddr::from(<[u8; 16]>::try_from(&packet[8..24]).expect("16 bytes"));
    let dst = IpAddr::from(<[u8; 16]>::try_from(&packet[24..40]).expect("16 bytes"));
    let (mut next, mut offset, mut walked) = (packet[6], 40, 0);
    loop {
        match next {
            ROUTING => return Err(DropReason::RoutingHeader),
            FRAGMENT => return Err(DropReason::Fragment),
            // Hop-by-hop is only ever first; destination options may follow.
            HOP_BY_HOP if walked > 0 => return Err(DropReason::Malformed),
            HOP_BY_HOP | DESTINATION => {
                walked += 1;
                let head = packet
                    .get(offset..offset + 2)
                    .ok_or(DropReason::Malformed)?;
                let len = (usize::from(head[1]) + 1) * 8;
                if walked > MAX_EXTENSION_HEADERS || offset + len > packet.len() {
                    return Err(DropReason::Malformed);
                }
                next = head[0];
                offset += len;
            }
            _ => {
                return Ok(Header {
                    v6: true,
                    src,
                    dst,
                    proto: next,
                    l4_offset: offset,
                });
            }
        }
    }
}

#[derive(Default)]
struct Upper {
    ports: (u16, u16),
    icmp: Option<(u8, u8)>,
    quoted: Option<Tuple>,
}

fn is_icmp(v6: bool, proto: u8) -> bool {
    if v6 { proto == ICMPV6 } else { proto == ICMP }
}

fn be16(data: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([data[at], data[at + 1]])
}

/// The upper-layer header's minimum length, and what the filter and the flow table read from it.
fn upper(v6: bool, proto: u8, data: &[u8]) -> Result<Upper, DropReason> {
    let short = |min: usize| {
        if data.len() < min {
            Err(DropReason::Malformed)
        } else {
            Ok(())
        }
    };
    match proto {
        TCP => {
            short(20)?;
            let header = usize::from(data[12] >> 4) * 4;
            if header < 20 || header > data.len() {
                return Err(DropReason::Malformed);
            }
            Ok(Upper {
                ports: (be16(data, 0), be16(data, 2)),
                ..Upper::default()
            })
        }
        UDP => {
            short(8)?;
            Ok(Upper {
                ports: (be16(data, 0), be16(data, 2)),
                ..Upper::default()
            })
        }
        _ if is_icmp(v6, proto) => {
            short(if v6 { 4 } else { 8 })?;
            let (ty, code) = (data[0], data[1]);
            let kinds = IcmpTypes::of(v6);
            let mut upper = Upper {
                icmp: Some((ty, code)),
                ..Upper::default()
            };
            if ty == kinds.request || ty == kinds.reply {
                short(8)?;
                let id = be16(data, 4);
                upper.ports = if ty == kinds.request {
                    (id, 0)
                } else {
                    (0, id)
                };
            } else if kinds.errors.contains(&ty) && data.len() >= 8 {
                upper.quoted = quoted(&data[8..]);
            }
            Ok(upper)
        }
        _ => Ok(Upper::default()),
    }
}

/// The flow an ICMP error quotes: the packet's own header and the first bytes of its upper
/// layer. Lenient (a router may send little), and it never walks extension headers.
fn quoted(data: &[u8]) -> Option<Tuple> {
    let (v6, src, dst, proto, offset) = match data.first()? >> 4 {
        4 if data.len() >= 20 => {
            let ihl = usize::from(data[0] & 15) * 4;
            let src = IpAddr::from(<[u8; 4]>::try_from(&data[12..16]).ok()?);
            let dst = IpAddr::from(<[u8; 4]>::try_from(&data[16..20]).ok()?);
            (false, src, dst, data[9], ihl)
        }
        6 if data.len() >= 40 => {
            let src = IpAddr::from(<[u8; 16]>::try_from(&data[8..24]).ok()?);
            let dst = IpAddr::from(<[u8; 16]>::try_from(&data[24..40]).ok()?);
            (true, src, dst, data[6], 40)
        }
        _ => return None,
    };
    let l4 = data.get(offset..).filter(|_| offset >= 20)?;
    let (src_port, dst_port) = match proto {
        TCP | UDP if l4.len() >= 4 => (be16(l4, 0), be16(l4, 2)),
        _ if is_icmp(v6, proto) && l4.len() >= 6 => {
            let (id, kinds) = (be16(l4, 4), IcmpTypes::of(v6));
            match l4[0] {
                ty if ty == kinds.request => (id, 0),
                ty if ty == kinds.reply => (0, id),
                _ => return None,
            }
        }
        TCP | UDP => return None,
        _ if is_icmp(v6, proto) => return None,
        _ => (0, 0),
    };
    Some(Tuple {
        proto,
        src,
        src_port,
        dst,
        dst_port,
    })
}

/// The addresses a session's peer may send from (§6.2).
#[derive(Debug, Clone, Default)]
pub struct Sources(Vec<Prefix>);

impl Sources {
    /// The assigned addresses and accepted offers' prefixes.
    pub fn new(prefixes: Vec<Prefix>) -> Sources {
        Sources(prefixes)
    }

    /// Whether the peer may send from `ip`.
    pub fn allows(&self, ip: IpAddr) -> bool {
        self.0.iter().any(|prefix| prefix.contains(ip))
    }
}

/// The protocols a session carries (§6.3).
#[derive(Debug, Clone, Default)]
pub struct Protocols {
    extra: Vec<u8>,
}

impl Protocols {
    /// TCP, UDP, ICMP and ICMPv6, plus the IP protocol numbers in `extra` (an identity's
    /// `vpn.protocols`).
    pub fn with_extra(extra: &[u8]) -> Protocols {
        Protocols {
            extra: extra.to_vec(),
        }
    }

    /// Whether the session carries `packet`'s protocol (and ICMP type).
    pub fn check(&self, packet: &Parsed) -> Result<(), DropReason> {
        let allowed = IcmpTypes::of(packet.src.is_ipv6()).allowed;
        match (packet.proto, packet.icmp) {
            (TCP | UDP, _) => Ok(()),
            (_, Some((ty, _))) if allowed.contains(&ty) => Ok(()),
            (_, Some(_)) => Err(DropReason::Protocol),
            (proto, None) if self.extra.contains(&proto) => Ok(()),
            _ => Err(DropReason::Protocol),
        }
    }
}
