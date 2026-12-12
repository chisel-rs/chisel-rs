//! The targets for the v0.3 wire formats and the VPN policy grammar (crs-wwxa.6), and their
//! hand-written seeds: they have no Go original to take seeds from.

use chisel_core::extensions::{Answer, Capability, Offer, Outcome, read_answer};
use chisel_core::remote::decode_remote;

/// What chisel-rs itself implements, as a peer's negotiation sees it.
const CAPABILITIES: [Capability; 3] = [
    chisel_core::identities::CAPABILITY,
    chisel_core::mappings::wire::CAPABILITY,
    chisel_core::vpn::CAPABILITY,
];

/// `data` through serde and back: the same value.
fn serde_round_trip<T>(value: &T)
where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let wire = serde_json::to_vec(value).expect("serialises");
    let again: T = serde_json::from_slice(&wire)
        .unwrap_or_else(|e| panic!("{value:?} serialised to {wire:?}, which did not read: {e}"));
    assert_eq!(&again, value, "round trip through {wire:?}");
}

/// The `ChiselRsExtensions` envelope (decision 0005): reading an offer or an answer from any
/// bytes never panics; an offer survives serde; the server's answer to it accepts only what both
/// sides implement, and nothing with wire names without a domain; and the client reads that
/// answer back as exactly what was agreed.
pub fn extensions(data: &[u8]) {
    if let Some(offer) = Offer::from_config(data) {
        serde_round_trip(&offer);
        for domain in [None, Some("example.org")] {
            let answer = Answer::select(&offer, &CAPABILITIES, domain);
            for (name, version) in &answer.accept {
                let capability = CAPABILITIES
                    .iter()
                    .find(|c| c.name == name)
                    .unwrap_or_else(|| panic!("{name} accepted, but not implemented"));
                assert!(capability.versions.contains(version), "{name}/{version}");
                assert!(
                    offer.offer[name].contains(version),
                    "{name}/{version} not offered"
                );
                assert!(
                    domain.is_some() || !capability.wire_names,
                    "{name} accepted without a domain"
                );
            }
            match read_answer(&answer.encode(), &offer, &CAPABILITIES, domain) {
                Outcome::Agreed(agreed) => assert_eq!(agreed, answer.agreed()),
                other => panic!("the server's own answer read as {other:?}"),
            }
        }
    }
    let offer = Offer::of(&CAPABILITIES);
    for pinned in [None, Some("example.org")] {
        let _ = read_answer(data, &offer, &CAPABILITIES, pinned);
    }
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = chisel_core::extensions::validate_domain(s);
    }
}

/// The `vpn-setup@D` request and reply (0007 §2.1): reading never panics and survives serde; the
/// MTU granted for any request is within `MIN_MTU..=DEFAULT_MTU`; the routes granted under a
/// policy are each covered by it, sorted and without duplicates.
pub fn vpn_setup(data: &[u8]) {
    use chisel_core::prefix::Prefix;
    use chisel_core::vpn::{self, SetupReply, SetupRequest};
    if let Ok(request) = serde_json::from_slice::<SetupRequest>(data) {
        serde_round_trip(&request);
        let mtu = vpn::granted_mtu(request.mtu);
        assert!(
            (vpn::MIN_MTU..=vpn::DEFAULT_MTU).contains(&mtu),
            "mtu {mtu}"
        );
        let allow: Vec<Prefix> = ["10.0.0.0/8", "192.168.1.0/24", "fd00::/8", "127.0.0.0/8"]
            .iter()
            .map(|p| p.parse().expect("a prefix"))
            .collect();
        let routes = vpn::grant(&request.routes, &allow);
        for route in &routes {
            assert!(
                allow.iter().any(|a| a.covers(route)),
                "{route} outside the policy"
            );
        }
        assert!(
            routes.windows(2).all(|w| w[0] < w[1]),
            "{routes:?} not sorted and unique"
        );
    }
    if let Ok(reply) = serde_json::from_slice::<SetupReply>(data) {
        serde_round_trip(&reply);
    }
}

/// The extra data of a `vpn-tcp@D` or `vpn-udp@D` open (0007 §2.3): reading never panics and
/// survives serde, and a policy with the broadest entries never lets a flow to an internal
/// address through.
pub fn vpn_flow(data: &[u8]) {
    use chisel_core::mappings::Proto;
    use chisel_core::vpn::{FlowOpen, VpnPolicy};
    if let Ok(open) = serde_json::from_slice::<FlowOpen>(data) {
        serde_round_trip(&open);
        let broad = VpnPolicy {
            allow: vec![
                "0.0.0.0/0".parse().expect("entry"),
                "::/0".parse().expect("entry"),
            ],
            ..VpnPolicy::default()
        };
        for proto in [Proto::Tcp, Proto::Udp] {
            if broad.allows_flow(open.dst, proto) {
                assert!(
                    !chisel_core::prefix::internal(open.dst.ip()),
                    "a broad entry let a flow reach {}",
                    open.dst
                );
            }
        }
    }
}

/// The packet channel's frames and a `vpn-udp@D` channel's datagrams (0007 §2.2, §2.3). Byte 0 is
/// how many bytes arrive per read, bytes 1-2 the MTU, the rest the stream. Reading never panics,
/// however the stream is cut into reads: the packets it yields are the same cut any other way,
/// each within `20..=MTU`, and encode back to a stream that reads as the same packets. Whatever
/// is inspected is inspected without panic, and an echo request survives its own encoding.
pub fn vpn_packets(data: &[u8]) {
    use chisel_core::vpn::{self, DatagramReader, FrameReader};
    let [chunk, hi, lo, stream @ ..] = data else {
        return;
    };
    let (chunk, mtu) = (
        usize::from(*chunk).max(1),
        usize::from(u16::from_be_bytes([*hi, *lo])),
    );
    let read = |chunk: usize| {
        let mut reader = FrameReader::new(mtu);
        let mut packets = Vec::new();
        'stream: for part in stream.chunks(chunk) {
            reader.push(part);
            loop {
                match reader.next_packet() {
                    Ok(Some(packet)) => packets.push(packet),
                    Ok(None) => break,
                    Err(_) => break 'stream,
                }
            }
        }
        packets
    };
    let packets = read(chunk);
    assert_eq!(
        packets,
        read(stream.len().max(1)),
        "the cut changed the packets"
    );
    let mut encoded = Vec::new();
    for packet in &packets {
        assert!(
            (vpn::MIN_PACKET..=mtu).contains(&packet.len()),
            "{} bytes",
            packet.len()
        );
        let _ = vpn::inspect(packet);
        if let Some(echo) = chisel_core::vpn::icmp::echo_request(packet) {
            let again = chisel_core::vpn::icmp::request_packet(&echo);
            assert_eq!(
                chisel_core::vpn::icmp::echo_request(&again).as_ref(),
                Some(&echo),
                "an echo request did not survive its own encoding"
            );
        }
        vpn::encode_frame(packet, &mut encoded);
    }
    let mut again = FrameReader::new(mtu);
    again.push(&encoded);
    for packet in &packets {
        assert_eq!(
            again.next_packet().ok().flatten().as_ref(),
            Some(packet),
            "re-encoded stream"
        );
    }
    let datagrams = |chunk: usize| {
        let mut reader = DatagramReader::new(mtu);
        let mut seen = Vec::new();
        for part in stream.chunks(chunk) {
            reader.push(part);
            while let Some(datagram) = reader.next_datagram() {
                seen.push(datagram);
            }
        }
        seen
    };
    // Oversized datagrams are skipped as they arrive, so their count may differ by the cut, but
    // the whole datagrams may not.
    let whole = |seen: Vec<vpn::Datagram>| {
        seen.into_iter()
            .filter(|d| matches!(d, vpn::Datagram::Data(_)))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        whole(datagrams(chunk)),
        whole(datagrams(stream.len().max(1)))
    );
}

/// The internal blocks, by their own spelling rather than `Prefix::reaches`' table: the
/// shortest prefix length with which an entry may reach `ip` (0007 §7, 0011 §3), or `None` when
/// `ip` is not internal. A broad entry (`0.0.0.0/0`) never reaches cloud metadata; only one lying
/// wholly within the block does. IPv4-mapped addresses count as their IPv4 form.
fn internal_min_len(prefix_is_v4: bool, ip: std::net::IpAddr) -> Option<u8> {
    use std::net::IpAddr;
    let v4_len = |a: std::net::Ipv4Addr| -> Option<u8> {
        if a.is_loopback() {
            Some(8)
        } else if a.octets()[..2] == [169, 254] {
            Some(16)
        } else if a.is_unspecified() {
            Some(32)
        } else {
            None
        }
    };
    match ip {
        IpAddr::V4(a) => v4_len(a),
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(mapped) => v4_len(mapped).map(|n| if prefix_is_v4 { n } else { 96 + n }),
            None if a.is_loopback() || a.is_unspecified() => Some(128),
            None if a.segments()[0] & 0xffc0 == 0xfe80 => Some(10),
            None => None,
        },
    }
}

/// Addresses a policy is asked about: the internal ones, and some that are not.
const PROBES: [&str; 12] = [
    "127.0.0.1",
    "127.255.255.254",
    "169.254.169.254",
    "0.0.0.0",
    "10.1.2.3",
    "::1",
    "fe80::1",
    "::",
    "::ffff:127.0.0.1",
    "::ffff:169.254.169.254",
    "fd00::5",
    "8.8.8.8",
];

/// A VPN policy never lets an internal address through a broad entry, whether for a flow
/// (`allows_flow`) or for a packet, echo or resolver (`allows`, which a limited entry never
/// opens at all).
fn check_vpn_policy(policy: &chisel_core::vpn::VpnPolicy) {
    use chisel_core::mappings::Proto;
    for probe in PROBES {
        let ip: std::net::IpAddr = probe.parse().expect("a probe");
        let covering = |unlimited_only: bool| {
            policy.allow.iter().any(|e| {
                let limited = e.to_string() != e.prefix.to_string();
                !(unlimited_only && limited)
                    && e.prefix.contains(ip)
                    && internal_min_len(e.prefix.addr().is_ipv4(), ip)
                        .is_none_or(|n| e.prefix.len() >= n)
            })
        };
        assert!(
            !policy.allows(ip) || covering(true),
            "allows({ip}): no entry reaches it"
        );
        for port in [22, 53, 443, 65535] {
            for proto in [Proto::Tcp, Proto::Udp] {
                let dst = std::net::SocketAddr::new(ip, port);
                assert!(
                    !policy.allows_flow(dst, proto) || covering(false),
                    "allows_flow({dst}, {proto:?}): no entry reaches it"
                );
            }
        }
    }
}

/// The L3 packet engine (0019 §6): the input is a run of packets, each a length byte (top bit set:
/// toward the peer, from the kernel; clear: from the peer) and that many bytes. Whatever the bytes,
/// nothing panics; a packet that parses has a header inside the packet; every packet is counted
/// exactly once, as a pass or a drop; the flow table stays within its cap; a packet from the peer
/// that passed has an assigned source and a carried protocol; and a TCP or UDP packet the peer
/// just opened is answered by its mirror image. The same run also goes through all of §6
/// ([`l3_policed`]).
pub fn l3_packets(data: &[u8]) {
    l3_policed(data);
    use chisel_tunnel::l3::{Engine, Limits, Protocols, Sources, parse};
    use std::time::{Duration, Instant};

    const CAP: usize = 4;
    let sources = Sources::new(vec![
        "10.8.0.2/32".parse().expect("a prefix"),
        "fd00::2/128".parse().expect("a prefix"),
    ]);
    let limits = Limits {
        max_flows: CAP,
        udp_idle: Duration::from_millis(40),
        tcp_idle: Duration::from_millis(400),
    };
    let mut engine = Engine::new(sources.clone(), Protocols::default(), limits);
    let start = Instant::now();
    let (mut rest, mut seen, mut now) = (data, 0u64, start);
    while let [head, tail @ ..] = rest {
        let (len, toward_peer) = (usize::from(head & 0x7f), head & 0x80 != 0);
        let (packet, after) = tail.split_at(len.min(tail.len()));
        rest = after;
        now += Duration::from_millis(7);
        seen += 1;
        if let Ok(parsed) = parse(packet) {
            assert!(parsed.l4_offset >= 20 && parsed.l4_offset <= packet.len());
        }
        if toward_peer {
            let _ = engine.to_peer(packet, now, |p| p.dst_port == 22);
        } else if let Ok(parsed) = engine.from_peer(packet) {
            assert!(
                sources.allows(parsed.src),
                "a source that was not assigned passed"
            );
            engine.record_outbound(&parsed, now);
            if matches!(parsed.proto, 6 | 17) {
                let reply = mirror(packet, &parsed);
                assert!(
                    engine.to_peer(&reply, now, |_| false).is_ok(),
                    "the reply to {packet:02x?} was refused"
                );
                seen += 1;
            }
        }
        assert!(engine.flows().len() <= CAP);
    }
    let c = engine.counters();
    assert_eq!(c.from_peer + c.to_peer + c.dropped_total(), seen);
}

/// The node's policy for [`l3_policed`]: the peer may reach `2001:db8::/32` and
/// `93.184.216.0/24`, except the node's own `2001:db8::53` and `93.184.216.1`; the network may
/// start flows to port 22, but never from the node's own addresses.
struct FuzzRules;

impl FuzzRules {
    fn own(ip: std::net::IpAddr) -> bool {
        ["2001:db8::53", "93.184.216.1"]
            .iter()
            .any(|own| own.parse::<std::net::IpAddr>().ok() == Some(ip))
    }
}

impl chisel_tunnel::l3::Policy for FuzzRules {
    fn allow(
        &mut self,
        packet: &chisel_tunnel::l3::Parsed,
    ) -> Result<(), chisel_tunnel::l3::DropReason> {
        use chisel_tunnel::l3::DropReason;
        if FuzzRules::own(packet.dst) {
            return Err(DropReason::Internal);
        }
        let allowed = ["2001:db8::/32", "93.184.216.0/24"]
            .iter()
            .filter_map(|p| p.parse::<chisel_core::prefix::Prefix>().ok())
            .any(|p| p.contains(packet.dst));
        allowed.then_some(()).ok_or(DropReason::Denied)
    }

    fn inbound(&mut self, packet: &chisel_tunnel::l3::Parsed) -> bool {
        packet.dst_port == 22 && !FuzzRules::own(packet.src)
    }
}

/// All of 0019 §6 on the input of [`l3_packets`], with [`FuzzRules`] and a small rate: nothing
/// panics; every packet is counted once; and a packet from the peer that passes never goes to
/// one of the node's own addresses, whatever flows came before.
fn l3_policed(data: &[u8]) {
    use chisel_tunnel::l3::{Engine, Limits, Protocols, Rate, Sources};
    use std::time::{Duration, Instant};

    let sources = Sources::new(vec![
        "93.184.216.34/32".parse().expect("a prefix"),
        "fd00::2/128".parse().expect("a prefix"),
    ]);
    let limits = Limits {
        max_flows: 4,
        udp_idle: Duration::from_millis(40),
        tcp_idle: Duration::from_millis(400),
    };
    let mut engine = Engine::new(sources, Protocols::with_extra(&[47]), limits);
    let start = Instant::now();
    let rate = Rate {
        packets: Some(50),
        bytes: Some(4000),
    };
    engine.set_rate(Some(rate), start);
    let (mut rest, mut seen, mut now) = (data, 0u64, start);
    while let [head, tail @ ..] = rest {
        let (len, toward_peer) = (usize::from(head & 0x7f), head & 0x80 != 0);
        let (packet, after) = tail.split_at(len.min(tail.len()));
        rest = after;
        now += Duration::from_millis(7);
        seen += 1;
        if toward_peer {
            let _ = engine.admit_to_peer(packet, now, &mut FuzzRules);
        } else if let Ok(parsed) = engine.admit_from_peer(packet, now, &mut FuzzRules) {
            assert!(
                !FuzzRules::own(parsed.dst),
                "a packet to the node's own address passed: {packet:02x?}"
            );
        }
    }
    let c = engine.counters();
    assert_eq!(c.from_peer + c.to_peer + c.dropped_total(), seen);
}

/// `packet` with its addresses and ports swapped: what the other end sends back.
fn mirror(packet: &[u8], parsed: &chisel_tunnel::l3::Parsed) -> Vec<u8> {
    let mut reply = packet.to_vec();
    let (a, b, width) = if parsed.src.is_ipv4() {
        (12, 16, 4)
    } else {
        (8, 24, 16)
    };
    for i in 0..width {
        reply.swap(a + i, b + i);
    }
    let l4 = parsed.l4_offset;
    for i in 0..2 {
        reply.swap(l4 + i, l4 + 2 + i);
    }
    reply
}

/// A `vpn.allow` entry (0007 §7), `10.1.2.3/32:443/tcp`: parsing never panics; a parsed entry
/// prints and parses back to itself; and, alone in a policy, it keeps the internal-address rule.
pub fn vpn_allow(data: &[u8]) {
    use chisel_core::vpn::{AllowEntry, VpnPolicy};
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let _ = chisel_core::prefix::Prefix::parse(s);
    if let Ok(entry) = s.parse::<AllowEntry>() {
        let printed = entry.to_string();
        assert_eq!(
            printed.parse::<AllowEntry>().as_ref(),
            Ok(&entry),
            "{s:?} -> {printed:?}"
        );
        check_vpn_policy(&VpnPolicy {
            allow: vec![entry],
            ..VpnPolicy::default()
        });
    }
}

/// An `--identities` file (decision 0006 §2): parsing never panics, including its `mappings`
/// and `vpn` entries; every identity it yields has a name without `:`, at least one key, and
/// keys no other identity has; every resolver of its VPN policy is within it; and the policy
/// keeps the internal-address rule.
pub fn identities(data: &[u8]) {
    use chisel_core::identities::parse_identities;
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) {
        let _ = chisel_core::mappings::parse_policy(&value);
    }
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(identities) = parse_identities(s) else {
        return;
    };
    let mut fingerprints = std::collections::BTreeSet::new();
    for identity in &identities {
        assert!(
            !identity.name.is_empty() && !identity.name.contains(':'),
            "{:?}",
            identity.name
        );
        assert!(!identity.keys.is_empty(), "{} has no keys", identity.name);
        for key in &identity.keys {
            assert!(
                fingerprints.insert(key.fingerprint.clone()),
                "{} twice",
                key.fingerprint
            );
        }
        for addr in ["127.0.0.1:80", "R:0.0.0.0:2222", "socks", ""] {
            let _ = identity.has_access(addr);
        }
        if let Some(vpn) = &identity.vpn {
            for resolver in &vpn.dns {
                assert!(
                    vpn.allows(*resolver),
                    "{}: resolver {resolver} outside allow",
                    identity.name
                );
            }
            check_vpn_policy(vpn);
        }
    }
}

/// The requests and the channel open of dynamic mappings (decision 0011 §4): reading any of them
/// never panics and survives serde, and a mapping id that validates is 1 to 64 safe bytes.
pub fn mappings_wire(data: &[u8]) {
    use chisel_core::mappings::wire::{
        AddReply, AddRequest, ConnOpen, ListReply, ListRequest, RemoveReply, RemoveRequest,
        parse_request, validate_id,
    };
    if let Ok(add) = parse_request::<AddRequest>(data) {
        serde_round_trip(&add);
        let _ = decode_remote(&add.remote);
        let _ = validate_id(&add.id);
    }
    if let Ok(remove) = parse_request::<RemoveRequest>(data) {
        serde_round_trip(&remove);
        if let Some(drain) = &remove.drain {
            let _ = chisel_core::duration::parse_duration(drain);
        }
    }
    if let Ok(list) = parse_request::<ListRequest>(data) {
        serde_round_trip(&list);
    }
    if let Ok(open) = parse_request::<ConnOpen>(data) {
        serde_round_trip(&open);
    }
    let _ = serde_json::from_slice::<AddReply>(data).map(|r| serde_round_trip(&r));
    let _ = serde_json::from_slice::<RemoveReply>(data).map(|r| serde_round_trip(&r));
    let _ = serde_json::from_slice::<ListReply>(data).map(|r| serde_round_trip(&r));
    if let Ok(id) = std::str::from_utf8(data)
        && validate_id(id).is_ok()
    {
        assert!((1..=64).contains(&id.len()), "id of {} bytes", id.len());
        assert!(
            id.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        );
    }
}

/// A `--chain @file` (decision 0012 §1): reading never panics; a chain it accepts has 1 to 16
/// hops, each with a server.
pub fn chain(data: &[u8]) {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let env = |name: &str| (name == "HOP_AUTH").then(|| "user:pass".to_owned());
    if let Ok(hops) = chain_cmd::file_hops(s, &env) {
        assert!((1..=16).contains(&hops.len()), "{} hops", hops.len());
    }
}

#[allow(dead_code)]
#[path = "../../crates/cli/src/cmd/chain.rs"]
mod chain_cmd;
/// The CLI's chain-file reader and the header parsing it uses, compiled in from the binary's
/// source (the binary has no library to link), so fuzzing them changes none of the shipped crates.
#[allow(dead_code)]
#[path = "../../crates/cli/src/cmd/headers.rs"]
mod headers;

/// A public key line for the identities seeds (a throwaway; its private half was discarded).
const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHOGhDutgWB7f0nmN+fBE48wnmiE4BXPnTi5lkdKZ/I6 fuzz-seed";

/// The seeds of one of these targets: `None` when `target` is not one of them.
pub(crate) fn seeds(target: &str) -> Option<Vec<Vec<u8>>> {
    Some(match target {
        "extensions" => vec![
            br#"{"ChiselRsExtensions":{"V":1,"Offer":{"identity":[1],"mappings":[1],"vpn":[1]}}}"#.to_vec(),
            br#"{"ChiselRsExtensions":{"V":1,"Accept":{"identity":1,"vpn":1},"Data":{"identity":{"Name":"alice","Key":"SHA256:x"}},"Domain":"example.org"}}"#.to_vec(),
            br#"{"ChiselRsExtensions":{"V":1,"Accept":{}}}"#.to_vec(),
            br#"{"ChiselRsExtensions":{"V":1,"Offer":{"vpn":[1,2],"future":[7]}}}"#.to_vec(),
        ],
        "vpn_setup" => vec![
            br#"{"Routes":["10.0.0.0/8","fd00::/8"],"Mtu":1500}"#.to_vec(),
            br#"{"Routes":[],"Mtu":0}"#.to_vec(),
            br#"{"Address4":"100.64.3.7/32","Address6":"fd7a::7/128","Routes":["10.0.0.0/8"],"Mtu":1400,"Dns":["10.0.0.53"]}"#.to_vec(),
        ],
        "vpn_flow" => vec![
            br#"{"Dst":"10.0.0.5:443","Src":"100.64.3.7:51123"}"#.to_vec(),
            br#"{"Dst":"[fd00::5]:53"}"#.to_vec(),
            br#"{"Dst":"127.0.0.1:22"}"#.to_vec(),
            br#"{"Dst":"[::ffff:169.254.169.254]:80"}"#.to_vec(),
        ],
        "vpn_packets" => {
            let ping = chisel_core::vpn::icmp::request_packet(&chisel_core::vpn::icmp::Echo {
                src: "100.64.3.7".parse().expect("ip"),
                dst: "10.0.0.5".parse().expect("ip"),
                id: 0x0bee,
                seq: 1,
                data: vec![7; 32],
            });
            let mut stream = Vec::new();
            chisel_core::vpn::encode_frame(&ping, &mut stream);
            chisel_core::vpn::encode_frame(&ping, &mut stream);
            let mut datagrams = Vec::new();
            chisel_core::vpn::encode_datagram(b"hello", &mut datagrams);
            let with = |chunk: u8, mtu: u16, body: &[u8]| {
                [&[chunk][..], &mtu.to_be_bytes(), body].concat()
            };
            vec![
                with(255, 1400, &stream),
                with(3, 1400, &stream),
                with(1, 1400, &datagrams),
                with(255, 1400, &[0, 0, 0, 19, 1, 2, 3]),
                with(255, 1400, &[0, 0, 5, 121]),
            ]
        }
        "l3_packets" => {
            // A length byte (top bit: toward the peer) and the packet, for each.
            let v4 = |proto: u8, src: [u8; 4], dst: [u8; 4], flags: u8, l4: &[u8]| {
                let mut p = vec![0x45, 0, 0, 20 + l4.len() as u8, 0, 0, flags, 0, 64, proto, 0, 0];
                p.extend(src);
                p.extend(dst);
                p.extend(l4);
                p
            };
            let v6 = |next: u8, src: u8, dst: u8, l4: &[u8]| {
                let mut p = vec![0x60, 0, 0, 0, 0, l4.len() as u8, next, 64];
                for who in [src, dst] {
                    p.extend([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, who]);
                }
                p.extend(l4);
                p
            };
            let (peer, far) = ([10, 8, 0, 2], [93, 184, 216, 34]);
            let tcp = |a: u8, b: u8| [0, a, 1, b, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x10, 0, 0, 0, 0, 0, 0];
            let udp = |a: u8, b: u8| [0, a, 0, b, 0, 8, 0, 0];
            let echo = |ty: u8| [ty, 0, 0, 0, 0, 7, 0, 1];
            let stream = |packets: &[(bool, Vec<u8>)]| -> Vec<u8> {
                packets
                    .iter()
                    .flat_map(|(toward, p)| {
                        let head = p.len() as u8 | if *toward { 0x80 } else { 0 };
                        [vec![head], p.clone()].concat()
                    })
                    .collect()
            };
            let quoted = v4(6, peer, far, 0x40, &tcp(5, 6)).into_iter().take(28).collect::<Vec<_>>();
            let mut error = vec![3, 4, 0, 0, 0, 0, 5, 0xdc];
            error.extend(quoted);
            vec![
                stream(&[
                    (false, v4(6, peer, far, 0x40, &tcp(5, 6))),
                    (true, v4(6, far, peer, 0x40, &tcp(6, 5))),
                    (true, v4(6, far, peer, 0x40, &tcp(6, 9))),
                ]),
                stream(&[
                    (false, v4(17, peer, far, 0x40, &udp(5, 53))),
                    (false, v4(17, [10, 8, 0, 9], far, 0x40, &udp(5, 53))),
                    (false, v4(17, peer, far, 0x20, &udp(5, 53))),
                    (false, v4(47, peer, far, 0x40, &[0; 8])),
                ]),
                stream(&[
                    (false, v4(1, peer, far, 0x40, &echo(8))),
                    (true, v4(1, far, peer, 0x40, &echo(0))),
                    (true, v4(1, [198, 51, 100, 1], peer, 0x40, &error)),
                ]),
                stream(&[
                    (false, v6(6, 2, 3, &tcp(5, 6))),
                    (true, v6(6, 3, 2, &tcp(6, 5))),
                    (false, v6(43, 2, 3, &[6, 0, 2, 0, 0, 0, 0, 0])),
                    (false, v6(58, 2, 3, &echo(128))),
                ]),
                stream(&[(false, vec![0x45; 19]), (true, vec![0x60; 5]), (false, vec![])]),
            ]
        }
        "vpn_allow" => [
            "10.0.0.0/8",
            "10.1.2.3",
            "10.1.2.3/32:443/tcp",
            "10.0.0.0/8:22,8000-8099",
            "fd00::5/128:53/udp",
            "0.0.0.0/0",
            "::/0",
            "127.0.0.0/8:22",
            "169.254.169.254/32",
        ]
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .collect(),
        "identities" => vec![
            format!(
                r#"{{"alice":{{"keys":["{KEY}"],"remotes":["*"],"vpn":{{"allow":["10.0.0.0/8","127.0.0.1/32:22/tcp"],"dns":["10.0.0.53"]}},"mappings":{{"forward":["8000-8099"]}}}}}}"#
            )
            .into_bytes(),
            format!(r#"{{"bob":{{"keys":["{KEY}"]}}}}"#).into_bytes(),
            br#"{}"#.to_vec(),
        ],
        "mappings_wire" => vec![
            br#"{"Id":"web","Remote":"R:8080:127.0.0.1:80","Replace":true}"#.to_vec(),
            br#"{"Id":"web","Drain":"5s"}"#.to_vec(),
            br#"{}"#.to_vec(),
            br#"{"Id":"web"}"#.to_vec(),
            br#"{"Id":"web","Bound":"0.0.0.0:8080"}"#.to_vec(),
            br#"{"Mappings":[{"Id":"web","Remote":"R:8080:127.0.0.1:80","Conns":0,"Since":"2026-12-06T00:00:00Z"}]}"#.to_vec(),
            b"web-1.a_b".to_vec(),
        ],
        "chain" => vec![
            br#"{"hops":[{"server":"https://a.example:443","fingerprint":"SHA256:x","auth_env":"HOP_AUTH","headers":["X-A: 1"],"tls":{"skip_verify":true,"sni":"a.example"},"keepalive":"30s"},{"server":"b.example:8080","auth":"u:p","hostname":"b"}]}"#.to_vec(),
            br#"{"hops":[]}"#.to_vec(),
            br#"{"hops":[{"server":"x","auth":"a:b","auth_env":"HOP_AUTH"}]}"#.to_vec(),
        ],
        _ => return None,
    })
}
