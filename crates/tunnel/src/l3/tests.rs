use super::header::{ICMP, ICMPV6, TCP, UDP};
use super::*;
use chisel_core::prefix::Prefix;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

const CLIENT4: Ipv4Addr = Ipv4Addr::new(10, 8, 0, 2);
const REMOTE4: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
const CLIENT6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
const REMOTE6: Ipv6Addr = Ipv6Addr::new(0x2606, 0x2800, 0, 0, 0, 0, 0, 1);

fn v4_with(proto: u8, src: Ipv4Addr, dst: Ipv4Addr, flags_frag: u16, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0x45, 0];
    p.extend(((20 + payload.len()) as u16).to_be_bytes());
    p.extend([0, 0]);
    p.extend(flags_frag.to_be_bytes());
    p.extend([64, proto, 0, 0]);
    p.extend(src.octets());
    p.extend(dst.octets());
    p.extend(payload);
    p
}

fn v4(proto: u8, src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    v4_with(proto, src, dst, 0x4000, payload)
}

fn v6(next: u8, src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0x60, 0, 0, 0];
    p.extend((payload.len() as u16).to_be_bytes());
    p.extend([next, 64]);
    p.extend(src.octets());
    p.extend(dst.octets());
    p.extend(payload);
    p
}

fn tcp(sport: u16, dport: u16) -> Vec<u8> {
    let mut t = Vec::new();
    t.extend(sport.to_be_bytes());
    t.extend(dport.to_be_bytes());
    t.extend([0; 8]);
    t.extend([0x50, 0x10, 0, 0, 0, 0, 0, 0]);
    t
}

fn udp(sport: u16, dport: u16) -> Vec<u8> {
    let mut u = Vec::new();
    u.extend(sport.to_be_bytes());
    u.extend(dport.to_be_bytes());
    u.extend([0, 8, 0, 0]);
    u
}

fn icmp(ty: u8, code: u8, id: u16, rest: &[u8]) -> Vec<u8> {
    let mut i = vec![ty, code, 0, 0];
    i.extend(id.to_be_bytes());
    i.extend([0, 1]);
    i.extend(rest);
    i
}

fn tcp4(src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16) -> Vec<u8> {
    v4(TCP, src, dst, &tcp(sport, dport))
}

fn udp4(src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16) -> Vec<u8> {
    v4(UDP, src, dst, &udp(sport, dport))
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

// ---- header validation (§6.1) ----

#[test]
fn an_ipv4_tcp_header_parses_with_its_ports() {
    let p = parse(&tcp4(CLIENT4, 40000, REMOTE4, 443)).unwrap();
    assert_eq!((p.src, p.dst), (IpAddr::V4(CLIENT4), IpAddr::V4(REMOTE4)));
    assert_eq!((p.proto, p.src_port, p.dst_port), (TCP, 40000, 443));
    assert_eq!((p.icmp, p.l4_offset), (None, 20));
}

#[test]
fn an_ipv4_udp_header_parses_with_its_ports() {
    let p = parse(&udp4(CLIENT4, 5000, REMOTE4, 53)).unwrap();
    assert_eq!((p.proto, p.src_port, p.dst_port), (UDP, 5000, 53));
}

#[test]
fn an_ipv6_tcp_header_parses_with_its_ports() {
    let p = parse(&v6(TCP, CLIENT6, REMOTE6, &tcp(1234, 80))).unwrap();
    assert_eq!((p.src, p.dst), (IpAddr::V6(CLIENT6), IpAddr::V6(REMOTE6)));
    assert_eq!(
        (p.proto, p.src_port, p.dst_port, p.l4_offset),
        (TCP, 1234, 80, 40)
    );
}

#[test]
fn an_echo_request_carries_its_identifier_as_a_port_and_the_reply_the_reverse() {
    let req = parse(&v4(ICMP, CLIENT4, REMOTE4, &icmp(8, 0, 77, b"hi"))).unwrap();
    assert_eq!(
        (req.icmp, req.src_port, req.dst_port),
        (Some((8, 0)), 77, 0)
    );
    let rep = parse(&v4(ICMP, REMOTE4, CLIENT4, &icmp(0, 0, 77, b"hi"))).unwrap();
    assert_eq!(
        (rep.icmp, rep.src_port, rep.dst_port),
        (Some((0, 0)), 0, 77)
    );
    let req6 = parse(&v6(ICMPV6, CLIENT6, REMOTE6, &icmp(128, 0, 9, b""))).unwrap();
    assert_eq!((req6.src_port, req6.dst_port), (9, 0));
    let rep6 = parse(&v6(ICMPV6, REMOTE6, CLIENT6, &icmp(129, 0, 9, b""))).unwrap();
    assert_eq!((rep6.src_port, rep6.dst_port), (0, 9));
}

#[test]
fn an_icmp_error_names_the_packet_it_quotes() {
    let quoted = tcp4(CLIENT4, 40000, REMOTE4, 443);
    let err = v4(ICMP, REMOTE4, CLIENT4, &icmp(3, 4, 0, &quoted[..28]));
    let p = parse(&err).unwrap();
    let q = p.quoted.expect("the quoted packet");
    assert_eq!(
        (q.proto, q.src, q.src_port, q.dst, q.dst_port),
        (TCP, IpAddr::V4(CLIENT4), 40000, IpAddr::V4(REMOTE4), 443)
    );
}

#[test]
fn an_ipv6_icmp_error_names_the_packet_it_quotes() {
    let quoted = v6(UDP, CLIENT6, REMOTE6, &udp(5000, 53));
    let err = v6(ICMPV6, REMOTE6, CLIENT6, &icmp(1, 4, 0, &quoted));
    let q = parse(&err).unwrap().quoted.expect("the quoted packet");
    assert_eq!(
        (q.proto, q.src_port, q.dst_port, q.dst),
        (UDP, 5000, 53, IpAddr::V6(REMOTE6))
    );
}

#[test]
fn an_icmp_error_quoting_nothing_usable_is_not_dropped_by_the_parser() {
    let err = v4(ICMP, REMOTE4, CLIENT4, &icmp(3, 1, 0, b"junk"));
    assert_eq!(parse(&err).unwrap().quoted, None);
}

#[test]
fn what_is_not_a_header_is_malformed() {
    assert_eq!(parse(&[]), Err(DropReason::Malformed));
    assert_eq!(parse(&[0x45; 19]), Err(DropReason::Malformed));
    let mut five = tcp4(CLIENT4, 1, REMOTE4, 2);
    five[0] = 0x55;
    assert_eq!(parse(&five), Err(DropReason::Malformed));
    let mut short_ihl = tcp4(CLIENT4, 1, REMOTE4, 2);
    short_ihl[0] = 0x44;
    assert_eq!(parse(&short_ihl), Err(DropReason::Malformed));
    assert_eq!(parse(&[0x60; 39]), Err(DropReason::Malformed));
}

#[test]
fn a_length_that_disagrees_with_the_datagram_is_malformed() {
    let mut longer = tcp4(CLIENT4, 1, REMOTE4, 2);
    longer.push(0);
    assert_eq!(parse(&longer), Err(DropReason::Malformed));
    let mut shorter = tcp4(CLIENT4, 1, REMOTE4, 2);
    shorter.pop();
    assert_eq!(parse(&shorter), Err(DropReason::Malformed));
    let mut six = v6(TCP, CLIENT6, REMOTE6, &tcp(1, 2));
    six.push(0);
    assert_eq!(parse(&six), Err(DropReason::Malformed));
}

#[test]
fn a_header_shorter_than_its_protocols_minimum_is_malformed() {
    assert_eq!(
        parse(&v4(TCP, CLIENT4, REMOTE4, &tcp(1, 2)[..19])),
        Err(DropReason::Malformed)
    );
    assert_eq!(
        parse(&v4(UDP, CLIENT4, REMOTE4, &udp(1, 2)[..7])),
        Err(DropReason::Malformed)
    );
    assert_eq!(
        parse(&v4(ICMP, CLIENT4, REMOTE4, &[8, 0, 0, 0])),
        Err(DropReason::Malformed)
    );
    assert_eq!(
        parse(&v6(ICMPV6, CLIENT6, REMOTE6, &[128, 0, 0])),
        Err(DropReason::Malformed)
    );
    let mut small_offset = tcp(1, 2);
    small_offset[12] = 0x40;
    assert_eq!(
        parse(&v4(TCP, CLIENT4, REMOTE4, &small_offset)),
        Err(DropReason::Malformed)
    );
}

#[test]
fn ipv4_options_are_dropped() {
    let mut p = vec![0x46, 0];
    p.extend(((24 + 20) as u16).to_be_bytes());
    p.extend([0, 0, 0x40, 0, 64, TCP, 0, 0]);
    p.extend(CLIENT4.octets());
    p.extend(REMOTE4.octets());
    p.extend([0x94, 0x04, 0, 0]); // router alert
    p.extend(tcp(1, 2));
    assert_eq!(parse(&p), Err(DropReason::Options));
}

#[test]
fn every_ipv4_fragment_is_dropped_the_first_too() {
    let body = tcp(1, 2);
    for flags_frag in [0x2000, 0x2001, 0x00b9, 0x0001] {
        let p = v4_with(TCP, CLIENT4, REMOTE4, flags_frag, &body);
        assert_eq!(parse(&p), Err(DropReason::Fragment), "{flags_frag:#06x}");
    }
    // Don't-fragment alone, and a reserved bit left alone by the sender, are not fragments.
    assert!(parse(&v4_with(TCP, CLIENT4, REMOTE4, 0x4000, &body)).is_ok());
    assert!(parse(&v4_with(TCP, CLIENT4, REMOTE4, 0x0000, &body)).is_ok());
}

#[test]
fn ipv6_extension_headers_are_walked_to_the_upper_protocol() {
    let mut body = vec![TCP, 0, 1, 4, 0, 0, 0, 0]; // hop-by-hop: next TCP, 8 bytes
    body.extend(tcp(7, 8));
    let p = parse(&v6(0, CLIENT6, REMOTE6, &body)).unwrap();
    assert_eq!(
        (p.proto, p.src_port, p.dst_port, p.l4_offset),
        (TCP, 7, 8, 48)
    );
    // Hop-by-hop, then destination options (16 bytes), then UDP.
    let mut chain = vec![60, 0, 1, 4, 0, 0, 0, 0];
    chain.extend([UDP, 1, 1, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    chain.extend(udp(9, 10));
    let p = parse(&v6(0, CLIENT6, REMOTE6, &chain)).unwrap();
    assert_eq!(
        (p.proto, p.src_port, p.dst_port, p.l4_offset),
        (UDP, 9, 10, 64)
    );
}

#[test]
fn an_ipv6_routing_header_is_dropped() {
    let mut body = vec![TCP, 0, 2, 0, 0, 0, 0, 0];
    body.extend(tcp(1, 2));
    assert_eq!(
        parse(&v6(43, CLIENT6, REMOTE6, &body)),
        Err(DropReason::RoutingHeader)
    );
}

#[test]
fn an_ipv6_fragment_header_is_dropped() {
    let mut body = vec![TCP, 0, 0, 0, 0, 0, 0, 1];
    body.extend(tcp(1, 2));
    assert_eq!(
        parse(&v6(44, CLIENT6, REMOTE6, &body)),
        Err(DropReason::Fragment)
    );
}

#[test]
fn ipv6_extension_headers_are_bounded_and_in_order() {
    let dest = |next: u8| [next, 0, 1, 4, 0, 0, 0, 0];
    let chain = |first: u8, n: usize| {
        let mut body = Vec::new();
        for i in 0..n {
            body.extend(dest(if i + 1 == n { TCP } else { 60 }));
        }
        body.extend(tcp(1, 2));
        v6(first, CLIENT6, REMOTE6, &body)
    };
    assert!(parse(&chain(60, 8)).is_ok(), "eight is the limit");
    assert_eq!(parse(&chain(60, 9)), Err(DropReason::Malformed));
    // Hop-by-hop is only ever first.
    let mut late = dest(0).to_vec();
    late[0] = 0;
    let mut body = dest(0).to_vec();
    body.extend(late);
    body.extend(tcp(1, 2));
    let mut p = v6(60, CLIENT6, REMOTE6, &body);
    assert_eq!(parse(&p), Err(DropReason::Malformed));
    // An extension header that runs past the packet.
    p = v6(60, CLIENT6, REMOTE6, &[TCP, 5, 0, 0]);
    assert_eq!(parse(&p), Err(DropReason::Malformed));
}

// ---- allowed sources (§6.2) ----

fn sources() -> Sources {
    Sources::new(vec![
        Prefix::host(IpAddr::V4(CLIENT4)),
        Prefix::host(IpAddr::V6(CLIENT6)),
        "192.168.50.0/24".parse().unwrap(),
    ])
}

#[test]
fn a_source_is_allowed_only_inside_the_sessions_prefixes() {
    let s = sources();
    assert!(s.allows(ip("10.8.0.2")));
    assert!(s.allows(ip("fd00::2")));
    assert!(s.allows(ip("192.168.50.77")));
    assert!(!s.allows(ip("10.8.0.3")));
    assert!(!s.allows(ip("fd00::3")));
    assert!(!s.allows(ip("192.168.51.1")));
    assert!(
        !s.allows(ip("::ffff:10.8.0.2")),
        "a mapped form is another address"
    );
    assert!(!Sources::default().allows(ip("10.8.0.2")));
}

// ---- the protocol filter (§6.3) ----

fn parsed(packet: &[u8]) -> Parsed {
    parse(packet).unwrap()
}

#[test]
fn tcp_udp_icmp_and_icmpv6_pass_by_default() {
    let f = Protocols::default();
    assert_eq!(f.check(&parsed(&tcp4(CLIENT4, 1, REMOTE4, 2))), Ok(()));
    assert_eq!(f.check(&parsed(&udp4(CLIENT4, 1, REMOTE4, 2))), Ok(()));
    assert_eq!(
        f.check(&parsed(&v4(ICMP, CLIENT4, REMOTE4, &icmp(8, 0, 1, b"")))),
        Ok(())
    );
    assert_eq!(
        f.check(&parsed(&v6(
            ICMPV6,
            CLIENT6,
            REMOTE6,
            &icmp(128, 0, 1, b"")
        ))),
        Ok(())
    );
}

#[test]
fn other_protocols_are_dropped_unless_the_identity_lists_them() {
    let gre = v4(47, CLIENT4, REMOTE4, &[0; 8]);
    assert_eq!(
        Protocols::default().check(&parsed(&gre)),
        Err(DropReason::Protocol)
    );
    assert_eq!(Protocols::with_extra(&[47]).check(&parsed(&gre)), Ok(()));
    let sctp6 = v6(132, CLIENT6, REMOTE6, &[0; 12]);
    assert_eq!(
        Protocols::default().check(&parsed(&sctp6)),
        Err(DropReason::Protocol)
    );
    assert_eq!(Protocols::with_extra(&[132]).check(&parsed(&sctp6)), Ok(()));
}

#[test]
fn icmp_and_icmpv6_belong_to_their_own_family() {
    let f = Protocols::default();
    assert_eq!(
        f.check(&parsed(&v4(
            ICMPV6,
            CLIENT4,
            REMOTE4,
            &icmp(128, 0, 1, b"")
        ))),
        Err(DropReason::Protocol)
    );
    assert_eq!(
        f.check(&parsed(&v6(ICMP, CLIENT6, REMOTE6, &icmp(8, 0, 1, b"")))),
        Err(DropReason::Protocol)
    );
}

#[test]
fn icmp_is_limited_to_echo_and_the_errors_path_mtu_discovery_needs() {
    let f = Protocols::default();
    let v4icmp = |ty| parsed(&v4(ICMP, REMOTE4, CLIENT4, &icmp(ty, 0, 0, &[0; 28])));
    for ty in [0, 3, 8, 11] {
        assert_eq!(f.check(&v4icmp(ty)), Ok(()), "icmp {ty}");
    }
    for ty in [5, 9, 10, 13, 17] {
        assert_eq!(f.check(&v4icmp(ty)), Err(DropReason::Protocol), "icmp {ty}");
    }
    let v6icmp = |ty| parsed(&v6(ICMPV6, REMOTE6, CLIENT6, &icmp(ty, 0, 0, &[0; 8])));
    for ty in [1, 2, 3, 4, 128, 129] {
        assert_eq!(f.check(&v6icmp(ty)), Ok(()), "icmpv6 {ty}");
    }
    for ty in [133, 134, 135, 136, 137, 130, 143] {
        assert_eq!(
            f.check(&v6icmp(ty)),
            Err(DropReason::Protocol),
            "icmpv6 {ty}"
        );
    }
}

// ---- the engine, from the peer ----

fn engine() -> Engine {
    Engine::new(sources(), Protocols::default(), Limits::default())
}

#[test]
fn a_packet_from_the_peer_passes_the_three_checks() {
    let mut e = engine();
    let p = e.from_peer(&tcp4(CLIENT4, 40000, REMOTE4, 443)).unwrap();
    assert_eq!(p.dst_port, 443);
    assert_eq!(e.counters().from_peer, 1);
    assert_eq!(e.counters().dropped_total(), 0);
}

#[test]
fn a_spoofed_source_is_dropped_and_counted() {
    let mut e = engine();
    let other = Ipv4Addr::new(10, 8, 0, 3);
    assert_eq!(
        e.from_peer(&tcp4(other, 1, REMOTE4, 2)),
        Err(DropReason::Spoofed)
    );
    assert_eq!(e.counters().dropped(DropReason::Spoofed), 1);
    assert_eq!(e.counters().from_peer, 0);
}

#[test]
fn each_check_counts_its_own_reason() {
    let mut e = engine();
    assert_eq!(e.from_peer(&[1, 2, 3]), Err(DropReason::Malformed));
    assert_eq!(
        e.from_peer(&v4_with(TCP, CLIENT4, REMOTE4, 0x2000, &tcp(1, 2))),
        Err(DropReason::Fragment)
    );
    assert_eq!(
        e.from_peer(&v4(47, CLIENT4, REMOTE4, &[0; 8])),
        Err(DropReason::Protocol)
    );
    assert_eq!(
        e.from_peer(&v4(47, CLIENT4, REMOTE4, &[0; 8])),
        Err(DropReason::Protocol)
    );
    let c = e.counters();
    assert_eq!(c.dropped(DropReason::Malformed), 1);
    assert_eq!(c.dropped(DropReason::Fragment), 1);
    assert_eq!(c.dropped(DropReason::Protocol), 2);
    assert_eq!(c.dropped(DropReason::Options), 0);
    assert_eq!(c.dropped_total(), 4);
}

#[test]
fn a_malformed_packet_is_judged_before_its_source() {
    // A spoofed and malformed packet is counted as malformed: nothing about it is trusted.
    let mut e = engine();
    let mut p = tcp4(Ipv4Addr::new(1, 2, 3, 4), 1, REMOTE4, 2);
    p.pop();
    assert_eq!(e.from_peer(&p), Err(DropReason::Malformed));
}

#[test]
fn a_peers_packet_does_not_open_a_flow_until_the_caller_records_it() {
    let mut e = engine();
    let t0 = Instant::now();
    let out = e.from_peer(&udp4(CLIENT4, 5000, REMOTE4, 53)).unwrap();
    let reply = udp4(REMOTE4, 53, CLIENT4, 5000);
    assert_eq!(
        e.to_peer(&reply, t0, |_| false),
        Err(DropReason::Unsolicited)
    );
    e.record_outbound(&out, t0);
    assert!(e.to_peer(&reply, t0, |_| false).is_ok());
}

// ---- the engine, toward the peer ----

fn open(e: &mut Engine, packet: &[u8], t: Instant) {
    let p = e.from_peer(packet).unwrap();
    e.record_outbound(&p, t);
}

#[test]
fn a_reply_to_a_flow_the_peer_started_is_delivered_and_nothing_else() {
    let mut e = engine();
    let t = Instant::now();
    open(&mut e, &tcp4(CLIENT4, 40000, REMOTE4, 443), t);
    let none = |_: &Parsed| false;
    assert!(
        e.to_peer(&tcp4(REMOTE4, 443, CLIENT4, 40000), t, none)
            .is_ok()
    );
    assert_eq!(e.counters().to_peer, 1);
    // The wrong port, the wrong host, another protocol, and a new flow from the network.
    for stray in [
        tcp4(REMOTE4, 443, CLIENT4, 40001),
        tcp4(REMOTE4, 444, CLIENT4, 40000),
        tcp4(Ipv4Addr::new(1, 1, 1, 1), 443, CLIENT4, 40000),
        udp4(REMOTE4, 443, CLIENT4, 40000),
        tcp4(REMOTE4, 22, CLIENT4, 22),
    ] {
        assert_eq!(e.to_peer(&stray, t, none), Err(DropReason::Unsolicited));
    }
    assert_eq!(e.counters().dropped(DropReason::Unsolicited), 5);
}

#[test]
fn a_flow_over_ipv6_works_the_same() {
    let mut e = engine();
    let t = Instant::now();
    open(&mut e, &v6(UDP, CLIENT6, REMOTE6, &udp(5000, 53)), t);
    assert!(
        e.to_peer(&v6(UDP, REMOTE6, CLIENT6, &udp(53, 5000)), t, |_| false)
            .is_ok()
    );
}

#[test]
fn the_kernels_packets_get_the_same_header_and_protocol_checks() {
    let mut e = engine();
    let t = Instant::now();
    assert_eq!(e.to_peer(&[0x45], t, |_| true), Err(DropReason::Malformed));
    let gre = v4(47, REMOTE4, CLIENT4, &[0; 8]);
    assert_eq!(e.to_peer(&gre, t, |_| true), Err(DropReason::Protocol));
    let frag = v4_with(UDP, REMOTE4, CLIENT4, 0x2000, &udp(1, 2));
    assert_eq!(e.to_peer(&frag, t, |_| true), Err(DropReason::Fragment));
}

#[test]
fn a_reach_rule_permits_a_new_flow_toward_the_peer() {
    let mut e = engine();
    let t = Instant::now();
    let probe = tcp4(REMOTE4, 5555, CLIENT4, 22);
    assert_eq!(
        e.to_peer(&probe, t, |_| false),
        Err(DropReason::Unsolicited)
    );
    let p = e.to_peer(&probe, t, |p| p.dst_port == 22).unwrap();
    assert_eq!(p.dst_port, 22);
}

#[test]
fn echo_replies_and_icmp_errors_about_a_flow_are_delivered() {
    let mut e = engine();
    let t = Instant::now();
    open(
        &mut e,
        &v4(ICMP, CLIENT4, REMOTE4, &icmp(8, 0, 77, b"hi")),
        t,
    );
    open(&mut e, &tcp4(CLIENT4, 40000, REMOTE4, 443), t);
    let none = |_: &Parsed| false;
    assert!(
        e.to_peer(&v4(ICMP, REMOTE4, CLIENT4, &icmp(0, 0, 77, b"hi")), t, none)
            .is_ok()
    );
    assert_eq!(
        e.to_peer(&v4(ICMP, REMOTE4, CLIENT4, &icmp(0, 0, 78, b"hi")), t, none),
        Err(DropReason::Unsolicited),
        "another identifier"
    );
    assert_eq!(
        e.to_peer(&v4(ICMP, REMOTE4, CLIENT4, &icmp(8, 0, 77, b"hi")), t, none),
        Err(DropReason::Unsolicited),
        "a request from the network is a new flow"
    );
    // "Fragmentation needed" quoting the peer's TCP packet, from a router on the way.
    let quoted = tcp4(CLIENT4, 40000, REMOTE4, 443);
    let router = Ipv4Addr::new(198, 51, 100, 1);
    let related = v4(ICMP, router, CLIENT4, &icmp(3, 4, 0, &quoted[..28]));
    assert!(e.to_peer(&related, t, none).is_ok());
    let unrelated = tcp4(CLIENT4, 40002, REMOTE4, 443);
    let stray = v4(ICMP, router, CLIENT4, &icmp(3, 4, 0, &unrelated[..28]));
    assert_eq!(e.to_peer(&stray, t, none), Err(DropReason::Unsolicited));
}

// ---- the flow table's bounds ----

fn small(max: usize) -> Engine {
    let limits = Limits {
        max_flows: max,
        udp_idle: Duration::from_secs(10),
        tcp_idle: Duration::from_secs(100),
    };
    Engine::new(sources(), Protocols::default(), limits)
}

#[test]
fn a_udp_flow_is_forgotten_when_idle_and_a_tcp_flow_later() {
    let mut e = small(8);
    let t = Instant::now();
    open(&mut e, &udp4(CLIENT4, 5000, REMOTE4, 53), t);
    open(&mut e, &tcp4(CLIENT4, 40000, REMOTE4, 443), t);
    let none = |_: &Parsed| false;
    let later = t + Duration::from_secs(11);
    assert_eq!(
        e.to_peer(&udp4(REMOTE4, 53, CLIENT4, 5000), later, none),
        Err(DropReason::Unsolicited)
    );
    assert!(
        e.to_peer(&tcp4(REMOTE4, 443, CLIENT4, 40000), later, none)
            .is_ok()
    );
    let much_later = later + Duration::from_secs(101);
    assert_eq!(
        e.to_peer(&tcp4(REMOTE4, 443, CLIENT4, 40000), much_later, none),
        Err(DropReason::Unsolicited)
    );
}

#[test]
fn traffic_either_way_keeps_a_flow_alive() {
    let mut e = small(8);
    let t = Instant::now();
    let none = |_: &Parsed| false;
    open(&mut e, &udp4(CLIENT4, 5000, REMOTE4, 53), t);
    let t1 = t + Duration::from_secs(8);
    assert!(
        e.to_peer(&udp4(REMOTE4, 53, CLIENT4, 5000), t1, none)
            .is_ok()
    );
    let t2 = t1 + Duration::from_secs(8);
    assert!(
        e.to_peer(&udp4(REMOTE4, 53, CLIENT4, 5000), t2, none)
            .is_ok()
    );
    open(&mut e, &udp4(CLIENT4, 5000, REMOTE4, 53), t2);
    let t3 = t2 + Duration::from_secs(8);
    assert!(
        e.to_peer(&udp4(REMOTE4, 53, CLIENT4, 5000), t3, none)
            .is_ok()
    );
}

#[test]
fn at_the_cap_the_least_recently_used_flow_goes() {
    let mut e = small(3);
    let t = Instant::now();
    let none = |_: &Parsed| false;
    for port in 1000..1003 {
        open(&mut e, &udp4(CLIENT4, port, REMOTE4, 53), t);
    }
    // Use the oldest, so the second becomes the least recently used.
    assert!(
        e.to_peer(&udp4(REMOTE4, 53, CLIENT4, 1000), t, none)
            .is_ok()
    );
    open(&mut e, &udp4(CLIENT4, 1003, REMOTE4, 53), t);
    assert_eq!(e.flows().len(), 3);
    assert_eq!(
        e.to_peer(&udp4(REMOTE4, 53, CLIENT4, 1001), t, none),
        Err(DropReason::Unsolicited)
    );
    for port in [1000, 1002, 1003] {
        assert!(
            e.to_peer(&udp4(REMOTE4, 53, CLIENT4, port), t, none)
                .is_ok(),
            "{port}"
        );
    }
}

#[test]
fn a_flood_of_new_flows_never_grows_the_table_past_its_cap() {
    let mut e = small(16);
    let t = Instant::now();
    for port in 0..2000u16 {
        open(&mut e, &udp4(CLIENT4, 2000 + port, REMOTE4, 53), t);
        assert!(e.flows().len() <= 16);
    }
    assert_eq!(e.flows().len(), 16);
    assert!(!e.flows().is_empty());
}

#[test]
fn expired_flows_make_room_before_live_ones_are_evicted() {
    let mut e = small(2);
    let t = Instant::now();
    let none = |_: &Parsed| false;
    open(&mut e, &udp4(CLIENT4, 1, REMOTE4, 53), t);
    open(&mut e, &tcp4(CLIENT4, 2, REMOTE4, 443), t);
    let later = t + Duration::from_secs(20);
    open(&mut e, &udp4(CLIENT4, 3, REMOTE4, 53), later);
    assert!(
        e.to_peer(&tcp4(REMOTE4, 443, CLIENT4, 2), later, none)
            .is_ok(),
        "the live TCP flow stayed"
    );
    assert!(
        e.to_peer(&udp4(REMOTE4, 53, CLIENT4, 3), later, none)
            .is_ok()
    );
}

#[test]
fn drop_reasons_have_distinct_names() {
    let names: std::collections::HashSet<_> = DropReason::ALL.iter().map(|r| r.name()).collect();
    assert_eq!(names.len(), DropReason::ALL.len());
}

#[test]
fn a_tcp_flow_idle_for_an_hour_still_admits_its_reply() {
    let mut e = engine();
    let t = Instant::now();
    open(&mut e, &tcp4(CLIENT4, 40000, REMOTE4, 22), t);
    let reply = tcp4(REMOTE4, 22, CLIENT4, 40000);
    let hour = t + Duration::from_secs(3600);
    assert!(
        e.to_peer(&reply, hour, |_| false).is_ok(),
        "an idle ssh session survives an hour"
    );
    // The default is the two-hour floor of RFC 5382: past it the flow is forgotten.
    let beyond = hour + Duration::from_secs(7200);
    assert_eq!(
        e.to_peer(&reply, beyond, |_| false),
        Err(DropReason::Unsolicited)
    );
}

#[test]
fn an_icmpv4_parameter_problem_quoting_a_live_flow_is_delivered() {
    let mut e = engine();
    let t = Instant::now();
    open(&mut e, &tcp4(CLIENT4, 40000, REMOTE4, 443), t);
    let quoted = tcp4(CLIENT4, 40000, REMOTE4, 443);
    let problem = v4(ICMP, REMOTE4, CLIENT4, &icmp(12, 0, 0, &quoted[..28]));
    assert!(e.to_peer(&problem, t, |_| false).is_ok());
    let other = tcp4(CLIENT4, 40001, REMOTE4, 443);
    let stray = v4(ICMP, REMOTE4, CLIENT4, &icmp(12, 0, 0, &other[..28]));
    assert_eq!(
        e.to_peer(&stray, t, |_| false),
        Err(DropReason::Unsolicited)
    );
    // From the peer it passes the filter, as the v6 equivalent does.
    assert!(
        e.from_peer(&v4(ICMP, CLIENT4, REMOTE4, &icmp(12, 0, 0, &quoted[..28])))
            .is_ok()
    );
}
