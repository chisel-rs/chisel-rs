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

/// Sums a packet's ICMPv6 checksum with its pseudo-header: zero when it is right.
fn icmpv6_sum(packet: &[u8]) -> u16 {
    let body = &packet[40..];
    let mut bytes = packet[8..40].to_vec();
    bytes.extend_from_slice(&(body.len() as u32).to_be_bytes());
    bytes.extend_from_slice(&[0, 0, 0, 58]);
    bytes.extend_from_slice(body);
    if bytes.len() % 2 == 1 {
        bytes.push(0);
    }
    let mut sum: u32 = bytes
        .chunks(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// A UDP packet from `src` to `dst` with `len` payload bytes (IPv6).
fn udp6(src: &str, dst: &str, len: usize) -> Vec<u8> {
    let addr = |a: &str| a.parse::<std::net::Ipv6Addr>().unwrap().octets();
    let udp_len = (8 + len) as u16;
    let mut p = vec![0x60, 0, 0, 0];
    p.extend_from_slice(&udp_len.to_be_bytes());
    p.extend_from_slice(&[17, 64]);
    p.extend_from_slice(&addr(src));
    p.extend_from_slice(&addr(dst));
    p.extend_from_slice(&1000u16.to_be_bytes());
    p.extend_from_slice(&53u16.to_be_bytes());
    p.extend_from_slice(&udp_len.to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.resize(48 + len, 0xab);
    p
}

/// Decision 0019 §7: a packet over the budget is answered with ICMPv6 "packet too big", to its
/// source, from its destination, quoting it, no bigger than 1280.
#[test]
fn a_packet_over_the_budget_is_answered_with_packet_too_big() {
    let big = udp6("fd00::2", "2001:db8::1", 1400);
    let reply = too_big(&big, 1300).expect("an answer");
    let parsed = parse(&reply).expect("a valid packet");
    assert_eq!(
        parsed.src,
        "2001:db8::1".parse::<std::net::IpAddr>().unwrap()
    );
    assert_eq!(parsed.dst, "fd00::2".parse::<std::net::IpAddr>().unwrap());
    assert_eq!(parsed.icmp, Some((2, 0)));
    assert_eq!(reply.len(), MIN_MTU);
    assert_eq!(&reply[44..48], &1300u32.to_be_bytes());
    assert_eq!(&reply[48..], &big[..MIN_MTU - 48]);
    assert_eq!(icmpv6_sum(&reply), 0);
}

/// RFC 4443 §2.4(e): no error about an ICMPv6 error, nor to a source that is not one host;
/// nor about a packet that does not parse.
#[test]
fn packet_too_big_is_not_sent_about_errors_or_to_no_host() {
    let reply = too_big(&udp6("fd00::2", "2001:db8::1", 1400), 1300).unwrap();
    assert_eq!(too_big(&reply, 1280), None, "about an error");
    assert_eq!(too_big(&udp6("::", "2001:db8::1", 1400), 1300), None);
    assert_eq!(too_big(&udp6("fd00::2", "ff02::1", 1400), 1300), None);
    let mut malformed = vec![0x45u8; 1500];
    malformed[9] = 17;
    assert_eq!(too_big(&malformed, 1300), None);
}

/// A UDP packet from `src` to `dst` with `len` payload bytes (IPv4, don't fragment).
fn udp4_sized(src: Ipv4Addr, dst: Ipv4Addr, len: usize) -> Vec<u8> {
    let mut u = Vec::new();
    u.extend(1000u16.to_be_bytes());
    u.extend(53u16.to_be_bytes());
    u.extend(((8 + len) as u16).to_be_bytes());
    u.extend([0, 0]);
    u.resize(8 + len, 0xab);
    v4(UDP, src, dst, &u)
}

/// The Internet checksum over `bytes`: zero when the checksum in them is right.
fn sum(bytes: &[u8]) -> u16 {
    let mut total: u32 = bytes
        .chunks(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], *w.get(1).unwrap_or(&0)])))
        .sum();
    while total > 0xffff {
        total = (total & 0xffff) + (total >> 16);
    }
    !(total as u16)
}

/// Decision 0019 §2, §7 (slice L4): an IPv4 packet over the budget is answered with ICMP
/// "fragmentation needed" (type 3, code 4) and the next-hop MTU (RFC 1191), from its destination
/// to its source, quoting as much of it as 576 bytes hold, every checksum right.
#[test]
fn an_ipv4_packet_over_the_budget_is_answered_with_fragmentation_needed() {
    let big = udp4_sized(CLIENT4, REMOTE4, 1400);
    let reply = too_big(&big, 1300).expect("an answer");
    let parsed = parse(&reply).expect("a valid packet");
    assert_eq!(parsed.src, IpAddr::V4(REMOTE4));
    assert_eq!(parsed.dst, IpAddr::V4(CLIENT4));
    assert_eq!(parsed.icmp, Some((3, 4)));
    assert_eq!(reply.len(), 576);
    assert_eq!(&reply[26..28], &1300u16.to_be_bytes());
    assert_eq!(&reply[28..], &big[..576 - 28]);
    assert_eq!(sum(&reply[..20]), 0, "the header checksum");
    assert_eq!(sum(&reply[20..]), 0, "the ICMP checksum");
}

/// RFC 1191 (crs-rqvn review): "fragmentation needed" answers only a packet that asked not to
/// be fragmented. One without DF is dropped unanswered: decision 0019 never fragments an inner
/// packet across datagrams (§2), and an error would tell its sender nothing it asked about.
#[test]
fn an_ipv4_packet_without_dont_fragment_is_dropped_unanswered() {
    let mut big = udp4_sized(CLIENT4, REMOTE4, 1400);
    big[6..8].copy_from_slice(&0u16.to_be_bytes());
    assert_eq!(too_big(&big, 1300), None);
}

/// RFC 1122 §3.2.2: no ICMP error about an ICMP error, nor to or from an address that is not
/// one host.
#[test]
fn fragmentation_needed_is_not_sent_about_errors_or_to_no_host() {
    let reply = too_big(&udp4_sized(CLIENT4, REMOTE4, 1400), 1300).unwrap();
    assert_eq!(too_big(&reply, 1280), None, "about an error");
    for (src, dst) in [
        (Ipv4Addr::UNSPECIFIED, REMOTE4),
        (Ipv4Addr::BROADCAST, REMOTE4),
        (Ipv4Addr::new(224, 0, 0, 1), REMOTE4),
        (CLIENT4, Ipv4Addr::BROADCAST),
        (CLIENT4, Ipv4Addr::new(239, 1, 1, 1)),
    ] {
        assert_eq!(
            too_big(&udp4_sized(src, dst, 1400), 1300),
            None,
            "{src} -> {dst}"
        );
    }
}

/// RFC 8201 §4: a host ignores an MTU under 1280, so none is announced: the packet is dropped.
#[test]
fn packet_too_big_never_announces_less_than_the_minimum() {
    let big = udp6("fd00::2", "2001:db8::1", 1400);
    assert_eq!(too_big(&big, 1279), None);
    assert!(too_big(&big, 1280).is_some());
}

/// RFC 4443 §2.4(f): the errors a node writes are rate-limited.
#[test]
fn icmp_errors_are_rate_limited() {
    let start = Instant::now();
    let mut limit = ErrorLimit::new(start);
    for _ in 0..ErrorLimit::BURST {
        assert!(limit.allow(start));
    }
    assert!(!limit.allow(start), "the burst is spent");
    let later = start + Duration::from_secs(1) / ErrorLimit::PER_SECOND;
    assert!(limit.allow(later), "one is back");
    assert!(!limit.allow(later));
    let rested = start + Duration::from_secs(3600);
    let allowed = (0..1000).filter(|_| limit.allow(rested)).count();
    assert_eq!(allowed, ErrorLimit::BURST as usize, "no more than a burst");
}

// ---- slice L5: the node's policy per packet (§6.4 to §6.6) ----

/// A node's own files, for the tests: what the peer may reach, the node's own addresses,
/// and the ports (0 for an echo) the network may start flows to.
#[derive(Default)]
struct Rules {
    allow: Vec<Prefix>,
    own: Vec<IpAddr>,
    inbound: Vec<u16>,
    asked: usize,
    /// What the next packet finds changed in the session's limits (a reload).
    limits: Option<SessionLimits>,
}

impl Policy for Rules {
    fn allow(&mut self, packet: &Parsed) -> Result<(), DropReason> {
        self.asked += 1;
        if self.own.contains(&packet.dst) {
            return Err(DropReason::Internal);
        }
        match self.allow.iter().any(|p| p.contains(packet.dst)) {
            true => Ok(()),
            false => Err(DropReason::Denied),
        }
    }

    fn inbound(&mut self, packet: &Parsed) -> bool {
        self.asked += 1;
        self.inbound.contains(&packet.dst_port)
    }

    fn limits(&mut self) -> Option<SessionLimits> {
        self.limits.take()
    }
}

const SERVER4: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 1);

fn rules() -> Rules {
    Rules {
        allow: vec![
            "93.184.216.0/24".parse().unwrap(),
            "2606:2800::/32".parse().unwrap(),
        ],
        own: vec![IpAddr::V4(SERVER4)],
        ..Rules::default()
    }
}

#[test]
fn a_reply_is_the_packet_reversed() {
    let out = parsed(&tcp4(CLIENT4, 40000, REMOTE4, 443));
    let back = parsed(&tcp4(REMOTE4, 443, CLIENT4, 40000));
    let r = out.reversed();
    assert_eq!(
        (r.src, r.dst, r.src_port, r.dst_port, r.proto),
        (back.src, back.dst, back.src_port, back.dst_port, back.proto)
    );
    let request = parsed(&v4(ICMP, CLIENT4, REMOTE4, &icmp(8, 0, 77, b"")));
    let reply = parsed(&v4(ICMP, REMOTE4, CLIENT4, &icmp(0, 0, 77, b"")));
    let r = request.reversed();
    assert_eq!((r.src_port, r.dst_port), (reply.src_port, reply.dst_port));
    assert_eq!(r.icmp, request.icmp, "the type is kept");
    assert_eq!(r.quoted, None);
}

/// Check 4: a destination the policy allows passes and opens its flow; one it does not is
/// dropped with the policy's reason, counted, and opens nothing.
#[test]
fn the_policy_decides_each_destination_and_only_an_allowed_one_opens_a_flow() {
    let (mut e, mut r, t) = (engine(), rules(), Instant::now());
    let out = tcp4(CLIENT4, 40000, REMOTE4, 443);
    assert!(e.admit_from_peer(&out, t, &mut r).is_ok());
    assert!(
        e.admit_to_peer(&tcp4(REMOTE4, 443, CLIENT4, 40000), t, &mut r)
            .is_ok()
    );
    let elsewhere = Ipv4Addr::new(8, 8, 8, 8);
    assert_eq!(
        e.admit_from_peer(&udp4(CLIENT4, 5000, elsewhere, 53), t, &mut r),
        Err(DropReason::Denied)
    );
    assert_eq!(
        e.admit_to_peer(&udp4(elsewhere, 53, CLIENT4, 5000), t, &mut r),
        Err(DropReason::Unsolicited)
    );
    assert_eq!(
        e.admit_from_peer(&tcp4(CLIENT4, 40001, SERVER4, 22), t, &mut r),
        Err(DropReason::Internal),
        "an address of the node itself, inside allow"
    );
    assert_eq!(e.counters().dropped(DropReason::Denied), 1);
    assert_eq!(e.counters().dropped(DropReason::Internal), 1);
    assert_eq!(e.counters().from_peer, 1);
    assert_eq!(e.counters().to_peer, 1);
}

/// Checks 1 to 3 come first: the policy is not asked about a packet they drop.
#[test]
fn the_policy_is_asked_only_about_a_packet_the_header_checks_pass() {
    let (mut e, mut r, t) = (engine(), rules(), Instant::now());
    let spoofed = tcp4(Ipv4Addr::new(10, 8, 0, 9), 1, REMOTE4, 443);
    assert_eq!(
        e.admit_from_peer(&spoofed, t, &mut r),
        Err(DropReason::Spoofed)
    );
    let gre = v4(47, CLIENT4, REMOTE4, &[0; 8]);
    assert_eq!(
        e.admit_from_peer(&gre, t, &mut r),
        Err(DropReason::Protocol)
    );
    assert_eq!(
        e.admit_to_peer(&[0x45], t, &mut r),
        Err(DropReason::Malformed)
    );
    assert_eq!(r.asked, 0);
}

/// A reload applies to the next packet, both ways: once `allow` no longer covers the remote
/// end of a live flow, neither its packets nor its replies pass.
#[test]
fn a_narrowed_allow_stops_a_live_flow_both_ways() {
    let (mut e, mut r, t) = (engine(), rules(), Instant::now());
    let out = udp4(CLIENT4, 5000, REMOTE4, 53);
    let back = udp4(REMOTE4, 53, CLIENT4, 5000);
    assert!(e.admit_from_peer(&out, t, &mut r).is_ok());
    assert!(e.admit_to_peer(&back, t, &mut r).is_ok());
    r.allow.clear();
    assert_eq!(e.admit_from_peer(&out, t, &mut r), Err(DropReason::Denied));
    assert_eq!(e.admit_to_peer(&back, t, &mut r), Err(DropReason::Denied));
    // An ICMP error about the flow is still the flow's own business.
    let quoted = udp4(CLIENT4, 5000, REMOTE4, 53);
    let unreachable = v4(ICMP, REMOTE4, CLIENT4, &icmp(3, 3, 0, &quoted));
    assert!(e.admit_to_peer(&unreachable, t, &mut r).is_ok());
}

/// Check 5: the network starts a flow toward the peer only when `inbound` permits it; then the
/// peer's replies pass though its `allow` does not cover the remote end, until `inbound` is
/// withdrawn.
#[test]
fn an_inbound_rule_lets_the_network_start_a_flow_and_the_peer_answer_it() {
    let (mut e, mut r, t) = (engine(), rules(), Instant::now());
    let caller = Ipv4Addr::new(192, 0, 2, 7);
    let syn = tcp4(caller, 51000, CLIENT4, 22);
    let answer = tcp4(CLIENT4, 22, caller, 51000);
    assert_eq!(
        e.admit_to_peer(&syn, t, &mut r),
        Err(DropReason::Unsolicited)
    );
    assert_eq!(
        e.admit_from_peer(&answer, t, &mut r),
        Err(DropReason::Denied)
    );
    r.inbound = vec![22];
    assert!(e.admit_to_peer(&syn, t, &mut r).is_ok());
    assert!(e.admit_from_peer(&answer, t, &mut r).is_ok());
    // The peer's answer opened no flow of its own: a later packet to that address on
    // another port is judged by `allow`.
    let other = tcp4(CLIENT4, 22, caller, 51001);
    assert_eq!(
        e.admit_from_peer(&other, t, &mut r),
        Err(DropReason::Denied)
    );
    // An ICMP error the peer sends about the network's flow passes too, but only to the
    // flow's other end: quoting the flow does not carry an error anywhere else.
    let unreachable = v4(ICMP, CLIENT4, caller, &icmp(3, 3, 0, &syn));
    assert!(e.admit_from_peer(&unreachable, t, &mut r).is_ok());
    let metadata = Ipv4Addr::new(169, 254, 169, 254);
    let misdirected = v4(ICMP, CLIENT4, metadata, &icmp(3, 3, 0, &syn));
    assert!(e.admit_from_peer(&misdirected, t, &mut r).is_err());
    let at_the_node = v4(ICMP, CLIENT4, SERVER4, &icmp(3, 3, 0, &syn));
    assert!(e.admit_from_peer(&at_the_node, t, &mut r).is_err());
    r.inbound.clear();
    assert_eq!(
        e.admit_from_peer(&answer, t, &mut r),
        Err(DropReason::Denied)
    );
    assert!(
        e.admit_from_peer(&unreachable, t, &mut r).is_err(),
        "an error about a flow the rule no longer permits"
    );
    assert_eq!(
        e.admit_to_peer(&syn, t, &mut r),
        Err(DropReason::Unsolicited)
    );
}

/// An echo request from the network is a flow like any other: `inbound` lets it in, and the
/// Check 5: an ICMP error about the peer's reply in a flow the network started (a router's
/// "fragmentation needed" for the answer of an inbound SSH session) reaches the peer while the
/// `inbound` rule holds, so path-MTU discovery works for it; an error about any other reply
/// does not.
#[test]
fn an_error_about_the_peers_reply_in_an_inbound_flow_reaches_the_peer() {
    let (mut e, mut r, t) = (engine(), rules(), Instant::now());
    let caller = Ipv4Addr::new(192, 0, 2, 7);
    let router = Ipv4Addr::new(198, 51, 100, 9);
    r.inbound = vec![22];
    let syn = tcp4(caller, 51000, CLIENT4, 22);
    assert!(e.admit_to_peer(&syn, t, &mut r).is_ok());
    let answer = tcp4(CLIENT4, 22, caller, 51000);
    assert!(e.admit_from_peer(&answer, t, &mut r).is_ok());
    let too_big = v4(ICMP, router, CLIENT4, &icmp(3, 4, 1400, &answer));
    assert!(e.admit_to_peer(&too_big, t, &mut r).is_ok());
    let stranger = tcp4(CLIENT4, 22, caller, 51001);
    let about_a_stranger = v4(ICMP, router, CLIENT4, &icmp(3, 4, 1400, &stranger));
    assert_eq!(
        e.admit_to_peer(&about_a_stranger, t, &mut r),
        Err(DropReason::Unsolicited)
    );
    r.inbound.clear();
    assert_eq!(
        e.admit_to_peer(&too_big, t, &mut r),
        Err(DropReason::Unsolicited),
        "an error about a flow the rule no longer permits"
    );
}

/// peer's echo reply out.
#[test]
fn an_inbound_rule_lets_the_network_ping_the_peer() {
    let (mut e, mut r, t) = (engine(), rules(), Instant::now());
    let caller = Ipv4Addr::new(192, 0, 2, 7);
    r.inbound = vec![0];
    let request = v4(ICMP, caller, CLIENT4, &icmp(8, 0, 9, b"hi"));
    let reply = v4(ICMP, CLIENT4, caller, &icmp(0, 0, 9, b"hi"));
    assert!(e.admit_to_peer(&request, t, &mut r).is_ok());
    assert!(e.admit_from_peer(&reply, t, &mut r).is_ok());
    let wrong_id = v4(ICMP, CLIENT4, caller, &icmp(0, 0, 10, b"hi"));
    assert_eq!(
        e.admit_from_peer(&wrong_id, t, &mut r),
        Err(DropReason::Denied)
    );
}

/// The flows the network starts are bounded by the same cap as the peer's own.
#[test]
fn flows_the_network_starts_are_bounded_too() {
    let (mut e, mut r, t) = (small(2), rules(), Instant::now());
    r.inbound = vec![22];
    let caller = Ipv4Addr::new(192, 0, 2, 7);
    for port in 1..=50 {
        assert!(
            e.admit_to_peer(&tcp4(caller, port, CLIENT4, 22), t, &mut r)
                .is_ok()
        );
    }
    r.inbound.clear();
    let answered = (1..=50)
        .filter(|port| {
            e.admit_from_peer(&tcp4(CLIENT4, 22, caller, *port), t, &mut r)
                .is_ok()
        })
        .count();
    assert_eq!(answered, 0, "inbound withdrawn");
    r.inbound = vec![22];
    let answered = (1..=50)
        .filter(|port| {
            e.admit_from_peer(&tcp4(CLIENT4, 22, caller, *port), t, &mut r)
                .is_ok()
        })
        .count();
    assert_eq!(answered, 2, "the two newest are kept");
}

/// §6.3: a reload of `vpn.protocols` applies to the next packet.
#[test]
fn the_sessions_protocols_change_with_a_reload() {
    let (mut e, mut r, t) = (engine(), rules(), Instant::now());
    let gre = v4(47, CLIENT4, REMOTE4, &[0; 8]);
    assert_eq!(
        e.admit_from_peer(&gre, t, &mut r),
        Err(DropReason::Protocol)
    );
    e.set_protocols(Protocols::with_extra(&[47]));
    assert!(e.admit_from_peer(&gre, t, &mut r).is_ok());
    e.set_protocols(Protocols::default());
    assert_eq!(
        e.admit_from_peer(&gre, t, &mut r),
        Err(DropReason::Protocol)
    );
}

/// A reload of the limits applies to the very next packet: the engine asks the policy before
/// it judges each one.
#[test]
fn a_reload_of_the_limits_applies_to_the_next_packet() {
    let (mut e, mut r, t) = (engine(), rules(), Instant::now());
    let gre = v4(47, CLIENT4, REMOTE4, &[0; 8]);
    assert_eq!(
        e.admit_from_peer(&gre, t, &mut r),
        Err(DropReason::Protocol)
    );
    r.limits = Some(SessionLimits {
        protocols: Protocols::with_extra(&[47]),
        rate: Some(rate(Some(1), None)),
    });
    assert!(e.admit_from_peer(&gre, t, &mut r).is_ok());
    assert_eq!(
        e.admit_from_peer(&gre, t, &mut r),
        Err(DropReason::RateLimited)
    );
    r.limits = Some(SessionLimits::default());
    assert_eq!(
        e.admit_from_peer(&gre, t, &mut r),
        Err(DropReason::Protocol)
    );
}

// ---- the rate (§6.6) ----

fn rate(packets: Option<u64>, bytes: Option<u64>) -> Rate {
    Rate { packets, bytes }
}

#[test]
fn a_bucket_passes_a_seconds_burst_then_the_rate() {
    let t = Instant::now();
    let mut b = Bucket::new(rate(Some(10), None), t);
    assert_eq!((0..20).filter(|_| b.take(100, t)).count(), 10);
    assert!(!b.take(100, t + Duration::from_millis(50)));
    assert!(
        b.take(100, t + Duration::from_millis(100)),
        "one more after a tenth"
    );
    let later = t + Duration::from_secs(60);
    assert_eq!(
        (0..20).filter(|_| b.take(100, later)).count(),
        10,
        "never more than a burst"
    );
}

#[test]
fn a_bucket_counts_bytes_and_a_refused_packet_takes_nothing() {
    let t = Instant::now();
    let mut b = Bucket::new(rate(None, Some(1000)), t);
    assert!(b.take(600, t));
    assert!(!b.take(600, t), "over the second's bytes");
    assert!(b.take(400, t), "the refused packet took nothing");
    assert!(!b.take(1, t));
    let mut both = Bucket::new(rate(Some(2), Some(1_000_000)), t);
    assert!(both.take(10, t) && both.take(10, t));
    assert!(!both.take(10, t), "the packet rate binds first");
}

#[test]
fn the_rate_applies_both_ways_and_a_reload_changes_it() {
    let (mut e, mut r, t) = (engine(), rules(), Instant::now());
    let out = udp4(CLIENT4, 5000, REMOTE4, 53);
    let back = udp4(REMOTE4, 53, CLIENT4, 5000);
    assert!(e.admit_from_peer(&out, t, &mut r).is_ok());
    e.set_rate(Some(rate(Some(3), None)), t);
    let passed = (0..10)
        .filter(|_| e.admit_from_peer(&out, t, &mut r).is_ok())
        .count();
    assert_eq!(passed, 3);
    assert_eq!(e.counters().dropped(DropReason::RateLimited), 7);
    let passed = (0..10)
        .filter(|_| e.admit_to_peer(&back, t, &mut r).is_ok())
        .count();
    assert_eq!(passed, 3, "each direction has its own bucket");
    // The same rate again keeps the bucket: a reload is not a refill.
    e.set_rate(Some(rate(Some(3), None)), t);
    assert_eq!(
        e.admit_from_peer(&out, t, &mut r),
        Err(DropReason::RateLimited)
    );
    e.set_rate(None, t);
    assert!((0..100).all(|_| e.admit_from_peer(&out, t, &mut r).is_ok()));
}

// ---- the drop log (§6.6) ----

#[test]
fn the_drop_log_speaks_at_most_once_an_interval_and_counts_the_rest() {
    let mut log = DropLog::default();
    let t = Instant::now();
    let first = log
        .notice(DropReason::Denied, t)
        .expect("the first drop is said");
    assert!(first.contains("not-allowed"), "{first}");
    for i in 1..=5 {
        let at = t + Duration::from_secs(i);
        assert_eq!(log.notice(DropReason::Spoofed, at), None);
    }
    let next = log
        .notice(DropReason::Internal, t + policy::DROP_LOG_INTERVAL)
        .expect("an interval later");
    assert!(next.contains("internal-address"), "{next}");
    assert!(next.contains("5 more"), "{next}");
    assert_eq!(
        log.notice(DropReason::Denied, t + policy::DROP_LOG_INTERVAL),
        None
    );
}
