use super::*;

fn p(s: &str) -> Prefix {
    s.parse().unwrap()
}

/// A trimmed `/proc/net/fib_trie` of a host with a LAN address, a TUN address, Docker's bridge
/// and an AnyIP route (`ip route add local 192.0.2.0/24 dev lo`).
const FIB_TRIE: &str = "\
Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 universe UNICAST
     +-- 10.201.164.0/23 2 0 2
        |-- 10.201.164.0
           /24 link UNICAST
        |-- 10.201.164.1
           /32 host LOCAL
        |-- 10.201.164.255
           /32 link BROADCAST
     +-- 127.0.0.0/8 2 0 2
        +-- 127.0.0.0/31 1 0 0
           |-- 127.0.0.0
              /8 host LOCAL
           |-- 127.0.0.1
              /32 host LOCAL
        |-- 127.255.255.255
           /32 link BROADCAST
Local:
  +-- 0.0.0.0/0 3 0 5
     |-- 100.64.0.1
        /32 host LOCAL
     |-- 172.17.0.1
        /32 host LOCAL
        /16 link UNICAST
     |-- 192.0.2.0
        /24 host LOCAL
     |-- 198.51.100.1
        /32 host ANYCAST
";

/// IPv4: every local, broadcast and anycast entry, the loopback block and an AnyIP range included;
/// unicast routes are not the host's.
#[test]
fn the_ipv4_trie_gives_the_local_broadcast_and_anycast_entries() {
    let mut got = fib_trie(FIB_TRIE);
    got.sort();
    got.dedup();
    let mut want = vec![
        p("10.201.164.1/32"),
        p("10.201.164.255/32"),
        p("127.0.0.0/8"),
        p("127.0.0.1/32"),
        p("127.255.255.255/32"),
        p("100.64.0.1/32"),
        p("172.17.0.1/32"),
        p("192.0.2.0/24"),
        p("198.51.100.1/32"),
    ];
    want.sort();
    assert_eq!(got, want);
}

/// A trimmed `/proc/net/ipv6_route`: loopback, a global and a TUN address (local, flag
/// 0x80000000), a connected route and the default route (not local).
const IPV6_ROUTE: &str = "\
00000000000000000000000000000001 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000017 00000000 80200001       lo
2001067c2e8c00000000000000000053 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000005 00000000 80200001 enp0s31f6
fd000000000000000000000000000001 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000001 00000000 80200001     tun0
fd000000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     tun0
20010db8000000000000000000000000 30 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000001 00000000 80000001       lo
20010db8000100000000000000000000 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000001 00000000 00100001     tun0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000002 00000000 00000003 enp0s31f6
";

/// IPv6: the routes flagged local, a whole local range included, and anycast ones (a router
/// answers its subnet-router anycast address, `2001:db8:1::`, itself); the rest are not the
/// host's.
#[test]
fn the_ipv6_table_gives_the_local_routes() {
    let mut got = ipv6_route(IPV6_ROUTE);
    got.sort();
    let mut want = vec![
        p("2001:db8:1::/128"),
        p("::1/128"),
        p("2001:67c:2e8c::53/128"),
        p("fd00::1/128"),
        p("2001:db8::/48"),
    ];
    want.sort();
    assert_eq!(got, want);
}

/// What does not parse is skipped, never a panic: the files are the kernel's, but a reader
/// may see one cut short.
#[test]
fn a_damaged_table_gives_what_parses() {
    assert!(fib_trie("").is_empty());
    assert!(ipv6_route("").is_empty());
    assert_eq!(
        fib_trie(
            "     |-- 10.0.0.1\n        /32 host LOCAL\n     |-- nonsense\n        /32 host LOCAL\n        /99 host LOCAL\n"
        ),
        [p("10.0.0.1/32")]
    );
    assert!(ipv6_route("zz 80 x\n0000 80\n").is_empty());
}
