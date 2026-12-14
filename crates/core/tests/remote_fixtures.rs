//! Drives `chisel_core::remote` from `fixtures/remotes.json` (schema in `fixtures/README.md`).

use chisel_core::remote::{decode_remote, l4_proto};
use serde_json::Value;

fn fixture() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/remotes.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(v["schema"], "chisel-rs/remotes/v1");
    v
}

#[test]
fn l4proto_cases() {
    let fx = fixture();
    let cases = fx["l4proto"].as_array().unwrap();
    assert!(!cases.is_empty());
    for c in cases {
        let input = c["input"].as_str().unwrap();
        let (head, proto) = l4_proto(input);
        assert_eq!(head, c["head"].as_str().unwrap(), "head of {input:?}");
        assert_eq!(proto, c["proto"].as_str().unwrap(), "proto of {input:?}");
    }
}

fn remote_cases() -> Vec<Value> {
    let cases = fixture()["remotes"].as_array().unwrap().clone();
    assert!(!cases.is_empty());
    cases
}

fn str_field<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key]
        .as_str()
        .unwrap_or_else(|| panic!("missing string {key} in {v}"))
}

fn bool_field(v: &Value, key: &str) -> bool {
    v[key]
        .as_bool()
        .unwrap_or_else(|| panic!("missing bool {key} in {v}"))
}

/// Coarse feature groups, so the parser can grow one group at a time.
fn group(case: &Value) -> &'static str {
    let Some(p) = case.get("parsed") else {
        return if str_field(case, "error") == "Invalid host" {
            "error-host"
        } else {
            "error"
        };
    };
    if bool_field(p, "socks") || bool_field(p, "stdio") {
        "socks-stdio"
    } else if bool_field(p, "reverse") || str_field(p, "remote_proto") == "udp" {
        "reverse-udp"
    } else {
        "forward-tcp"
    }
}

fn check_case(case: &Value) {
    let name = str_field(case, "name");
    let input = str_field(case, "input");
    let got = decode_remote(input);
    if let Some(want) = case.get("error") {
        let err = got.expect_err(&format!("{name}: {input:?} should fail"));
        assert_eq!(
            err.to_string(),
            want.as_str().unwrap(),
            "{name}: error for {input:?}"
        );
        return;
    }
    let r = got.unwrap_or_else(|e| panic!("{name}: {input:?} should parse, got error {e}"));
    let p = &case["parsed"];
    let at = format!("{name}: {input:?}");
    assert_eq!(r.local_host, str_field(p, "local_host"), "{at} local_host");
    assert_eq!(r.local_port, str_field(p, "local_port"), "{at} local_port");
    assert_eq!(
        r.local_proto,
        str_field(p, "local_proto"),
        "{at} local_proto"
    );
    assert_eq!(
        r.remote_host,
        str_field(p, "remote_host"),
        "{at} remote_host"
    );
    assert_eq!(
        r.remote_port,
        str_field(p, "remote_port"),
        "{at} remote_port"
    );
    assert_eq!(
        r.remote_proto,
        str_field(p, "remote_proto"),
        "{at} remote_proto"
    );
    assert_eq!(r.socks, bool_field(p, "socks"), "{at} socks");
    assert_eq!(r.udpsocks, bool_field(p, "udpsocks"), "{at} udpsocks");
    assert_eq!(r.reverse, bool_field(p, "reverse"), "{at} reverse");
    assert_eq!(r.stdio, bool_field(p, "stdio"), "{at} stdio");
    let d = &case["derived"];
    assert_eq!(r.encode(), str_field(d, "encode"), "{at} encode");
    assert_eq!(r.to_string(), str_field(d, "string"), "{at} string");
    assert_eq!(r.local(), str_field(d, "local"), "{at} local");
    assert_eq!(r.remote(), str_field(d, "remote"), "{at} remote");
    assert_eq!(r.user_addr(), str_field(d, "user_addr"), "{at} user_addr");
}

fn check_group(want: &str) {
    let cases: Vec<_> = remote_cases()
        .into_iter()
        .filter(|c| group(c) == want)
        .collect();
    assert!(!cases.is_empty(), "no cases in group {want}");
    for c in &cases {
        check_case(c);
    }
}

#[test]
fn forward_tcp_cases() {
    check_group("forward-tcp");
}

#[test]
fn reverse_and_udp_cases() {
    check_group("reverse-udp");
}

#[test]
fn socks_udpsocks_and_stdio_cases() {
    check_group("socks-stdio");
}

#[test]
fn structural_error_cases() {
    check_group("error");
}

#[test]
fn invalid_host_cases() {
    check_group("error-host");
}

#[test]
fn every_fixture_case_is_in_a_group() {
    let all = remote_cases();
    let total = all.len();
    let grouped: usize = [
        "forward-tcp",
        "reverse-udp",
        "socks-stdio",
        "error",
        "error-host",
    ]
    .iter()
    .map(|g| all.iter().filter(|c| group(c) == *g).count())
    .sum();
    assert_eq!(grouped, total);
    all.iter().for_each(check_case);
}

/// `decode(encode(r)) == r` for every successfully parsed fixture: `Encode` is the
/// canonical form the client sends to the server, which parses it again. The one exception
/// is a remote Go cannot round-trip either: when the fixtures record Go reading its encode
/// form as a different remote (`local-host-ending-in-a-protocol-wire-form`), the re-parse
/// must read it as Go does.
#[test]
fn encode_round_trips() {
    let all = remote_cases();
    for case in all.iter().filter(|c| c.get("parsed").is_some()) {
        let name = str_field(case, "name");
        let first = decode_remote(str_field(case, "input")).unwrap();
        let wire = first.encode();
        let go_reads_otherwise = all
            .iter()
            .find(|w| str_field(w, "input") == wire && w.get("parsed") != case.get("parsed"));
        if let Some(go) = go_reads_otherwise {
            check_case(go);
            continue;
        }
        let again = decode_remote(&wire)
            .unwrap_or_else(|e| panic!("{name}: encoded {wire:?} fails to parse: {e}"));
        assert_eq!(again, first, "{name}");
        assert_eq!(again.encode(), wire, "{name}");
    }
}

/// Deterministic mutation fuzz: whatever the input, parsing and formatting return instead
/// of panicking. (Accepted remotes need not re-parse: like Go, `stdio` alone is accepted
/// and encodes to `stdio:127.0.0.1:`.)
#[test]
fn arbitrary_inputs_never_panic() {
    const ALPHABET: &[&str] = &[
        "R:", ":", "[", "]", "/", "udp", "tcp", "/UDP", "socks", "udpsocks", "stdio", "80", "0",
        "-1", "65536", "a", "host", "::1", "%", "%zz", "@", " ", "\\x01", "示", "#", "?", "..",
    ];
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..20_000 {
        let n = (next() % 7) as usize;
        let input: String = (0..n)
            .map(|_| ALPHABET[(next() % ALPHABET.len() as u64) as usize])
            .collect();
        if let Ok(r) = decode_remote(&input) {
            let _ = (
                r.encode(),
                r.to_string(),
                r.local(),
                r.remote(),
                r.user_addr(),
            );
        }
    }
}

/// Go quirk (verified against `DecodeRemote`): a bare `stdio` has no remote and is accepted.
#[test]
fn bare_stdio_is_accepted_like_go() {
    for input in ["stdio", "stdio:"] {
        let r = decode_remote(input).unwrap();
        assert_eq!(r.encode(), "stdio:127.0.0.1:");
        assert_eq!(r.to_string(), "stdio=>");
    }
}

/// Go 1.27's `net/url` accepts a bracketed host only if it is an IPv6 address, so these
/// remotes are `Invalid host` in Go (checked against `DecodeRemote`). The first one was found
/// by the `remote` fuzz target.
#[test]
fn bracketed_hosts_must_be_ipv6_addresses_like_go() {
    for input in [
        "R[::gg:[:.o:]:3",
        "R:3:[:.o:]:3",
        "3000:[abc]:80",
        "3000:[1.2.3.4]:80",
    ] {
        let err = decode_remote(input).expect_err(input);
        assert_eq!(err.to_string(), "Invalid host", "{input}");
    }
    let r = decode_remote("3000:[::1]:80").unwrap();
    assert_eq!(r.remote(), "[::1]:80");
}
