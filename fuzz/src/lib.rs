//! The checks behind each cargo-fuzz target, and their seed corpora (docs/fuzzing.md).
//!
//! Every target is a plain function, so it runs under libFuzzer (`cargo fuzz run <target>`,
//! nightly) and also in `cargo test` on stable, which replays every seed and every saved crash
//! in `regressions/<target>/`. A panic is a finding.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use chisel_core::config::Config;
use chisel_core::remote::decode_remote;
use chisel_tunnel::udp::{Encoder, Packet, read_packet};

mod v03;
pub use v03::{
    chain, extensions, identities, l3_packets, mappings_wire, vpn_allow, vpn_flow, vpn_packets,
    vpn_setup,
};

/// libFuzzer's entry-point macro, for `fuzz_targets/`.
pub use libfuzzer_sys::fuzz_target;

/// Every target, by its `fuzz_targets/<name>.rs` name.
pub const TARGETS: [&str; 17] = [
    "remote",
    "config",
    "udp_frames",
    "http_head",
    "authfile",
    "go_regex",
    "extensions",
    "vpn_setup",
    "vpn_flow",
    "vpn_packets",
    "vpn_allow",
    "l3_packets",
    "identities",
    "mappings_wire",
    "chain",
    "control_response",
    "fleet_release",
];

/// Runs `target` on `data`.
pub fn run(target: &str, data: &[u8]) {
    match target {
        "remote" => remote(data),
        "config" => config(data),
        "udp_frames" => udp_frames(data),
        "http_head" => http_head(data),
        "authfile" => authfile(data),
        "go_regex" => go_regex(data),
        "extensions" => extensions(data),
        "vpn_setup" => vpn_setup(data),
        "vpn_flow" => vpn_flow(data),
        "vpn_packets" => vpn_packets(data),
        "vpn_allow" => vpn_allow(data),
        "l3_packets" => l3_packets(data),
        "identities" => identities(data),
        "mappings_wire" => mappings_wire(data),
        "chain" => chain(data),
        "control_response" => control_response(data),
        "fleet_release" => fleet_release(data),
        other => panic!("unknown fuzz target {other}"),
    }
}

/// A remote string (`chisel client` arguments, `R:…`, `socks`, `…/udp`): parsing never panics,
/// and a parsed remote's wire form parses again to the same remote, unless Go's cannot either
/// (`go_cannot_round_trip`). A stdio remote's wire form never carries its local host and port
/// (`Local()` is `stdio`), so those are left out of the comparison (`stdio:.0.1:22.1:22` loses
/// `.0.1`, in Go too).
pub fn remote(data: &[u8]) {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let _ = chisel_core::remote::l4_proto(s);
    if let Ok(r) = decode_remote(s) {
        let wire = r.encode();
        if go_cannot_round_trip(&r) {
            return;
        }
        let again = decode_remote(&wire)
            .unwrap_or_else(|e| panic!("{s:?} parsed, but its wire form {wire:?} did not: {e:?}"));
        let (again, r) = if r.stdio {
            (without_local(again), without_local(r))
        } else {
            (again, r)
        };
        assert_eq!(again, r, "{s:?} -> {wire:?} changed the remote");
    }
}

/// Remotes whose wire form does not read back as the same remote in Go either (each found by
/// the `remote` target, its input kept in `regressions/remote/`).
fn go_cannot_round_trip(r: &chisel_core::remote::Remote) -> bool {
    // A remote with no remote port that is not SOCKS: Go accepts a bare `stdio`, encodes it as
    // `stdio:127.0.0.1:` and then refuses that (`Missing ports`).
    let no_remote_port = r.remote_port.is_empty() && !r.socks;
    // A local host that is one of the words `DecodeRemote` reads at the start of a remote: the
    // wire form starts with the local host, so a forward remote with local host `R` reads back
    // as reverse (`8080/tcp:R:[::]:25` → `R:8080:[::]:25`), and a non-stdio remote with local
    // host `stdio` reads back as stdio (`::2]stdio:0:socks` → `stdio:2:socks`).
    let keyword_local_host =
        (r.local_host == "R" && !r.reverse) || (r.local_host == "stdio" && !r.stdio);
    // A remote host that ends in a protocol suffix (`/tcp`, `/udp`): the wire form writes the
    // host as a bare token, which `DecodeRemote` reads as host and protocol, so the suffix is
    // dropped (`tcp/3/tcp/tcp::53` → host `tcp/3`) or the remote is refused as cross-protocol
    // (`h/udp/tcp:1`).
    let protocol_remote_host = !chisel_core::remote::l4_proto(&r.remote_host).1.is_empty();
    // A local host that ends in a protocol suffix, the same on the other side: the wire form
    // starts with it as a bare token, which `DecodeRemote` reads as a port and protocol
    // (`8080/tcp/tcp::<0/tcp::80/tcp`, local host `8080/tcp` port 80, → `8080/tcp:80:<0:80`,
    // local `0.0.0.0:8080`). A stdio remote's wire form has no local side, so it is not one.
    let protocol_local_host =
        !r.stdio && !chisel_core::remote::l4_proto(&r.local_host).1.is_empty();
    no_remote_port || keyword_local_host || protocol_remote_host || protocol_local_host
}

/// `r` without its local host and port, which a stdio remote's wire form does not carry.
fn without_local(r: chisel_core::remote::Remote) -> chisel_core::remote::Remote {
    chisel_core::remote::Remote {
        local_host: String::new(),
        local_port: String::new(),
        ..r
    }
}

/// The `config` request payload a server receives: decoding never panics, and a decoded
/// config survives an encode-decode round trip unchanged.
pub fn config(data: &[u8]) {
    if let Ok(c) = Config::decode(data) {
        let wire = c.encode();
        assert_eq!(
            Config::decode(wire.as_bytes()).as_ref(),
            Ok(&c),
            "round trip through {wire:?}"
        );
    }
}

/// A UDP channel's gob stream (Go's `udpPacket` frames): decoding never panics, and the packets
/// read re-encode to a stream that decodes to the same packets.
pub fn udp_frames(data: &[u8]) {
    let packets = read_all(data);
    let mut encoder = Encoder::new();
    let wire: Vec<u8> = packets
        .iter()
        .flat_map(|p| encoder.encode(&p.src, &p.payload))
        .collect();
    assert_eq!(read_all(&wire), packets, "re-encoded stream");
}

/// Every packet up to the end of `data`, or up to the first error.
fn read_all(mut data: &[u8]) -> Vec<Packet> {
    let mut packets = Vec::new();
    while let Ok(Some(p)) = ready(read_packet(&mut data)) {
        packets.push(p);
    }
    packets
}

/// The server's HTTP request head reader (PR 105) and parser. The first byte picks how many
/// bytes the connection hands out per read; the rest is what the client sent. The head must end
/// at the first blank line, and every byte after it must reach the WebSocket layer unchanged.
pub fn http_head(data: &[u8]) {
    let Some((&chunk, sent)) = data.split_first() else {
        return;
    };
    let Ok((len, rest)) = ready(chisel_server::fuzzing::read_head(sent, usize::from(chunk))) else {
        return;
    };
    assert!(len <= chisel_tunnel::MAX_HEAD, "head of {len} bytes");
    let blank = sent
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("a head was read without a blank line");
    assert_eq!(
        len,
        blank + 4,
        "the head did not end at the first blank line"
    );
    assert_eq!(rest, &sent[len..], "bytes after the head");
}

/// An `--authfile` (and `--auth user:pass`): parsing never panics, and checking an address
/// against every parsed user never panics.
pub fn authfile(data: &[u8]) {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let _ = chisel_core::users::parse_auth(s);
    if let Ok(users) = chisel_core::users::parse_authfile(s) {
        for user in &users {
            for addr in ["127.0.0.1:80", "R:0.0.0.0:2222", "socks", ""] {
                let _ = user.has_access(addr);
            }
        }
    }
}

/// An authfile address pattern in Go's regexp syntax: translating never panics, and compiling
/// the translation never panics (it may fail, which the authfile reports).
pub fn go_regex(data: &[u8]) {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    if let Some(translated) = chisel_core::fuzzing::go_regex_translate(s) {
        let _ = regex::Regex::new(&translated);
    }
}

/// Polls `fut` once: the readers here are in-memory and never wait.
fn ready<T>(fut: impl Future<Output = T>) -> T {
    match pin!(fut).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("an in-memory read did not complete at once"),
    }
}

const REMOTES: &str = include_str!("../../fixtures/remotes.json");
const CONFIG: &str = include_str!("../../fixtures/config.json");
const UDP: &str = include_str!("../../fixtures/udp.json");
const USERS: &str = include_str!("../../fixtures/users.json");
const RELEASE: &str = include_str!("../../fixtures/fleet_release.json");

/// The seed corpus of `target`, from `fixtures/` (Go's golden data) where it has some.
pub fn seeds(target: &str) -> Vec<Vec<u8>> {
    let json = |s: &str| -> serde_json::Value { serde_json::from_str(s).expect("fixture JSON") };
    let strings = |v: &serde_json::Value, list: &str, field: &str| -> Vec<Vec<u8>> {
        v[list]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|c| c[field].as_str())
            .map(|s| s.as_bytes().to_vec())
            .collect()
    };
    match target {
        "remote" => {
            let v = json(REMOTES);
            let mut seeds = strings(&v, "remotes", "input");
            seeds.extend(strings(&v, "l4proto", "input"));
            seeds
        }
        "config" => strings(&json(CONFIG), "cases", "json"),
        "udp_frames" => {
            let v = json(UDP);
            let streams = v["streams"].as_array().into_iter().flatten();
            let mut seeds = Vec::new();
            for stream in streams {
                seeds.extend(stream["stream_hex"].as_str().map(hex));
                let packets = stream["packets"].as_array().into_iter().flatten();
                seeds.extend(packets.filter_map(|p| p["frame_hex"].as_str()).map(hex));
            }
            seeds
        }
        "http_head" => HEADS
            .iter()
            .flat_map(|head| [1u8, 7, 255].map(|chunk| [&[chunk], *head].concat()))
            .collect(),
        "authfile" => {
            let v = json(USERS);
            let mut seeds = strings(&v, "authfiles", "file");
            seeds.extend(strings(&v, "parse_auth", "input"));
            seeds
        }
        "go_regex" => {
            let v = json(USERS);
            let files = v["authfiles"].as_array().into_iter().flatten();
            files
                .filter_map(|f| f["file"].as_str())
                .filter_map(|f| serde_json::from_str::<serde_json::Value>(f).ok())
                .filter_map(|f| f.as_object().cloned())
                .flat_map(|users| users.into_values())
                .filter_map(|patterns| patterns.as_array().cloned())
                .flatten()
                .filter_map(|p| p.as_str().map(|s| s.as_bytes().to_vec()))
                .collect()
        }
        "control_response" => [
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{}",
            "HTTP/1.1 401 Unauthorized\r\ncontent-length: 61\r\n\r\n{\"error\":{\"code\":\"sign-in-refused\",\"text\":\"sign-in refused\"}}",
            "HTTP/1.0 204 No Content\r\nContent-Length: 0\r\n\r\n",
        ]
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .collect(),
        "fleet_release" => release_seeds(&json(RELEASE)),
        other => v03::seeds(other).unwrap_or_else(|| panic!("unknown fuzz target {other}")),
    }
}

/// Request heads a chisel server sees, each followed by the first bytes of what comes next.
const HEADS: [&[u8]; 4] = [
    b"GET / HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
      Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\
      Sec-WebSocket-Protocol: chisel-v3\r\n\r\n\x82\x05hello",
    b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n",
    b"POST /version HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nbody",
    b"GET / HTTP/1.1\r\nUpgrade: websocket\r\nSec-WebSocket-Protocol: other\r\n\r\n",
];

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex fixture"))
        .collect()
}

/// The control plane's answer to `chisel control login` (crs-jnep.25), read from the network:
/// parsing never panics; an answer over the cap is refused; a parsed one has a final status and
/// a body that is exactly the bytes after its head, as long as its `Content-Length` says.
pub fn control_response(data: &[u8]) {
    const MAX: usize = 4096;
    let Ok(response) = chisel_core::fuzzing::control_response(data, MAX) else {
        return;
    };
    assert!(
        data.len() <= MAX,
        "an answer of {} bytes was read",
        data.len()
    );
    assert!(
        (200..=599).contains(&response.status),
        "status {}",
        response.status
    );
    assert!(
        data.ends_with(&response.body),
        "the body is not the answer's tail"
    );
    let head = &data[..data.len() - response.body.len()];
    assert!(
        head.ends_with(b"\r\n\r\n"),
        "the body does not follow a blank line"
    );
}

/// One part per node of each fixture release, with its view and bare, and one whose proof
/// another node's view would need.
fn release_seeds(fixture: &serde_json::Value) -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for tree in fixture["trees"].as_array().into_iter().flatten() {
        for node in tree["nodes"].as_array().into_iter().flatten() {
            let mut part = serde_json::json!({
                "format": 2, "kind": "release-part", "header": tree["header"],
                "proof": node["proof"], "view": node["view"], "salt": node["salt"],
                "rollout": node["rollout"],
            });
            seeds.push(part.to_string().into_bytes());
            for field in ["view", "salt", "rollout"] {
                part.as_object_mut().map(|p| p.remove(field));
            }
            seeds.push(part.to_string().into_bytes());
        }
    }
    seeds
}

/// A fleet release part (decision 0021 §4), from an admin session or, later, a store: reading it
/// never panics; a part it reads survives its own document unchanged, and its proof walks to a
/// root; verifying it, as the node of its own view would, never panics.
pub fn fleet_release(data: &[u8]) {
    use chisel_core::fleet::release::{self, Expect, MAX_PART_BYTES, Part};
    let _ = release::form(data);
    let Ok(part) = Part::parse(data, MAX_PART_BYTES) else {
        return;
    };
    let document = part.to_json().expect("a part it read writes out");
    assert_eq!(
        Part::parse(&document, MAX_PART_BYTES).as_ref(),
        Ok(&part),
        "the part does not survive its document"
    );
    if let Some(own) = &part.own
        && let Ok(leaf) = release::leaf(&own.salt, &own.view, &own.rollout)
    {
        let _ = release::root_of(&leaf, &part.proof);
    }
    let node = part
        .own
        .as_ref()
        .map_or("SHA256:node", |o| o.view.target.as_str());
    let signers = [String::from("SHA256:admin")];
    let expect = Expect {
        node,
        domain: "chisel.test",
        signers: &signers,
        approvals: 1,
        accepted: None,
        max_release_days: u32::MAX,
        now: part.header.issued,
    };
    let _ = part.verify(&expect);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    /// Every target accepts its seeds, and every crash saved under `regressions/<target>/`
    /// (each a bug fixed with its own test) stays fixed.
    #[test]
    fn seeds_and_regressions_pass_every_target() {
        let regressions = Path::new(env!("CARGO_MANIFEST_DIR")).join("regressions");
        for target in TARGETS {
            let seeds = seeds(target);
            assert!(!seeds.is_empty(), "{target} has no seeds");
            for seed in &seeds {
                run(target, seed);
            }
            if let Ok(saved) = std::fs::read_dir(regressions.join(target)) {
                for file in saved {
                    run(target, &std::fs::read(file.unwrap().path()).unwrap());
                }
            }
        }
    }

    /// crs-1ojn: a local host that ends in a protocol suffix is written bare on the wire,
    /// where `DecodeRemote` reads it as a port and protocol, so Go cannot round-trip it
    /// either (`fixtures/remotes.json`, `local-host-ending-in-a-protocol`).
    #[test]
    fn a_local_host_ending_in_a_protocol_is_one_go_cannot_round_trip() {
        let r = decode_remote("8080/tcp/tcp::<0/tcp::80/tcp").expect("Go accepts it");
        assert_eq!(
            (r.local_host.as_str(), r.local_port.as_str()),
            ("8080/tcp", "80")
        );
        assert!(go_cannot_round_trip(&r), "{r:?}");
    }

    /// The properties are not vacuous: a few cases with known outcomes.
    #[test]
    fn the_properties_see_real_input() {
        assert!(!read_all(&seeds("udp_frames")[0]).is_empty());
        let (len, rest) =
            ready(chisel_server::fuzzing::read_head(HEADS[0], 3)).expect("the upgrade head");
        assert_eq!(&HEADS[0][len..], b"\x82\x05hello");
        assert_eq!(rest, b"\x82\x05hello");
    }
}
