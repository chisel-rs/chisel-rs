# Fuzzing

chisel-rs parses input it does not control: remote strings from the command line and from
`config` requests, the `config` JSON a server receives, UDP frames from a peer, HTTP request heads
from anyone who connects, authfiles, and Go-syntax regexes inside them; and, with `--extended`,
the v0.3 formats: the extension offer and answer, the VPN's requests, flows and frames, the
identities file, `vpn.allow` entries, dynamic-mapping requests and `--chain` files. The `fuzz/`
crate has one [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) (libFuzzer) target for each.

| Target | Input | What must hold |
|---|---|---|
| `remote` | a remote string | never panics; a parsed remote's wire form (`Remote::encode`) parses back to the same remote, except the cases where Go's wire form does not round-trip either (listed on `go_cannot_round_trip` in `fuzz/src/lib.rs`, each with its input in `fuzz/regressions/remote/`) |
| `config` | `config` request JSON | never panics; a decoded config survives `encode` then `decode` unchanged |
| `udp_frames` | a UDP channel's gob stream | never panics; the packets read re-encode to a stream that decodes to the same packets |
| `http_head` | first byte: bytes per read (`0` reads as `1`); the rest: what a client sent | never panics; the head ends at the first blank line, and every byte after it reaches the WebSocket layer unchanged, whatever the read size (the reader from PR 105) |
| `authfile` | an authfile (also tried as `--auth user:pass`) | never panics, including access checks against every parsed user |
| `go_regex` | an authfile address pattern | translating from Go syntax, and compiling the result, never panics |
| `extensions` | a `ChiselRsExtensions` offer or answer (0005) | never panics; an offer survives serde; the server's answer to it accepts only what both sides implement, nothing with wire names without a domain, and the client reads it back as exactly what was agreed |
| `vpn_setup` | a `vpn-setup@D` request or reply (0007 §2.1) | never panics; survives serde; the MTU granted is within 1280..=1400; the routes granted are each covered by the policy, sorted and unique |
| `vpn_flow` | a `vpn-tcp@D` / `vpn-udp@D` open's extra data (0007 §2.3) | never panics; survives serde; a policy of `0.0.0.0/0` and `::/0` never allows a flow to a loopback, link-local or unspecified address |
| `vpn_packets` | byte 0: bytes per read; bytes 1-2: the MTU; the rest: a packet-channel stream (§2.2) and a `vpn-udp` datagram stream | never panics; the packets and datagrams read do not depend on how the stream is cut into reads; each packet is within 20..=MTU; they re-encode to a stream that reads as the same packets; inspecting a packet and reading it as an echo never panics, and an echo request survives its own encoding |
| `vpn_allow` | a `vpn.allow` entry (`10.1.2.3/32:443/tcp`) | never panics; a parsed entry prints and parses back to itself; alone in a policy it never lets an internal address (loopback, link-local, unspecified, IPv4-mapped included) through unless its prefix lies wholly within that block, and a limited entry never opens a whole host to packets |
| `l3_packets` | a run of packets, each a length byte (top bit: toward the peer) and its bytes (0019 §6) | never panics; a parsed header lies inside the packet; every packet is counted once, as a pass or a drop; a packet from the peer that passes has an assigned source; the flow table stays within its cap; the mirror of a TCP or UDP packet the peer opened is delivered; through all of §6 (an `allow`, a `reach` rule, a rate), a packet from the peer that passes never goes to the node's own address |
| `identities` | an `--identities` file | never panics, `mappings` and `vpn` entries included; each identity has a name without `:` and keys no other identity has; each VPN resolver is within its `allow`; the internal-address rule as for `vpn_allow` |
| `mappings_wire` | a mapping request, reply or `mapping-conn` open (0011 §4) | never panics; survives serde; an id that validates is 1 to 64 safe bytes |
| `control_response` | the control plane's answer to `chisel control login` (0023 §4, crs-jnep.25) | never panics; an answer over the 4 KiB cap is refused; a parsed answer has a status 200 to 599 and a body that is exactly what follows its blank line, as long as its single `Content-Length` says (chunked and unframed answers are refused) |
| `fleet_release` | a fleet release part (0021 §4) | never panics; a part it reads survives its own canonical document unchanged; its leaf and proof walk to a root and verifying it never panics; a document over the cap or a proof over 32 steps is refused before it is read further |
| `chain` | a `--chain @file` (0012 §1) | never panics; a chain it accepts has 1 to 16 hops (the reader is compiled in from `crates/cli/src/cmd/`) |

Seeds come from `fixtures/`, the golden data generated from Go (`remotes.json`, `config.json`,
`udp.json`, `users.json`), plus a few typical request heads for `http_head`. The v0.3 targets
have no Go original, so their seeds are written by hand in `seeds()`: a valid input of each shape
and a few that are refused.

The checks live in `fuzz/src/lib.rs` as plain functions. The `fuzz_targets/` files only hand
them to libFuzzer, so the same checks also run in an ordinary `cargo test`.

## Running locally (a few seconds)

The fuzzers themselves need nightly and cargo-fuzz:

```sh
rustup toolchain install nightly
cargo install cargo-fuzz
cd fuzz
cargo run --example seed                      # writes corpus/<target>/ from fixtures/
cargo +nightly fuzz run http_head -- -max_total_time=10
```

Keep local runs short (seconds): long runs belong on GitHub-hosted runners (below), not on a
shared laptop.

Without nightly, `cargo test` in `fuzz/` replays every seed and every saved crash through every
target on stable. That is what a pull request runs first.

## In CI

`.github/workflows/rust.yml` (pull requests: jobs `fuzz-replay`, `fuzz-build`, which builds every instrumented target once, and `fuzz`, one per target, which runs the built binary) and `.github/workflows/nightly.yml` (job `fuzz-long`), on GitHub-hosted runners only.

**Pull requests** that touch `crates/core`, `crates/tunnel`, `crates/server`, `vendor/`, `fixtures/`
or `fuzz/` get:

- **a deterministic, blocking check**:
  - the stable replay (`cargo fmt`, `clippy` and `cargo test` in `fuzz/`);
  - then, per target, the instrumented build replaying its seeds and `fuzz/regressions/<target>/`
    once (`-runs=0`). The same inputs give the same result every time.
- **60 seconds of random fuzzing per target, advisory only.** Each random run explores new inputs,
  so a finding has nothing to do with the pull request that happened to run it. A finding does not
  fail the PR: it shows as a warning in the job summary, and the input is uploaded as the
  `fuzz-<target>-crash` artifact (its Base64 is also in the job log).

**Weekly** (Wednesday) and **on demand** (`gh workflow run nightly.yml -f job=fuzz -f seconds=600`) runs fuzz each
target for **10 minutes**, and a finding **fails the run**. That's where new findings are meant to
surface, to be triaged as below.

**Nightly** (`nightly.yml`, jobs `asan` and `miri`), the same seeds and saved findings are replayed once per target
under AddressSanitizer, and Miri runs the parsing modules' unit tests; see
[sanitizers](security/sanitizers.md).

## When a target finds something

A crash is a bug, either in chisel-rs or in the target's property:

1. Reproduce it: `cargo +nightly fuzz run <target> path/to/crash-…` (or, on stable, save it under
   `fuzz/regressions/<target>/` and run `cargo test` in `fuzz/`).
2. Compare with Go (`upstream/chisel`). If chisel-rs differs from Go, that is a bug: fix it with its
   own red/green/refactor commits, like any other.
3. Save the input under `fuzz/regressions/<target>/<what-it-shows>`, so `cargo test` replays it
   from then on.

The first finding is an example of a property that was too strong. `remote` found that a bare
`stdio` parses, but its wire form `stdio:127.0.0.1:` does not (`Missing ports`). Go behaves the same
(`share/settings/remote.go`, `DecodeRemote` and `Encode`), so chisel-rs is at parity. The property
now skips non-SOCKS remotes without a remote port, and `fuzz/regressions/remote/stdio-without-a-port`
keeps the input.

## Adding a target

1. Add a function `pub fn <name>(data: &[u8])` to `fuzz/src/lib.rs`, handle it in `run()` and
   `TARGETS`, and give it seeds in `seeds()`.
2. Add `fuzz/fuzz_targets/<name>.rs` (copy one of the others) and a `[[bin]]` entry in
   `fuzz/Cargo.toml`.
3. Add it to the matrix of both jobs, `fuzz` in `.github/workflows/rust.yml` and `fuzz-long` in `.github/workflows/nightly.yml`.
4. If the parser is not public, expose it in the crate's hidden `fuzzing` module, behind that
   crate's `fuzzing` feature (as `chisel-rs-core` and `chisel-rs-server` do). These modules are
   not an API.
