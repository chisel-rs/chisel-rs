# Sanitizers and Miri

crs-wwxa.15. chisel-rs parses bytes it does not control (see [fuzzing](../fuzzing.md)), and the
fuzz and unit tests only see a memory error if it happens to crash. Two nightly checks catch the
ones that do not: AddressSanitizer over the fuzz inputs, and Miri over the parsing modules'
unit tests. Both are in `.github/workflows/nightly.yml` (jobs `asan` and `miri`), which runs every night (02:23 UTC) and
on demand (`gh workflow run nightly.yml -f job=sanitizers`). They never run on a pull request: both are slow, and
a finding is triaged, not a reason to block an unrelated change.

## AddressSanitizer over the fuzz inputs

One job per fuzz target (`remote`, `config`, `udp_frames`, `http_head`, `authfile`, `go_regex`, `chain`, `extensions`,
`identities`, `l3_packets`, `mappings_wire`, `vpn_allow`, `vpn_flow`, `vpn_packets`, `vpn_setup`,
`control_response`, `fleet_release`)
builds it with `cargo fuzz run -s address` and replays its seeds (`fixtures/`, written by
`cargo run --example seed`) and its saved findings (`fuzz/regressions/<target>/`) once, with
`-runs=0`. The inputs are fixed, so the result is the same every time; random exploration stays in
`rust.yml` and `nightly.yml`. A new file in `fuzz/fuzz_targets/` must be added to the matrix, and
`scripts/test_sanitizers.py` fails until it is.

Most of the code is safe Rust, so ASan mainly watches the unsafe corners: the vendored russh,
the `libc` calls and the dependencies the parsers pull in. A clean run is the expected result.

## Miri over the parsing modules

Miri interprets the unit tests and reports undefined behaviour, including out-of-bounds and
uninitialised reads, invalid values and data races, that a normal test run cannot see. It runs:

| Crate | Filters | What they cover |
|---|---|---|
| `chisel-rs-core` | `remote::` | remote strings (`R:` and `socks`, UDP, reverse, the `Remote` wire form) |
| | `config::` | the `config` request JSON |
| | `identities::` | the client-key identities parser |
| | `vpn::` | the VPN's frames, packet inspection, policy grammar (`allow` entries) and flow JSON |
| | `go_regex::` | translating Go-syntax regexes |
| | `users::` | authfile and `--auth` parsing and access checks |
| `chisel-rs-tunnel` | `packets::` | the packet channel's reading and writing |
| | `icmp::` | ICMP handling |
| | `udp::` | UDP framing and the SOCKS UDP datagrams (`socks_udp::` matches this filter too) |

The commands are the `miri` job's. Locally, with the nightly toolchain and
`rustup component add miri --toolchain nightly`:

```sh
cargo +nightly miri test -p chisel-rs-core --lib -- remote:: config:: identities:: vpn:: go_regex:: users:: --skip parse_authfile_matches_fixture
cargo +nightly miri test -p chisel-rs-tunnel --lib -- packets:: icmp:: udp:: --skip reset_tests
```

The core run takes about four minutes and the tunnel run under a minute.

## Excluded, and why

- **Everything with a socket, thread or the clock** (`ssh`, `tcp`, `listen`, `ws`, `socks`,
  `socks_relay`, `stats`, `lifecycle`, `signal`, `pid`, `log`, and the client and server crates).
  Miri runs with isolation: it has no network, and `tokio` under it is slow and limited. These
  are covered by the conformance suite, which drives real binaries.
- **`udp::reset_tests`** binds a real socket, and Miri's isolation refuses it.
- **`users::tests::parse_authfile_matches_fixture`** compiles every regex of the golden
  fixture; under Miri that takes over ten minutes. The same compile path is covered by the
  `go_regex::` tests and by the ASan replay of the `authfile` and `go_regex` targets.
- **`vendor/russh`** has its own test suite and is checked as a dependency, not by these jobs.
- **The fuzz targets themselves under Miri**: libFuzzer's instrumented build is not something
  Miri can run; their checks (`fuzz/src/lib.rs`) also run as plain tests, and the parsing
  modules they call are in the table above.

## Triage

A finding is a bug until shown otherwise: fix it red then green in its own commits (a unit test
or a `fuzz/regressions/<target>/` input that fails under the sanitizer, then the fix). A Miri
failure that is only a limit of Miri (an unsupported operation, not undefined behaviour) is fixed
by excluding that test above, with the reason, never by weakening the test.

At the time of writing both checks pass with no findings.
