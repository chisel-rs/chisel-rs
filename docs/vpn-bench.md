# Benchmarking chisel against VPNs

`scripts/vpn_bench.py` compares the chisel modes with popular VPNs on one emulated link. The
[Bench-VPN workflow](../.github/workflows/nightly.yml) runs it on a GitHub-hosted runner, by hand
and weekly (never on pull requests), and the result table is in
[bench/vpn-compare.md](bench/vpn-compare.md). The Rust and Go chisel to chisel comparison is the
other benchmark, [perf.md](perf.md).

## The link

A client and a server network namespace are joined by a veth pair, with `tc netem` on both ends.
Delays and rates apply to each direction, so the round trip is twice the delay.

| Profile | Each way |
|---|---|
| `lan` | nothing added |
| `wan` | 20 ms, 100 Mbit/s |
| `lossy` | 20 ms, 1% loss, 100 Mbit/s |

## The contenders

| Contender | How it reaches the peer |
|---|---|
| chisel-rs ws | a forwarded port (`127.0.0.1:7001:peer:7000`) |
| chisel-rs socks | a SOCKS remote (`127.0.0.1:1080:socks`) |
| chisel-rs vpn-socks | **not a VPN**: a SOCKS5 proxy whose connections are routed over the mesh by a userspace stack (no interface, no ICMP, per-app use only), so it matches Tailscale userspace. `--extended --vpn --identities` on the server, `--identity --vpn-socks` on the client |
| chisel-rs vpn-tun | **the VPN**: a real TUN device in the client namespace with an address and routes for every program, so it is the like-for-like row with WireGuard and Tailscale kernel. `--vpn-tun-fd`, a build with the `vpn` feature |
| chisel-rs quic ws, quic socks | the QUIC data path (`--extended --quic`); a row that fell back to the websocket path is a failure |
| tailscale userspace, kernel | two `tailscaled` joined to a headscale in the server namespace, userspace networking (reached through its SOCKS5 server) or a TUN device; the path must be direct |
| tailscale userspace derp, kernel derp | the same with UDP dropped, so traffic goes through headscale's embedded DERP relay |
| go chisel ws, go chisel socks | the same two, with the Go reference |
| wireguard (kernel) | a routed address, `wg0` in each namespace |
| openvpn udp, openvpn tcp | a routed address, a point-to-point tun, TLS with self-signed certificates, no data-channel offload |
| ssh socks | `ssh -D`, against an `sshd` in the server namespace |

Tailscale and headscale are pinned releases, checked against their SHA-256 before use. No external
coordination service, no account, and nothing leaves the runner: headscale serves its own relay
and no DERP map from Tailscale, `tailscaled` runs with `--no-logs-no-support`, and the namespaces
have no route out.

## Post-quantum against classical

chisel-rs already negotiates the hybrid `mlkem768x25519-sha256` exchange by default, so
`--require-pq` against the default would compare it with itself. Each chisel-rs carrier is
therefore run three ways:

| Suffix | What runs |
|---|---|
| none (`+ext` for ws and socks, which need `--extended` for the others) | the default negotiation |
| `+require-pq` | `--require-pq` on both sides |
| `+classical` | a build for this benchmark only, from the same sources with ML-KEM removed from the SSH preference and the QUIC TLS groups pinned to X25519 |

The report's second table per profile gives the SSH key exchange each run negotiated (read from the
client's log), the handshake time (median of 7 fresh client starts to the first answer, the server
staying up) and the steady-state throughput.

The peer is one small server behind the tunnel; every contender is measured by the same code, so
only the tunnel differs. The extension domain and every key are made up for each run.

## What is measured

| Metric | Better | How |
|---|---|---|
| connect ms | ↓ lower | from starting the tunnel's client side to the first answer through it |
| latency median, p95, jitter ms | ↓ lower | a 1-byte ping-pong over one connection; jitter is the mean change between consecutive samples |
| download, upload Mbit/s | ↑ higher | one connection, bulk data for a fixed time (5 s by default) |
| host CPU s | ↓ lower | the whole host's busy time while the throughput ran; the only figure a kernel tunnel has |
| tunnel RSS MB | ↓ lower | peak resident memory of the tunnel's processes; n/a for kernel WireGuard |

Loss shows the TCP-over-TCP penalty: a tunnel that carries TCP over a TCP connection (chisel,
OpenVPN over TCP, ssh) retransmits twice, and the `lossy` rows show what it costs.
A contender that cannot run on the runner (a missing binary, a tunnel that does not come up) is a
row that says why; the others are still measured.

## Running it

In CI, run the **Bench-VPN** workflow (`gh workflow run nightly.yml -f job=vpn-bench`; `-f build_ref=v0.4.0`
measures another ref's code with this branch's harness). Locally, with the binaries built (`<target dir>` is cargo's: `target`, or `CARGO_TARGET_DIR`):

```sh
scripts/vpn_bench.py run --chisel-rs <target dir>/release/chisel --chisel-go /path/to/chisel-go \
    --profiles lan,wan --duration 5 --json vpn.json --md vpn.md
```

As root, it uses real namespaces. Without root it re-runs itself in a user and network namespace of
its own (`unshare -Urnm`), where the chisel contenders and OpenVPN work, and WireGuard and `sshd`
need a runner that allows them. `--only "chisel-rs ws,openvpn udp"` runs a few. A CI run is recorded with
`scripts/bench-record <run id> --pr`: it is not done until its numbers are committed as markdown
([AGENTS.md](../AGENTS.md)). Each run keeps a dated file in [bench/history](bench/history/).

Numbers from a laptop are for trying the harness, not for comparing: the host CPU column in
particular counts everything the machine is doing. Use a runner.

## Regressions

**Nightly.** The `vpn-bench` job fails, naming the rows, when a chisel-rs row of the `lan` or `wan`
profile is more than 15% below the last run that recorded that row in
[bench/history](bench/history/) (download or upload), or now fails where it had numbers
(`scripts/vpn_perf.py gate`). The `lossy` profile is not gated: identical builds differ there by
several times. `lan` on a shared runner moves too, so read a failure by its flamegraphs and a
second run before blaming a commit. The newest run that has a row is its baseline, so do not
record a run of older code (`bench-record --history-only`) after newer ones without expecting
that. A run dispatched with `build_ref` is not gated. A scheduled run uses the default branch's
workflow and history.

**Pull requests.** Label one `perf` to run the `lan` profile's chisel-rs rows on `dev` and on the
pull request's head (the Bench workflow). One comment holds the before and after table and is
updated on each push. Pull requests from forks are not measured.

**Flamegraphs.** Both runs then profile the chisel client and server in a separate pass
(`vpn_bench.py run --flame DIR`, `perf record` drawn by inferno) and upload them as the
`vpn-flamegraphs` artifact. Where `perf` cannot run, the job summary says why and the job goes on.

## Not covered yet

Userspace WireGuard (boringtun), `ssh -w` and IPsec (strongSwan) are follow-on contenders.
