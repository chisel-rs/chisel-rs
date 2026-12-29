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
| chisel-rs vpn-l3 | **the VPN in its L3 packet mode** ([vpn.md](vpn.md#10-the-l3-packet-mode)): a TUN at each end and IPv6 packets over QUIC datagrams, routed with no NAT, so it differs from vpn-tun in more than the transport. `--extended --quic --vpn --vpn-l3 --vpn-tun-fd` on the server, `--vpn-l3 strict --vpn-tun-fd` on the client, so a row never falls back to stream mode. `+offload` opens both devices with `IFF_VNET_HDR` |
| chisel-rs quic ws, quic socks | the QUIC data path (`--extended --quic`); a row that fell back to the websocket path is a failure |
| chisel-rs reverse ws, reverse socks | reverse remotes (`R:127.0.0.1:7002:127.0.0.1:7000`, `R:127.0.0.1:1082:socks`, the server with `--reverse`): the server listens and the client dials a peer beside it, so these rows are measured from the server's namespace; the link is crossed once, as for the forward rows. Their client is on the far side, so they report connect time but no fresh-start handshake |
| chisel-rs wss | the forwarded port over TLS: the server has a certificate for its address (`--tls-key`, `--tls-cert`) and the client trusts only that (`--tls-ca`) |
| chisel-rs vpn-offer | **the reverse VPN** ([vpn.md](vpn.md)): an offering client beside the peer offers its `/32` (`--vpn-offer`); the measured client reaches it through the server's hub with `--vpn-socks`, under a `reach` rule only |
| tailscale userspace, kernel | two `tailscaled` joined to a headscale in the server namespace, userspace networking (reached through its SOCKS5 server) or a TUN device; the path must be direct |
| tailscale userspace derp, kernel derp | the same with UDP dropped, so traffic goes through headscale's embedded DERP relay |
| go chisel ws, socks, reverse ws, wss | the same, with the Go reference |
| wireguard (kernel) | a routed address, `wg0` in each namespace |
| wireguard (boringtun userspace) | the same with boringtun, a userspace WireGuard, at each end (pinned, `cargo install --locked`), set up with `wg` |
| ipsec esp (static keys) | kernel ESP in tunnel mode, AES-GCM, with keys set by `ip xfrm`: the data path an IKE daemon such as strongSwan programs, without the IKE exchange, so its connect time has no handshake in it |
| openvpn udp, openvpn tcp | a routed address, a point-to-point tun, TLS with self-signed certificates, no data-channel offload |
| ssh socks | `ssh -D`, against an `sshd` in the server namespace |
| ssh tun | `ssh -w`: a point-to-point TUN at each end (`PermitTunnel`), with a routed address |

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

### UDP

The rows marked `udp` carry UDP, and each profile gives them a table of their own: chisel's `/udp`
remotes (`chisel-rs udp`, over SSH; `chisel-rs quic udp`, over QUIC datagrams; `go chisel udp`), and
for comparison the carriers that take UDP natively (chisel-rs vpn-tun and vpn-l3, WireGuard kernel,
Tailscale kernel). `iperf3 -u` sends 1200-byte datagrams, so that every tunnel carries them whole,
at a fixed offered load, upload then download (`-R`): the link's rate on `wan` and `lossy`
(100 Mbit/s) and 2 Gbit/s on `lan`. An unpaced sender would only measure how fast its socket fills.
The chisel remotes carry iperf3's TCP control connection beside its datagrams, on the same port.

| Metric | Better | How |
|---|---|---|
| download, upload Mbit/s | ↑ higher | what arrived, at the offered load |
| download, upload loss % | ↓ lower | the share of datagrams sent that did not arrive |
| jitter ms | ↓ lower | iperf3's, on the download |
| host CPU s, tunnel RSS MB | ↓ lower | as above |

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
profile is more than 15% below the baseline (download or upload), or fails where the baseline
works (`scripts/vpn_perf.py gate`). The baseline is the commit the newest run in
[bench/history](bench/history/) measured (`vpn_perf.py baseline`), built in the same job and
measured right after each row on the same link (`vpn_bench.py run --chisel-base`). Runners differ
by 20 to 60% between runs, so raw numbers from two runs are not compared; a ratio over go chisel
of the same run was rejected, since that ratio itself moved by more than half between two runs of
one day. A row that looks slower is measured a second time, in the other order, and fails only if
both say so. Not gated: `lossy` (identical builds differ there by several times), the
`+classical` rows (they would need a second baseline build, and their bulk data takes the same
path), and rows the baseline cannot run, such as a new mode (the report lists them). A baseline
that does not build fails the gate as "nothing to compare". Record a run to move the baseline. A
run dispatched with `build_ref` is not gated. A scheduled run uses the default branch's workflow
and history. The gate's checks against a real baseline are in
[bench/vpn-gate.md](bench/vpn-gate.md).

**Pull requests.** Label one `perf` to run the `lan` profile's chisel-rs rows on `dev` and on the
pull request's head (the Bench workflow). One comment holds the before and after table and is
updated on each push. Pull requests from forks are not measured.

**Flamegraphs.** Both runs then profile the chisel client and server in a separate pass
(`vpn_bench.py run --flame DIR`, `perf record` drawn by inferno) and upload them as the
`vpn-flamegraphs` artifact. Where `perf` cannot run, the job summary says why and the job goes on.

## Not covered yet

- **IKE.** The IPsec row runs ESP with static keys. strongSwan's daemon keeps a fixed pid file and
  control socket under `/run`, so two of them on one host need a mount namespace each, which the
  harness does not set up yet. The data path measured is the same kernel ESP it would program.
- **Post-quantum variants of the new rows.** The reverse, TLS, UDP and reverse VPN rows run as
  they come, with no `+require-pq` or `+classical` twin.
