# L3 packet mode: benchmark (crs-2oa0, crs-kfl9)

Numbers for [decision 0019](../decisions/0019-l3-packet-mode.md)'s L3 mode after slice L3 (IPv6
packets over a QUIC datagram lane, routing only), beside stream mode's `vpn-tun` rows, on the three
profiles of 0019 §10: `lan`, `wan` (100 Mbit, 20 ms each way) and `lossy` (the same, 1% loss). The
newest run is first; [History](#history) keeps the earlier ones.

## 2026-12-12: `lan`, `wan` and `lossy` (crs-kfl9)

**Result.** Against 0019 §10, one round each:

| Profile | 0019 target | Floor that files a tuning bead | L3 / stream mode (plain, +offload) | Verdict |
|---|---|---|---|---|
| `lan` | at least 2x stream mode | n/a after slice L3 | download 0.49x, 0.84x; upload 1.11x, 1.03x | **misses the target** |
| `wan` | within 5% of WireGuard | below stream mode | download 0.83x, 0.92x; upload 0.94x, 0.92x | **below the floor** (target not measurable: no WireGuard row) |
| `lossy` | at least WireGuard's | below stream mode | download 1.85x, 0.89x; upload 1.44x, 2.29x | **mixed**: plain above the floor, +offload's download below it; no collapse (target not measurable) |

Latency is level with stream mode on every profile (within the harness's 0.1 ms resolution), and
L3's tunnel RSS is within a few MB of it, so neither of those floors is crossed. Connecting takes
about 0.3 to 0.35 s longer than stream mode on every profile. These misses are recorded, not
fixed: crs-455u is L3's tuning bead.

The `lan` gap widened since the first run because stream mode got faster, not because L3 got
slower: crs-hpvf ([vpn-tun-egress.md](vpn-tun-egress.md)) took `vpn-tun`'s download from about
1 Gbit/s to about 3.5 here, while L3's stayed between 1.7 and 3 Gbit/s. On `wan` both modes are
held by the 100 Mbit link; stream mode reaches 93 Mbit/s, L3 78 to 86. On `lossy` every row is
under 10 Mbit/s: one inner TCP flow at 40 ms and about 2% loss on the round trip is limited near
there whatever carries it, and single `lossy` rounds of this harness differ by several times
(docs/vpn-bench.md), so the `lossy` ratios say little beyond "no collapse".

### Method

Commit `b27fa6fb8db7` (`dev`), a release build with `--features vpn`, on a laptop (not a CI runner):
`nproc` 20, kernel `7.0.0-48-generic`. The Bench-VPN harness (`scripts/vpn_bench.py`) in its own
user and network namespaces, 5 s of bulk data each way per row, **one round**, so read ratios, not
digits. The L3 rows use a TUN at **each** end (the server's through `--vpn-tun-fd`) and IPv6
inside; the `vpn-tun` rows use a TUN on the client only and IPv4 inside, so the two differ by more
than the transport. There is no WireGuard or Tailscale reference in this run, so the targets that
name WireGuard are not judged. The server's L3 lane dropped at most a handful of packets per
session on every profile.

### `lan`

| Contender | connect ms | latency median ms | latency p95 ms | jitter ms | download Mbit/s | upload Mbit/s | host CPU s | tunnel RSS MB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Better** | ↓ lower | ↓ lower | ↓ lower | ↓ lower | ↑ higher | ↑ higher | ↓ lower | ↓ lower |
| chisel-rs vpn-tun | 289.4 | 0.1 | 0.4 | 0.0 | 3457.5 | 2267.1 | 94.6 | 48.6 |
| chisel-rs vpn-tun +offload | 305.5 | 0.2 | 0.3 | 0.0 | 3614.4 | 2166.4 | 119.2 | 57.8 |
| chisel-rs vpn-l3 | 563.9 | 0.2 | 0.3 | 0.0 | 1700.1 | 2525.7 | 94.6 | 46.6 |
| chisel-rs vpn-l3 +offload | 499.3 | 0.1 | 0.2 | 0.0 | 3051.5 | 2242.2 | 83.8 | 48.0 |

### `wan` (delay 20ms rate 100mbit each way)

| Contender | connect ms | latency median ms | latency p95 ms | jitter ms | download Mbit/s | upload Mbit/s | host CPU s | tunnel RSS MB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Better** | ↓ lower | ↓ lower | ↓ lower | ↓ lower | ↑ higher | ↑ higher | ↓ lower | ↓ lower |
| chisel-rs vpn-tun | 755.9 | 40.4 | 40.7 | 0.1 | 93.2 | 91.5 | 93.2 | 36.8 |
| chisel-rs vpn-tun +offload | 758.1 | 40.4 | 40.6 | 0.1 | 93.2 | 91.5 | 95.0 | 37.5 |
| chisel-rs vpn-l3 | 1116.0 | 40.5 | 40.7 | 0.1 | 77.6 | 86.0 | 107.0 | 40.9 |
| chisel-rs vpn-l3 +offload | 1083.6 | 40.5 | 40.8 | 0.1 | 85.8 | 83.9 | 115.4 | 41.7 |

### `lossy` (delay 20ms loss 1% rate 100mbit each way)

| Contender | connect ms | latency median ms | latency p95 ms | jitter ms | download Mbit/s | upload Mbit/s | host CPU s | tunnel RSS MB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Better** | ↓ lower | ↓ lower | ↓ lower | ↓ lower | ↑ higher | ↑ higher | ↓ lower | ↓ lower |
| chisel-rs vpn-tun | 785.8 | 40.4 | 40.7 | 10.1 | 5.2 | 3.6 | 161.2 | 36.0 |
| chisel-rs vpn-tun +offload | 772.8 | 40.4 | 40.5 | 10.1 | 4.4 | 3.5 | 145.5 | 35.9 |
| chisel-rs vpn-l3 | 1065.8 | 40.4 | 40.7 | 15.0 | 9.6 | 5.2 | 125.9 | 39.4 |
| chisel-rs vpn-l3 +offload | 1039.7 | 40.6 | 40.8 | 10.0 | 3.9 | 8.0 | 41.5 | 39.9 |

Host CPU seconds are for the whole machine over the row, the traffic generator included.

## Rerun

```bash
python3 scripts/vpn_bench.py run --chisel-rs <release chisel> --chisel-go <go chisel> \
  --only "chisel-rs vpn-l3,chisel-rs vpn-l3 +offload,chisel-rs vpn-tun,chisel-rs vpn-tun +offload" \
  --profiles lan,wan,lossy --duration 5 --md <out>.md
```

## History

- **2026-12-12, crs-kfl9**: `lan`, `wan` and `lossy` on `dev` at `b27fa6fb8db7`, the run above.
- **2026-12-12, crs-2oa0**: `lan` only, on the slice's branch, before crs-hpvf sped up stream mode's
  download. The section below.

### 2026-12-12: first run, `lan` only (crs-2oa0)

**Result.** L3 **missed 0019's target** for this slice (`lan` at least 2x stream mode). Download was
about 1.6x stream mode, upload slower than stream mode (about 0.6x, 0.7x with offload), and
connecting took about half a second against 90 ms. The slice shipped anyway, as 0019 §10 says: the
mode is off by default, and a missed floor files a tuning bead. The `wan` and `lossy` profiles were
not run (they waited for the maintainer's approval; the run above has them).

The same laptop and harness as above, `lan` only, one round, a release build of the slice's branch,
measured before the branch's last two refactors (which change no packet handling on the path
measured). No WireGuard or Tailscale reference.

| Contender | connect ms | latency median ms | latency p95 ms | jitter ms | download Mbit/s | upload Mbit/s | host CPU s | tunnel RSS MB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Better** | ↓ lower | ↓ lower | ↓ lower | ↓ lower | ↑ higher | ↑ higher | ↓ lower | ↓ lower |
| chisel-rs vpn-tun | 90.7 | 0.1 | 0.2 | 0.0 | 1038.6 | 2615.7 | 71.5 | 46.8 |
| chisel-rs vpn-tun +offload | 290.7 | 0.2 | 0.3 | 0.0 | 822.2 | 2542.7 | 76.0 | 46.7 |
| chisel-rs vpn-l3 | 508.3 | 0.1 | 0.2 | 0.0 | 1668.3 | 1510.7 | 96.8 | 46.4 |
| chisel-rs vpn-l3 +offload | 538.8 | 0.2 | 0.3 | 0.0 | 1515.1 | 1859.8 | 102.3 | 46.7 |

The server's own count for the bulk rows was 2 packets dropped of about 1.9 million (plain) and 16
of about 1.7 million (offload).
