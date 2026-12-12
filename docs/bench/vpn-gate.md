# The VPN regression gate against its baseline (crs-brvw, crs-kfl9)

Checks of the Nightly `vpn-bench` gate (`scripts/vpn_perf.py gate`, [vpn-bench.md](../vpn-bench.md),
"Regressions") against a real baseline build, measured by `vpn_bench.py run --chisel-base` beside
the head build. The newest check is first; [History](#history) lists them all.

## 2026-12-12: `dev` against the first baseline, `66259cff21b1` (crs-kfl9)

**Result.** The baseline builds with today's toolchain (`--release --features vpn`) and runs under
today's harness for every row that existed when it was cut. The gate **failed** on one round:
`lan / chisel-rs ws` (upload, best pair 0.84) and `lan / chisel-rs ws +ext` (download 0.83,
upload 0.80). A second run of those two rows alone passed (`ws` 0.96 and 1.12, `ws +ext` 1.07
and 1.14), so the failure reads as the laptop's noise at 5 to 7 Gbit/s, not a regression. Every
`wan` row is at 1.00: the 100 Mbit link holds both builds. The baseline cannot run the modes that
came after it (`vpn-tun +offload`, `+jumbo`, the `vpn-l3` rows), and the gate lists them as not
compared, as designed. `lan / chisel-rs vpn-tun` downloads 3.89x the baseline: crs-hpvf.

**The baseline a runner would use today is not this one.** `vpn_perf.py baseline` on `dev` now
names `ad2d77436183`, from run 49009663003 (crs-hpvf, recorded on 2026-12-12). That commit is on
`dev`, so the job's full-history checkout has it, and it builds with the same command; it was not
measured here.

### Method

Head: `dev` at `b27fa6fb8db7`. Baseline: `66259cff21b1` in a detached worktree. Both release builds
with `--features vpn`, on a laptop (not a CI runner): `nproc` 20, kernel `7.0.0-48-generic`. Every
gated row (the chisel-rs rows of `lan` and `wan`, not `+classical`), 5 s of bulk data each way.
A row the first pair shows slower is measured again in the other order (2 pairs); the gate takes
each metric's best pair.

### Ratios (head / baseline, per pair)

| Profile / row | pairs | download head / baseline | upload head / baseline | Gate |
|---|---:|---|---|---|
| lan / chisel-rs ws | 2 | 0.79, 1.02 | 0.71, 0.84 | **fails** |
| lan / chisel-rs ws +ext | 2 | 0.83, 0.82 | 0.78, 0.80 | **fails** |
| lan / chisel-rs ws +require-pq | 2 | 0.70, 1.13 | 0.87, 1.24 | passes |
| lan / chisel-rs socks | 1 | 0.87 | 1.26 | passes |
| lan / chisel-rs socks +ext | 1 | 1.01 | 0.93 | passes |
| lan / chisel-rs socks +require-pq | 1 | 1.01 | 0.93 | passes |
| lan / chisel-rs vpn-socks | 1 | 1.27 | 1.27 | passes |
| lan / chisel-rs vpn-socks +require-pq | 1 | 0.86 | 0.97 | passes |
| lan / chisel-rs quic ws | 1 | 1.10 | 0.86 | passes |
| lan / chisel-rs quic ws +require-pq | 2 | 0.95, 0.84 | 0.85, 0.94 | passes |
| lan / chisel-rs quic socks | 1 | 1.20 | 1.15 | passes |
| lan / chisel-rs quic socks +require-pq | 2 | 0.79, 1.23 | 0.93, 1.36 | passes |
| lan / chisel-rs vpn-tun | 1 | 3.89 | 1.07 | passes |
| lan / chisel-rs vpn-tun +offload | 1 | baseline cannot run it | | not compared |
| lan / chisel-rs vpn-tun +jumbo | 1 | baseline cannot run it | | not compared |
| lan / chisel-rs vpn-tun +require-pq | 1 | 1.24 | 1.12 | passes |
| lan / chisel-rs vpn-l3 | 1 | baseline cannot run it | | not compared |
| lan / chisel-rs vpn-l3 +offload | 1 | baseline cannot run it | | not compared |
| lan / chisel-rs vpn-l3 +require-pq | 1 | baseline cannot run it | | not compared |
| wan / chisel-rs ws | 1 | 1.00 | 1.00 | passes |
| wan / chisel-rs ws +ext | 1 | 1.00 | 1.00 | passes |
| wan / chisel-rs ws +require-pq | 1 | 1.00 | 1.00 | passes |
| wan / chisel-rs socks | 1 | 1.00 | 1.00 | passes |
| wan / chisel-rs socks +ext | 1 | 1.00 | 1.00 | passes |
| wan / chisel-rs socks +require-pq | 1 | 1.00 | 1.00 | passes |
| wan / chisel-rs vpn-socks | 1 | 1.00 | 1.00 | passes |
| wan / chisel-rs vpn-socks +require-pq | 1 | 1.00 | 1.00 | passes |
| wan / chisel-rs quic ws | 1 | 1.00 | 1.00 | passes |
| wan / chisel-rs quic ws +require-pq | 1 | 1.00 | 1.00 | passes |
| wan / chisel-rs quic socks | 1 | 1.00 | 1.00 | passes |
| wan / chisel-rs quic socks +require-pq | 1 | 1.00 | 1.00 | passes |
| wan / chisel-rs vpn-tun | 1 | 1.00 | 1.00 | passes |
| wan / chisel-rs vpn-tun +offload | 1 | baseline cannot run it | | not compared |
| wan / chisel-rs vpn-tun +jumbo | 1 | baseline cannot run it | | not compared |
| wan / chisel-rs vpn-tun +require-pq | 1 | 1.00 | 1.00 | passes |
| wan / chisel-rs vpn-l3 | 1 | baseline cannot run it | | not compared |
| wan / chisel-rs vpn-l3 +offload | 1 | baseline cannot run it | | not compared |
| wan / chisel-rs vpn-l3 +require-pq | 1 | baseline cannot run it | | not compared |

## History

- **2026-12-12, crs-kfl9**: `b27fa6fb8db7` against `66259cff21b1`, laptop. Gate failed on two `lan`
  rows; a rerun of those rows passed. The check above.
