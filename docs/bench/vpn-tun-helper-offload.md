# TUN VPN: offloaded frames from the TUN helper (crs-6jii, 2026-12-12)

Whether a TUN that `chisel-tun-helper` opens with `IFF_VNET_HDR` (`open-tun <name> <mtu>
vnet-hdr`, protocol 2, [vpn-helper.md](../vpn-helper.md)) carries the VPN as fast as one the
launcher opens itself. It follows [vpn-tun-offload.md](vpn-tun-offload.md) (crs-obsp), which
added offloaded frames, and is measured on `dev` after the stream-mode download fix (crs-hpvf).

**Result.** They are the same: the helper's descriptor is the same kernel object as the
launcher's, so `vpn-tun +helper` and `vpn-tun +offload` differ by no more than the run-to-run
noise (download medians 5011 and 4641 Mbit/s, single rounds swinging by about ±10%). Both are
ahead of the plain device: about +21% to +31% download and +6% to +9% upload on these medians.
A client that leaves the TUN to the helper, and so holds no `CAP_NET_ADMIN`, no longer gives up
offloaded frames.

## Method

A laptop (20 threads, Linux 7.0; not a CI runner), the Bench-VPN harness
(`scripts/vpn_bench.py`) in its own user and network namespace, the `lan` profile (no netem),
5 s of bulk data each way per row, release builds of this branch's `chisel` (`--features vpn`)
and `chisel-tun-helper`. Five rounds, each measuring the three rows one after the other, all at
the device MTU of 1400:

- `vpn-tun`: the launcher opens the device plain (`IFF_TUN | IFF_NO_PI`);
- `vpn-tun +offload`: the launcher opens it with `IFF_VNET_HDR` (the inherited-descriptor row);
- `vpn-tun +helper`: the launcher asks `chisel-tun-helper` (`hello 2`, then `open-tun vbtun 1400
  vnet-hdr`), checks that the reply says `vnet-hdr`, and passes the descriptor down the same way.

| Row | Download Mbit/s (5 rounds) | median | Upload Mbit/s (5 rounds) | median |
|---|---|---:|---|---:|
| `vpn-tun` (plain) | 3383, 4234, 3348, 3829, 3843 | **3829** | 2902, 3259, 2838, 2793, 2940 | **2902** |
| `vpn-tun +offload` (launcher) | 5038, 4641, 4240, 4538, 5333 | **4641** | 3088, 2894, 3377, 3073, 3163 | **3088** |
| `vpn-tun +helper` (helper) | 5011, 4718, 5495, 4727, 5358 | **5011** | 3263, 3040, 3469, 3166, 3008 | **3166** |

Host CPU seconds over a row's run were about the same for the three (medians 74, 76 and 68).
The plain row is faster than in [vpn-tun-offload.md](vpn-tun-offload.md) (952 Mbit/s download
there), because of the crs-hpvf fix and a different load on the laptop: compare rows within this
table, not across documents.

## Reproduce

```bash
cargo build --release -p chisel-rs --features vpn
cargo build --release -p chisel-rs-tun-helper
python3 scripts/vpn_bench.py run --chisel-rs target/release/chisel \
    --tun-helper target/release/chisel-tun-helper --profiles lan --duration 5 \
    --only "chisel-rs vpn-tun,chisel-rs vpn-tun +offload,chisel-rs vpn-tun +helper" \
    --json vpn.json --md vpn.md
```

The nightly Bench-VPN job builds the helper and runs the `+helper` row beside the others.
