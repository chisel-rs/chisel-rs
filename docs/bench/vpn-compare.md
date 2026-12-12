# chisel against popular VPNs

How the chisel modes compare with WireGuard, OpenVPN, Tailscale and ssh on an emulated link. Method, contenders
and how to rerun it are in [docs/vpn-bench.md](../vpn-bench.md); the numbers below are spliced in from a
Bench-VPN run.

## What each contender is

Read the rows by what they are, not by their names. The row ids are kept as they are so that the
[history](history/) files line up.

- **`vpn-tun` is the VPN.** A real TUN device with an address, routes and ICMP, for every program on
  the machine. It is the like-for-like comparison with **WireGuard (kernel)** and **Tailscale
  kernel**, which are interfaces too.
- **`vpn-l3` is the VPN's L3 packet mode** ([vpn.md](../vpn.md#10-the-l3-packet-mode)), off by default:
  a TUN device at **each** end and IPv6 packets over QUIC datagrams, so both kernels run TCP and no
  userspace stack is in the path. `vpn-tun` has a TUN on the client only and carries IPv4, so the two
  differ in more than the transport. It is the closer comparison with WireGuard (kernel).
- **`vpn-socks` is not a VPN.** It is a SOCKS5 proxy whose connections are routed over the mesh by a
  userspace TCP/IP stack: no interface, no ICMP, and only the programs pointed at the proxy use it.
  It matches **Tailscale userspace**, which is also a userspace stack with a SOCKS5 server, and is
  not comparable with WireGuard.
- **`ws` and `socks`** are plain chisel: a forwarded port, and a SOCKS5 remote on the server. **`quic`**
  carries the same two over QUIC. They are tunnels for particular connections, like `ssh -D`.
- **WireGuard (kernel)** and **OpenVPN** are interfaces; **ssh socks** is a SOCKS5 proxy over one
  SSH connection.
- **`+ext`, `+require-pq` and `+classical`** are a chisel-rs row with only its key exchange changed
  (see [vpn-bench.md](../vpn-bench.md)); `+offload` and `+jumbo` change how the TUN device is opened.

<!-- VPNBENCH:START -->
Run [49017796776](https://github.com/chisel-rs/chisel-rs/actions/runs/49017796776) of the Nightly workflow, 2026-12-12, from `dev`, measuring commit `ca0a2a71079e`, on a GitHub-hosted runner. A shared runner is noisy: read the ratios, not the digits.

### lan

| Contender | connect ms | latency median ms | latency p95 ms | jitter ms | download Mbit/s | upload Mbit/s | host CPU s | tunnel RSS MB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Better** | ↓ lower | ↓ lower | ↓ lower | ↓ lower | ↑ higher | ↑ higher | ↓ lower | ↓ lower |
| chisel-rs ws | 57.1 | 0.1 | 0.1 | 0.0 | 8685.8 | 8334.9 | 26.2 | 53.4 |
| chisel-rs ws +ext | 55.9 | 0.1 | 0.1 | 0.0 | 9519.2 | 7952.4 | 25.3 | 51.1 |
| chisel-rs ws +require-pq | 56.8 | 0.1 | 0.1 | 0.0 | 8538.3 | 8021.9 | 25.2 | 51.0 |
| chisel-rs ws +classical | 57.9 | 0.1 | 0.1 | 0.0 | 8941.4 | 8331.5 | 25.6 | 54.4 |
| chisel-rs socks | 55.3 | 0.1 | 0.1 | 0.0 | 9362.6 | 8152.7 | 25.3 | 53.4 |
| chisel-rs socks +ext | 57.3 | 0.1 | 0.1 | 0.0 | 8770.8 | 7871.8 | 24.6 | 51.9 |
| chisel-rs socks +require-pq | 56.5 | 0.1 | 0.1 | 0.0 | 8596.7 | 8201.3 | 25.5 | 51.4 |
| chisel-rs socks +classical | 56.7 | 0.1 | 0.1 | 0.0 | 8673.7 | 7892.2 | 24.7 | 52.2 |
| chisel-rs vpn-socks | 57.4 | 0.1 | 0.1 | 0.0 | 9247.8 | 7428.6 | 27.0 | 51.9 |
| chisel-rs vpn-socks +require-pq | 56.8 | 0.1 | 0.1 | 0.0 | 9025.0 | 8517.3 | 28.0 | 52.8 |
| chisel-rs vpn-socks +classical | 58.5 | 0.1 | 0.1 | 0.0 | 9585.0 | 8246.7 | 27.8 | 55.3 |
| chisel-rs quic ws | 41.4 | 0.1 | 0.1 | 0.0 | 3267.3 | 3362.0 | 25.7 | 47.4 |
| chisel-rs quic ws +require-pq | 41.3 | 0.1 | 0.2 | 0.0 | 3195.7 | 3226.5 | 24.9 | 48.8 |
| chisel-rs quic ws +classical | 41.2 | 0.1 | 0.1 | 0.0 | 3307.7 | 3343.7 | 26.3 | 48.2 |
| chisel-rs quic socks | 41.2 | 0.1 | 0.1 | 0.0 | 3230.2 | 3385.8 | 25.8 | 47.5 |
| chisel-rs quic socks +require-pq | 41.5 | 0.1 | 0.1 | 0.0 | 3332.5 | 3192.2 | 25.1 | 48.5 |
| chisel-rs quic socks +classical | 41.3 | 0.1 | 0.1 | 0.0 | 3223.2 | 3267.6 | 25.5 | 46.1 |
| chisel-rs vpn-tun | 68.1 | 0.1 | 0.2 | 0.0 | 2792.4 | 2182.5 | 28.2 | 46.7 |
| chisel-rs vpn-tun +offload | 70.0 | 0.1 | 0.2 | 0.0 | 3745.3 | 2631.3 | 27.7 | 49.1 |
| chisel-rs vpn-tun +jumbo | 68.0 | 0.1 | 0.2 | 0.0 | 3992.6 | 4594.4 | 28.7 | 51.2 |
| chisel-rs vpn-tun +require-pq | 71.6 | 0.1 | 0.1 | 0.0 | 2749.5 | 2214.9 | 27.9 | 47.8 |
| chisel-rs vpn-tun +classical | 69.7 | 0.1 | 0.2 | 0.0 | 2814.1 | 2198.0 | 28.1 | 48.0 |
| chisel-rs vpn-l3 | 506.1 | 0.2 | 0.2 | 0.0 | 1805.2 | 1996.1 | 30.3 | 49.1 |
| chisel-rs vpn-l3 +offload | 502.7 | 0.2 | 0.2 | 0.0 | 2710.6 | 3033.6 | 28.7 | 50.0 |
| chisel-rs vpn-l3 +require-pq | 501.3 | 0.2 | 0.2 | 0.0 | 1821.4 | 1987.3 | 30.2 | 48.1 |
| chisel-rs vpn-l3 +classical | 500.8 | 0.1 | 0.2 | 0.0 | 1843.3 | 2024.1 | 30.8 | 48.0 |
| go chisel ws | 57.4 | 0.1 | 0.1 | 0.0 | 3942.5 | 2598.6 | 27.9 | 41.4 |
| go chisel socks | 57.9 | 0.1 | 0.1 | 0.0 | 3807.7 | 2702.3 | 27.3 | 41.6 |
| wireguard (kernel) | 55.6 | 0.1 | 0.1 | 0.0 | 2058.5 | 2059.3 | 30.0 | n/a |
| openvpn udp | 1381.4 | 0.1 | 0.1 | 0.0 | 620.8 | 606.4 | 21.0 | 20.2 |
| openvpn tcp | 1461.1 | 0.1 | 0.1 | 0.4 | 519.8 | 524.5 | 20.1 | 20.2 |
| ssh socks | 260.2 | 0.1 | 0.1 | 0.0 | 4705.6 | 4345.2 | 23.4 | 21.8 |
| tailscale userspace | 5280.0 | 0.2 | 0.3 | 0.0 | 4167.6 | 3514.7 | 34.5 | 159.0 |
| tailscale userspace derp | 7996.4 | 0.4 | 0.4 | 0.0 | 322.9 | 354.5 | 33.8 | 149.8 |
| tailscale kernel | 5093.2 | 0.2 | 0.2 | 0.0 | 5684.5 | 5664.4 | 36.4 | 170.8 |
| tailscale kernel derp | 8016.1 | 0.3 | 0.3 | 0.0 | 313.9 | 331.0 | 31.8 | 168.2 |

Post-quantum against classical (handshake: median of fresh client starts; throughput: steady state):

| Mode | classical kex | classical handshake ms | classical download Mbit/s | classical upload Mbit/s | hybrid kex | hybrid handshake ms | hybrid download Mbit/s | hybrid upload Mbit/s | require-pq kex | require-pq handshake ms | require-pq download Mbit/s | require-pq upload Mbit/s |
|---|---|---:|---:|---:|---|---:|---:|---:|---|---:|---:|---:|
| ws | curve25519-sha256 | 5.8 | 8941.4 | 8331.5 | mlkem768x25519-sha256 | 5.8 | 9519.2 | 7952.4 | mlkem768x25519-sha256 | 5.7 | 8538.3 | 8021.9 |
| socks | curve25519-sha256 | 5.9 | 8673.7 | 7892.2 | mlkem768x25519-sha256 | 6.0 | 8770.8 | 7871.8 | mlkem768x25519-sha256 | 6.0 | 8596.7 | 8201.3 |
| vpn-socks | curve25519-sha256 | 5.9 | 9585.0 | 8246.7 | mlkem768x25519-sha256 | 6.0 | 9247.8 | 7428.6 | mlkem768x25519-sha256 | 6.0 | 9025.0 | 8517.3 |
| quic ws | curve25519-sha256 | 42.4 | 3307.7 | 3343.7 | mlkem768x25519-sha256 | 42.7 | 3267.3 | 3362.0 | mlkem768x25519-sha256 | 43.0 | 3195.7 | 3226.5 |
| quic socks | curve25519-sha256 | 38.3 | 3223.2 | 3267.6 | mlkem768x25519-sha256 | 38.9 | 3230.2 | 3385.8 | mlkem768x25519-sha256 | 38.8 | 3332.5 | 3192.2 |
| vpn-tun | curve25519-sha256 | 76.5 | 2814.1 | 2198.0 | mlkem768x25519-sha256 | 76.6 | 2792.4 | 2182.5 | mlkem768x25519-sha256 | 76.6 | 2749.5 | 2214.9 |
| vpn-l3 | curve25519-sha256 | 314.9 | 1843.3 | 2024.1 | mlkem768x25519-sha256 | 313.9 | 1805.2 | 1996.1 | mlkem768x25519-sha256 | 305.4 | 1821.4 | 1987.3 |

### wan (delay 20ms rate 100mbit each way)

| Contender | connect ms | latency median ms | latency p95 ms | jitter ms | download Mbit/s | upload Mbit/s | host CPU s | tunnel RSS MB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Better** | ↓ lower | ↓ lower | ↓ lower | ↓ lower | ↑ higher | ↑ higher | ↓ lower | ↓ lower |
| chisel-rs ws | 409.5 | 40.4 | 40.5 | 0.0 | 93.3 | 93.0 | 1.1 | 38.3 |
| chisel-rs ws +ext | 369.5 | 40.4 | 40.4 | 0.0 | 93.3 | 93.2 | 1.1 | 38.5 |
| chisel-rs ws +require-pq | 369.7 | 40.4 | 40.5 | 0.0 | 93.3 | 93.2 | 1.1 | 38.3 |
| chisel-rs ws +classical | 368.5 | 40.4 | 40.5 | 0.0 | 93.2 | 93.1 | 1.1 | 38.6 |
| chisel-rs socks | 451.4 | 40.4 | 40.5 | 0.0 | 93.2 | 93.2 | 1.0 | 38.3 |
| chisel-rs socks +ext | 449.9 | 40.4 | 40.5 | 0.0 | 93.3 | 93.1 | 1.0 | 39.6 |
| chisel-rs socks +require-pq | 450.5 | 40.4 | 40.5 | 0.0 | 93.2 | 93.2 | 1.0 | 37.9 |
| chisel-rs socks +classical | 450.2 | 40.5 | 40.6 | 0.1 | 93.2 | 93.1 | 1.1 | 38.4 |
| chisel-rs vpn-socks | 537.0 | 40.4 | 40.5 | 0.1 | 93.3 | 93.1 | 1.1 | 40.6 |
| chisel-rs vpn-socks +require-pq | 547.2 | 40.4 | 40.5 | 0.1 | 93.2 | 93.0 | 1.0 | 39.2 |
| chisel-rs vpn-socks +classical | 537.7 | 40.4 | 40.5 | 0.1 | 93.2 | 93.1 | 1.1 | 40.2 |
| chisel-rs quic ws | 448.2 | 40.5 | 40.6 | 0.1 | 91.2 | 90.7 | 1.8 | 46.4 |
| chisel-rs quic ws +require-pq | 447.5 | 40.5 | 40.7 | 0.1 | 91.3 | 90.8 | 1.8 | 47.1 |
| chisel-rs quic ws +classical | 448.0 | 40.6 | 40.7 | 0.1 | 91.2 | 90.8 | 1.8 | 47.1 |
| chisel-rs quic socks | 447.3 | 40.5 | 40.6 | 0.1 | 91.2 | 90.9 | 2.1 | 47.0 |
| chisel-rs quic socks +require-pq | 447.0 | 40.5 | 40.6 | 0.1 | 91.3 | 90.8 | 1.9 | 46.5 |
| chisel-rs quic socks +classical | 447.3 | 40.5 | 40.7 | 0.1 | 91.3 | 90.9 | 1.8 | 44.7 |
| chisel-rs vpn-tun | 744.5 | 40.5 | 40.6 | 0.1 | 93.3 | 91.6 | 2.0 | 40.5 |
| chisel-rs vpn-tun +offload | 739.0 | 40.5 | 40.7 | 0.1 | 93.2 | 91.6 | 1.8 | 40.2 |
| chisel-rs vpn-tun +jumbo | 740.8 | 40.4 | 40.7 | 0.1 | 93.3 | 91.8 | 1.7 | 40.7 |
| chisel-rs vpn-tun +require-pq | 738.9 | 40.5 | 40.7 | 0.1 | 93.3 | 91.6 | 2.1 | 40.7 |
| chisel-rs vpn-tun +classical | 746.1 | 40.6 | 40.7 | 0.1 | 93.2 | 91.7 | 2.1 | 40.4 |
| chisel-rs vpn-l3 | 1040.6 | 40.5 | 40.7 | 0.1 | 77.8 | 86.0 | 4.6 | 43.9 |
| chisel-rs vpn-l3 +offload | 1042.2 | 40.6 | 40.7 | 0.1 | 86.0 | 85.9 | 3.2 | 45.5 |
| chisel-rs vpn-l3 +require-pq | 1046.6 | 40.7 | 40.8 | 0.1 | 78.4 | 86.0 | 4.8 | 44.6 |
| chisel-rs vpn-l3 +classical | 1043.3 | 40.7 | 40.8 | 0.1 | 77.8 | 86.0 | 4.8 | 44.7 |
| go chisel ws | 411.4 | 40.4 | 40.5 | 0.1 | 93.0 | 64.9 | 1.6 | 37.5 |
| go chisel socks | 492.3 | 40.4 | 40.5 | 0.0 | 93.1 | 65.3 | 1.6 | 37.9 |
| wireguard (kernel) | 176.3 | 40.4 | 40.5 | 0.1 | 88.7 | 88.6 | 4.3 | n/a |
| openvpn udp | 1339.3 | 40.4 | 40.5 | 0.1 | 89.3 | 89.1 | 5.3 | 20.2 |
| openvpn tcp | 1801.5 | 40.4 | 40.6 | 4.1 | 51.1 | 47.3 | 3.2 | 20.2 |
| ssh socks | 739.6 | 40.5 | 40.5 | 0.1 | 93.3 | 64.9 | 1.4 | 19.7 |
| tailscale userspace | 6962.7 | 40.6 | 40.7 | 0.1 | 86.3 | 83.8 | 11.8 | 142.6 |
| tailscale userspace derp | 8369.3 | 40.7 | 40.8 | 0.1 | 80.5 | 65.2 | 24.0 | 141.5 |
| tailscale kernel | 5588.6 | 40.7 | 40.9 | 0.1 | 87.6 | 87.4 | 3.4 | 140.3 |
| tailscale kernel derp | 8309.0 | 40.9 | 41.0 | 0.1 | 81.5 | 82.1 | 16.1 | 163.3 |

Post-quantum against classical (handshake: median of fresh client starts; throughput: steady state):

| Mode | classical kex | classical handshake ms | classical download Mbit/s | classical upload Mbit/s | hybrid kex | hybrid handshake ms | hybrid download Mbit/s | hybrid upload Mbit/s | require-pq kex | require-pq handshake ms | require-pq download Mbit/s | require-pq upload Mbit/s |
|---|---|---:|---:|---:|---|---:|---:|---:|---|---:|---:|---:|
| ws | curve25519-sha256 | 366.5 | 93.2 | 93.1 | mlkem768x25519-sha256 | 367.1 | 93.3 | 93.2 | mlkem768x25519-sha256 | 367.2 | 93.3 | 93.2 |
| socks | curve25519-sha256 | 447.5 | 93.2 | 93.1 | mlkem768x25519-sha256 | 448.6 | 93.3 | 93.1 | mlkem768x25519-sha256 | 448.1 | 93.2 | 93.2 |
| vpn-socks | curve25519-sha256 | 448.2 | 93.2 | 93.1 | mlkem768x25519-sha256 | 448.1 | 93.3 | 93.1 | mlkem768x25519-sha256 | 447.9 | 93.2 | 93.0 |
| quic ws | curve25519-sha256 | 443.2 | 91.2 | 90.8 | mlkem768x25519-sha256 | 444.2 | 91.2 | 90.7 | mlkem768x25519-sha256 | 443.7 | 91.3 | 90.8 |
| quic socks | curve25519-sha256 | 448.0 | 91.3 | 90.9 | mlkem768x25519-sha256 | 448.5 | 91.2 | 90.9 | mlkem768x25519-sha256 | 448.3 | 91.3 | 90.8 |
| vpn-tun | curve25519-sha256 | 542.8 | 93.2 | 91.7 | mlkem768x25519-sha256 | 543.7 | 93.3 | 91.6 | mlkem768x25519-sha256 | 544.6 | 93.3 | 91.6 |
| vpn-l3 | curve25519-sha256 | 1030.0 | 77.8 | 86.0 | mlkem768x25519-sha256 | 1029.5 | 77.8 | 86.0 | mlkem768x25519-sha256 | 1032.3 | 78.4 | 86.0 |

### lossy (delay 20ms loss 1% rate 100mbit each way)

| Contender | connect ms | latency median ms | latency p95 ms | jitter ms | download Mbit/s | upload Mbit/s | host CPU s | tunnel RSS MB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Better** | ↓ lower | ↓ lower | ↓ lower | ↓ lower | ↑ higher | ↑ higher | ↓ lower | ↓ lower |
| chisel-rs ws | 410.7 | 40.6 | 40.6 | 5.1 | 7.6 | 4.3 | 1.2 | 37.7 |
| chisel-rs ws +ext | 662.0 | 40.5 | 40.6 | 5.0 | 4.6 | 3.9 | 1.1 | 37.5 |
| chisel-rs ws +require-pq | 370.3 | 40.5 | 40.7 | 15.0 | 3.6 | 3.4 | 1.1 | 37.0 |
| chisel-rs ws +classical | 369.7 | 40.5 | 40.8 | 14.9 | 6.6 | 4.4 | 1.1 | 37.5 |
| chisel-rs socks | 450.3 | 40.5 | 40.7 | 9.9 | 4.0 | 13.8 | 1.3 | 37.4 |
| chisel-rs socks +ext | 451.6 | 40.6 | 40.6 | 0.1 | 5.0 | 5.2 | 1.1 | 37.9 |
| chisel-rs socks +require-pq | 451.4 | 40.5 | 40.7 | 14.8 | 4.8 | 4.2 | 1.1 | 37.7 |
| chisel-rs socks +classical | 450.9 | 40.6 | 285.4 | 30.2 | 3.2 | 4.1 | 1.1 | 38.6 |
| chisel-rs vpn-socks | 539.4 | 40.5 | 40.6 | 10.0 | 4.2 | 3.7 | 1.0 | 40.4 |
| chisel-rs vpn-socks +require-pq | 538.9 | 40.5 | 40.6 | 10.0 | 4.2 | 3.4 | 1.1 | 39.9 |
| chisel-rs vpn-socks +classical | 539.6 | 40.5 | 40.6 | 0.1 | 4.2 | 4.3 | 1.1 | 40.1 |
| chisel-rs quic ws | 446.8 | 40.4 | 40.6 | 6.6 | 9.8 | 12.1 | 1.2 | 45.1 |
| chisel-rs quic ws +require-pq | 528.6 | 40.5 | 40.7 | 4.4 | 7.0 | 6.5 | 1.3 | 45.3 |
| chisel-rs quic ws +classical | 1451.9 | 40.7 | 40.8 | 4.5 | 7.1 | 9.4 | 1.2 | 44.4 |
| chisel-rs quic socks | 447.1 | 40.4 | 40.5 | 0.1 | 14.8 | 10.0 | 1.2 | 44.5 |
| chisel-rs quic socks +require-pq | 447.3 | 40.4 | 40.5 | 0.1 | 27.3 | 6.2 | 1.2 | 46.7 |
| chisel-rs quic socks +classical | 447.4 | 40.5 | 40.7 | 6.6 | 8.1 | 9.8 | 1.2 | 44.4 |
| chisel-rs vpn-tun | 742.8 | 40.5 | 40.8 | 5.0 | 5.7 | 3.8 | 1.1 | 39.4 |
| chisel-rs vpn-tun +offload | 746.7 | 40.6 | 40.7 | 5.0 | 3.7 | 6.3 | 1.2 | 40.3 |
| chisel-rs vpn-tun +jumbo | 744.9 | 40.6 | 40.8 | 10.0 | 8.0 | 5.3 | 1.2 | 40.9 |
| chisel-rs vpn-tun +require-pq | 743.0 | 40.6 | 40.7 | 10.0 | 4.5 | 3.5 | 1.2 | 39.1 |
| chisel-rs vpn-tun +classical | 744.9 | 40.6 | 40.7 | 10.0 | 4.0 | 4.2 | 1.1 | 40.4 |
| chisel-rs vpn-l3 | 1346.9 | 40.6 | 40.7 | 10.1 | 7.0 | 4.5 | 1.4 | 43.4 |
| chisel-rs vpn-l3 +offload | 1343.9 | 40.6 | 40.7 | 20.1 | 4.5 | 3.1 | 1.2 | 43.4 |
| chisel-rs vpn-l3 +require-pq | 1343.5 | 40.6 | 40.7 | 19.9 | 6.0 | 3.6 | 1.2 | 43.2 |
| chisel-rs vpn-l3 +classical | 1041.2 | 40.6 | 40.8 | 20.1 | 9.2 | 4.0 | 1.2 | 43.4 |
| go chisel ws | 411.8 | 40.4 | 40.6 | 4.9 | 4.7 | 4.9 | 0.9 | 37.7 |
| go chisel socks | 493.2 | 40.4 | 40.5 | 15.0 | 3.4 | 3.9 | 1.1 | 37.9 |
| wireguard (kernel) | 175.8 | 40.4 | 40.5 | 7.8 | 3.1 | 6.9 | 1.0 | n/a |
| openvpn udp | 1341.8 | 40.5 | 40.6 | 15.0 | 5.9 | 2.0 | 1.1 | 20.1 |
| openvpn tcp | 2104.3 | 40.5 | 120.8 | 14.9 | 3.3 | 5.1 | 0.9 | 20.2 |
| ssh socks | 793.0 | 40.5 | 40.6 | 15.0 | 4.3 | 4.2 | 1.5 | 23.6 |
| tailscale userspace | 5322.9 | 40.5 | 41.2 | 20.4 | 10.9 | 7.1 | 4.5 | 147.5 |
| tailscale userspace derp | 8640.2 | 40.6 | 93.0 | 11.2 | 3.6 | 3.4 | 2.8 | 136.1 |
| tailscale kernel | 6834.1 | 40.7 | 40.9 | 15.0 | 3.3 | 6.1 | 1.3 | 138.9 |
| tailscale kernel derp | 8809.3 | 40.8 | 41.0 | 5.8 | 4.8 | 3.6 | 1.8 | 143.5 |

Post-quantum against classical (handshake: median of fresh client starts; throughput: steady state):

| Mode | classical kex | classical handshake ms | classical download Mbit/s | classical upload Mbit/s | hybrid kex | hybrid handshake ms | hybrid download Mbit/s | hybrid upload Mbit/s | require-pq kex | require-pq handshake ms | require-pq download Mbit/s | require-pq upload Mbit/s |
|---|---|---:|---:|---:|---|---:|---:|---:|---|---:|---:|---:|
| ws | curve25519-sha256 | 367.5 | 6.6 | 4.4 | mlkem768x25519-sha256 | 368.2 | 4.6 | 3.9 | mlkem768x25519-sha256 | 610.4 | 3.6 | 3.4 |
| socks | curve25519-sha256 | 448.3 | 3.2 | 4.1 | mlkem768x25519-sha256 | 449.0 | 5.0 | 5.2 | mlkem768x25519-sha256 | 449.5 | 4.8 | 4.2 |
| vpn-socks | curve25519-sha256 | 448.0 | 4.2 | 4.3 | mlkem768x25519-sha256 | 448.4 | 4.2 | 3.7 | mlkem768x25519-sha256 | 448.2 | 4.2 | 3.4 |
| quic ws | curve25519-sha256 | 443.5 | 7.1 | 9.4 | mlkem768x25519-sha256 | 444.1 | 9.8 | 12.1 | mlkem768x25519-sha256 | 497.6 | 7.0 | 6.5 |
| quic socks | curve25519-sha256 | 448.0 | 8.1 | 9.8 | mlkem768x25519-sha256 | 448.2 | 14.8 | 10.0 | mlkem768x25519-sha256 | 448.1 | 27.3 | 6.2 |
| vpn-tun | curve25519-sha256 | 544.3 | 4.0 | 4.2 | mlkem768x25519-sha256 | 545.6 | 5.7 | 3.8 | mlkem768x25519-sha256 | 546.1 | 4.5 | 3.5 |
| vpn-l3 | curve25519-sha256 | 1030.2 | 9.2 | 4.0 | mlkem768x25519-sha256 | 1031.5 | 7.0 | 4.5 | mlkem768x25519-sha256 | 1031.0 | 6.0 | 3.6 |

<!-- VPNBENCH:END -->

## What the numbers say (crs-t1s2)

Read from the run above (v0.4.1, `66259cff`, one run per profile on a shared runner) and the same
harness on v0.4.0 (`2fbc9b7e`, [run 48846661364](bench/history/2026-12-11-48846661364.md)). Single
5 s measurements: the `lan` and `wan` rows repeat to a few percent between the two runs, the
`lossy` rows do not (the same contender varies two to three times), so no `lossy` ranking below is a
finding.

**Post-quantum costs nothing you can measure.** chisel-rs negotiates the hybrid ML-KEM exchange by
default, so `--require-pq` changes no behaviour on a chisel-rs to chisel-rs link (its kex column
is `mlkem768x25519-sha256` either way), and the classical build, which negotiates
`curve25519-sha256`, and `--require-pq` differ from it by at most 1.6 ms of handshake on `wan` (368.1 against 367.8 ms
for a forwarded port, 448.9 against 450.5 ms for SOCKS, and the same within a millisecond for QUIC and
the TUN) and by nothing in steady-state throughput. The handshake is the whole cost, and it is
smaller than the run-to-run spread. The server's key exchange work is measured on its own in
[perf.md](../perf.md) (about 0.1 ms).

**QUIC.** On `wan` it matches the websocket path (91.3 against 93.2 Mbit/s) at a connect time
of 438 ms against 371 to 411 ms. On `lan` it carries 5.6 Gbit/s where the websocket path carries
11.4 Gbit/s, for the same CPU: UDP and QUIC's per-packet work, not the link, is the limit there. On
`lossy` it was ahead of the websocket path in both runs (17.7 and 13.6 Mbit/s against 4 to 5.6 on v0.4.1,
6.8 against 3.9 on v0.4.0), which is what it is for, but a single 5 s run cannot size the gain.

**Tailscale.** Its kernel mode on `lan` (6.4 Gbit/s) is ahead of everything but chisel-rs's
forwarded-port, SOCKS and `vpn-socks` modes (10.3 to 11.5 Gbit/s) and ssh (6.9); userspace mode is at 4.2 Gbit/s, near
WireGuard's 4.2. On `wan` it reaches 86 to 88 Mbit/s direct and 80 Mbit/s through the relay, below
chisel-rs's 93. It uses 138 to 171 MB of memory against chisel's 45 and takes 3.4 to 4.0 s to join
and find a direct path (5.8 to 7.6 s through the relay), against chisel's 0.05 to 0.74 s.

### Where chisel loses, and why

| Gap | Numbers (v0.4.1) | Why |
|---|---|---|
| `vpn-tun`, `lan`: download | 1.3 Gbit/s, against WireGuard 4.2 and Tailscale kernel 6.4; upload is 3.2, so download is 2.4 times slower than upload | The client terminates the device's TCP in a userspace stack (smoltcp) and carries each connection as a stream (decision 0007 §1): every byte crosses the device, the stack and the SSH channel in user space. The kernel tunnels copy it once. Why download is the slower way is not profiled; the client's stack receiving and acknowledging it is the likely place. |
| Connect time on `wan` | TUN 737 ms, `vpn-socks` 532, forwarded port 371 to 411, QUIC 438; WireGuard 172 | A chisel connection is a TCP handshake, an HTTP upgrade, an SSH key exchange, authentication, then the VPN setup, each waiting round trips (40 ms each here): a fresh client reaches its first answer in about nine for the plain tunnel (368 ms) and thirteen for the TUN (538 ms), the connect column's first start in eighteen. WireGuard needs one. Tailscale is slower than all of them. |
| QUIC on `lan` | 5.6 Gbit/s, Tailscale kernel 6.4 | Per-packet cost of QUIC in user space; it is still ahead of WireGuard (4.2). |

Not gaps: on `wan` every chisel-rs mode fills the link (93 Mbit/s against WireGuard's 88.6), and the
Go client's upload on `wan` (64.7) is what chisel-rs fixed, not what it lost. Host CPU on `wan` is
2.0 s for the TUN against WireGuard's 4.3 and Tailscale's 2.7 to 18.9 (userspace through the relay).

