# Running the VPN over a TUN device (Linux)

Decision 0007 §8, crs-10g.4. The client's VPN has two modes: userspace (a SOCKS5 or HTTP
proxy, no privileges) and a packet device. On Linux the packet device can be a **TUN that an
admin creates once**: after that the chisel-rs client attaches to it without any privileges.
Embedders use `chisel_client::vpn::tun` (the `vpn` cargo feature, Linux only).

## One-time setup (as root)

```bash
sudo ip tuntap add dev tun7 mode tun user "$USER"
sudo ip link set dev tun7 up
```

The device belongs to that user and outlives the client. Nothing here is needed again until
reboot (add the same two commands to a unit or `networkd` config to make it permanent).

## What the client does

`Tun::open("tun7")` attaches to the existing device. It never creates one: when the device
is missing or not yours, or `/dev/net/tun` is not accessible, the error says what to run
(the commands above, or `sudo modprobe tun`). `Tun::into_device(capacity)` gives the
`PacketDevice` for `VpnConfig::new`; the client then carries the device's packets over the
tunnel.

## A descriptor from a launcher or the TUN helper (Linux)

Someone else may open the TUN and hand the client its descriptor: the
[TUN helper](vpn-helper.md) (`chisel-tun-helper`, which holds `CAP_NET_ADMIN` so the client does
not) or a launcher such as systemd or a small script. The descriptor must be a TUN created
without packet information (the helper's and `ip tuntap` devices are).

- The command line: `chisel client --extended --identity K --vpn-tun-fd 3 <server>`, with
  descriptor 3 open and inherited. No remote is needed. `--vpn-route` narrows the networks
  asked for; `--vpn-socks` and `--vpn-http` cannot be combined with it (a device and the
  userspace proxies are two ways to carry the VPN). It is an extension flag (`--extended`), and
  needs Linux and a build with the `vpn` cargo feature, as the Linux release archives are (from
  v0.5); from source, `cargo build --release --features vpn`.
  Anything else is refused at start-up, before connecting, with the descriptor named.
- Embedders: `Tun::from_fd(name, mtu, fd)` takes an `OwnedFd` (what the helper's `open_tun`
  returns), and `Tun::from_inherited_fd(raw)` adopts a number a launcher passed down, asking the
  kernel for the name and MTU (`TUNGETIFF`); it works on a duplicate, so the original stays
  the caller's.
- **Offloaded frames (opt-in, crs-obsp).** Open the device with `IFF_VNET_HDR` as well
  (`TUNSETIFF` flags `IFF_TUN | IFF_NO_PI | IFF_VNET_HDR`; the Bench-VPN launcher does it for its
  `vpn-tun +offload` row, and the [TUN helper](vpn-helper.md) does when asked for `vnet-hdr`,
  `Helper::open_tun_offloaded`) and the client notices, whichever way the descriptor arrives: it asks the kernel for TCP segmentation offload
  and reads and writes frames of up to 64 KiB, so one read or write carries what took dozens, and
  each flow's acknowledgements come back per frame, not per segment. Nothing else changes: the
  engine still sees ordinary packets, and a descriptor opened without the flag behaves as before.
  The client's TCP follows the device's own MTU: `ip link set dev NAME mtu 9000` makes the
  stack's segments up to 8960 bytes, which is the bigger lever (about 0.95 to 5.2 Gbit/s download
  on the `lan` bench profile, [numbers](bench/vpn-tun-offload.md)). Only TCP, whose flows end in the
  client's stack, gains; UDP and ICMP above the VPN's channel MTU (1400) are answered with "too
  big", as before. Embedders: `Tun::open_offloaded(name)`, `Tun::offloaded()`.
- Addresses, routes and the MTU are not the client's to apply: the helper's `add-addr` and
  `route-add` commands, or the `ip` lines of `Tun::setup_commands`, do it.

## Addresses, routes and MTU

The server grants the client's addresses, routes and MTU (`VpnSetup`) on every connection;
the adapter does not change network configuration on its own. `Tun::setup_commands(&setup)`
lists the commands that apply it:

```bash
sudo ip addr add 100.64.1.2/32 dev tun7        # the granted address
sudo ip link set dev tun7 mtu 1400             # only when the device's MTU is higher
sudo ip route add 10.0.0.0/8 dev tun7          # one per granted route
```

**The MTU.** The packet channel carries packets up to the granted MTU (1400 by default, never
below 1280). A device with a higher MTU makes the kernel send packets the channel drops: set
the device's MTU to the granted one (`Tun::mtu_warning` tells you when it is higher).

**The server's own address must not be routed through the TUN.** The client's carrier
connection to the server has to keep leaving through the normal network; if it were routed
into the VPN, the VPN's packets would loop into the VPN. When a granted route covers the
server (a full tunnel, `0.0.0.0/0`), first add a host route for it through your normal
gateway:

```bash
sudo ip route add <server-ip>/32 via <your-gateway>
```

## TCP over TCP

The carrier is a TCP (or TLS) connection. The client terminates the device's TCP itself and
carries each connection as a byte stream (decision 0007 §1), so a TCP connection inside the
VPN does not suffer from retransmissions on both layers; UDP and ICMP are carried as packets.

## Testing

`cargo test -p chisel-rs-client --features vpn vpn::tun` runs everything but the real-device
test, which needs a device (as above, with `10.77.0.1/24` on it) named in `CHISEL_TEST_TUN`.
Without it the test skips and says why. The `tun` job of `.github/workflows/rust.yml` makes
one on a GitHub runner and runs it unprivileged.

## Not yet

macOS (`utun`) and Windows (`wintun`) adapters are follow-on beads; so is a CLI flag that
opens a TUN by name (`--vpn-tun-fd` takes a descriptor).
