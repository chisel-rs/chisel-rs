# The TUN helper (`chisel-tun-helper`)

Decision [0007](decisions/0007-vpn-mode.md) §8 (crs-10g.5). To route a machine's traffic through
the VPN, something has to create a TUN device and add routes, and that needs `CAP_NET_ADMIN`.
Running the whole chisel client as root for that is a large privilege for a client that parses
network input. The helper is the small alternative: a separate binary that holds the capability,
and a client that holds none.

```text
 unprivileged chisel client                    chisel-tun-helper (CAP_NET_ADMIN only)
        │   open-tun chisel0 1400                      │
        ├─────────────── Unix socket ─────────────────▶│  creates /dev/net/tun, sets MTU, up
        │◀──── ok + the TUN's fd (SCM_RIGHTS) ─────────┤
        │   route-add chisel0 10.0.0.0/8               │
        ├─────────────────────────────────────────────▶│  ip route add 10.0.0.0/8 dev chisel0
```

The client reads and writes packets on the descriptor it received; the helper never sees them. It
has no network code of its own: its only inputs are the commands on its Unix socket.

## Commands

One text line each, at most 256 bytes; a reply is `ok`, `ok <words>` or `err <why>`.

| Command | Does |
| --- | --- |
| `hello <version>` | names the client's protocol version; the reply is `ok 2 vnet-hdr` (the helper speaks protocol 2 and offers offloaded frames), and another version is refused, naming both |
| `open-tun <name> <mtu> [vnet-hdr]` | creates the TUN (MTU 576 to 9000), brings it up, and returns its descriptor with the `ok`; with `vnet-hdr`, the device carries offloaded frames and the reply is `ok vnet-hdr` |
| `addr <name> <addr>/<len>` | gives the TUN an address |
| `route-add <name> <prefix>` | routes a prefix through the TUN |
| `route-del <name> <prefix>` | removes a route this connection added |
| `close <name>` | removes the routes this connection added and forgets the TUN |

A connection can only address the TUNs it opened itself, and the routes it added are removed when
it closes the TUN or drops. The device itself is not persistent: it goes when the last
descriptor of it closes, so a crashed client leaves nothing behind.

## Offloaded frames (`vnet-hdr`, crs-6jii)

Off unless the client asks. `open-tun <name> <mtu> vnet-hdr` opens the device with
`IFF_VNET_HDR` and tells the kernel it may hand over large TCP packets, with the fixed set
`TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6` (`TUNSETOFFLOAD`). The client names the mode, and a
word other than `vnet-hdr` is refused; if the kernel refuses the offloads the open fails and the
device goes. The fixed set is for a predictable protocol, not a security control: offloads grant
no privilege, and whoever holds the descriptor, unprivileged, can call `TUNSETOFFLOAD` on it
itself (the client does too). What the helper guards is creating the device, its name and its
routes. Each frame on the descriptor then leads with a 10-byte
`virtio_net_hdr` and may be a TCP packet of up to 64 KiB, which is what the client's offloaded
I/O reads and writes ([vpn-tun.md](vpn-tun.md)): about 37% more download than the plain device
in the same Bench-VPN run (crs-hpvf), and the row `chisel-rs vpn-tun +helper` measures it
through the helper ([numbers](bench/vpn-tun-helper-offload.md)).

The mode is said twice, so a client never reads offloaded frames as plain packets or back: the
reply names it (`ok vnet-hdr`, a bare `ok` for a plain device), and the descriptor itself carries
it, which `Tun::from_fd` asks the kernel for (`TUNGETIFF`). `from_fd` also refuses a descriptor
that is a TAP, carries packet information, or belongs to another interface than the one asked
for, as `from_inherited_fd` does, so a process posing as the helper cannot have frames misread.
A descriptor the client refuses is closed on the helper too (`close <name>`), so the name can be
asked for again. A `hello` naming another version than 2 is refused.

**Versions.** Protocol 1 (before crs-6jii) had no `hello` and no frame mode. A plain `open-tun`
is the same in both, so a client that needs no offload works with either helper and sends no
`hello`. A client that wants offloaded frames says `hello 2` first: a protocol-1 helper answers
`err unknown command`, and the client stops there with "upgrade chisel-tun-helper", having sent
it nothing it would read another way. A helper never sees an older client's `vnet-hdr`.

## Who may use it

The helper asks the kernel for the peer's uid (`SO_PEERCRED`), which the peer cannot forge, and
serves it only if the uid was named with `--allow-user NAME` or `--allow-uid UID`. It has no
default: started without one, it refuses to run. A peer that is not allowed gets
`err not allowed` for every command. The socket's file mode is 0666 on purpose: the uid check is
the authentication, and the mode of its directory can narrow who can reach it.

The names it will create start with a prefix (`--tun-prefix`, default `chisel`) and are at most
15 letters, digits, `-`, `_` and `.`, so it cannot be asked to touch `eth0`. One connection may
hold at most 4 TUNs and 256 routes.

## Install (Linux, systemd)

Each Linux release archive (`chisel-rs_<version>_linux_<arch>[_musl].tar.gz`) holds the helper
and its unit beside `chisel`. Check the archive against the release's `SHA256SUMS` (and with
`gh attestation verify`, see the README), unpack it, and install:

```bash
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf chisel-rs_<version>_linux_x86_64.tar.gz
cd chisel-rs_<version>_linux_x86_64
sudo install -m 0755 chisel-tun-helper /usr/local/bin/
sudo install -m 0644 chisel-tun-helper.service /etc/systemd/system/
sudo systemctl edit --full chisel-tun-helper.service   # set --allow-user to your account
sudo systemctl enable --now chisel-tun-helper
```

The helper is not on crates.io (a root-capable daemon is not something to `cargo install`).
To build it from a checkout instead, `cargo build --release -p chisel-rs-tun-helper` puts the
binary in `target/release/` (in `target/<triple>/release/` with `--target`), and the unit is
`crates/tun-helper/systemd/chisel-tun-helper.service`: install both as above.

The unit, `chisel-tun-helper.service`, runs as a dynamic user that holds `CAP_NET_ADMIN` and
nothing else (`AmbientCapabilities`, `CapabilityBoundingSet`, `NoNewPrivileges`). It may open
only `/dev/net/tun`, use only Unix and netlink sockets (`RestrictAddressFamilies`), and cannot
write to the file system. It stays in the host's network namespace: a `PrivateNetwork=` would put
the TUN where nothing can reach it. The socket is `/run/chisel-tun-helper/helper.sock`.

The helper runs `ip` for the MTU, addresses and routes, by absolute path, with its arguments as
an array and an empty environment, never through a shell.

## The client side

The library `chisel_tun_helper::client::Helper` connects to the socket and returns the TUN as an
`OwnedFd`:

```rust,ignore
let helper = chisel_tun_helper::client::Helper::connect("/run/chisel-tun-helper/helper.sock")?;
let fd = helper.open_tun("chisel0", 1400)?;          // or open_tun_offloaded (vnet-hdr)
helper.add_route("chisel0", "10.0.0.0/8".parse()?)?;
// `fd` is the packet device: hand it to the VPN engine.
```

Handing that descriptor to the client's packet-device engine is `Tun::from_fd(name, mtu, fd)`
(the name and MTU asked of `open_tun`), then `into_device` for `VpnConfig::new`; `from_fd` sees
from the descriptor whether it carries offloaded frames. `Helper::hello` says which protocol
the helper speaks and whether it offers them. The `chisel`
binary does it for a descriptor passed down by a launcher: `chisel client --extended
--vpn-tun-fd N` (Linux, a build with the `vpn` feature; see [vpn-tun.md](vpn-tun.md)). A
launcher that asks this helper for the TUN and routes (`Helper::open_tun`, `add_route`) and then
starts the client with the descriptor open is the unprivileged client with no `CAP_NET_ADMIN`.
Whether to publish this crate so such launchers can depend on it is the maintainer's open
question (it is `publish = false` today).

## Not yet

- **macOS (launchd)** and **Windows (a service)**: the helper is Linux-only. A macOS daemon would
  create a `utun` and pass it the same way; Windows has no descriptor passing, so it needs a
  different handoff. Both are follow-on beads.
- **Socket activation** (`LISTEN_FDS`), so the helper can start on demand.

## Tests

Unit tests cover the command parsing, the name rules, the peer-uid check, descriptor passing over
a socketpair, whole sessions against a recording backend, and the version check and frame modes
against a scripted protocol-1 helper, none of which need root. The
real-TUN tests (`crates/tun-helper/tests/real_tun.rs`, including that an offloaded device carries
`IFF_VNET_HDR` and a plain one does not) need root and `/dev/net/tun`, and skip with their reason
otherwise (root in an unprivileged user and network namespace, `unshare -rn`, is enough); CI runs it under `sudo` in `rust.yml` (job `real-tun`) and fails the job if it
skipped.
