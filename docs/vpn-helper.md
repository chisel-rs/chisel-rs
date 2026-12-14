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
| `forward <name> on\|off` | switches IPv4 forwarding on the TUN (`/proc/sys/net/ipv4/conf/<name>/forwarding`), never the global switch; the helper's table first holds the TUN to its masquerades (see below); needs `--allow-nat` |
| `nat <name> <prefix> <oif>` | masquerades IPv4 traffic from `<prefix>` that came in on the TUN as it leaves through `<oif>`; needs `--allow-nat`, see below |

A connection can only address the TUNs it opened itself, and the routes, forwarding and
masquerades it added are removed when it closes the TUN or drops. The device itself is not persistent: it goes when the last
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
it nothing it would read another way. A helper never sees an older client's `vnet-hdr`. Protocol 2
also has `forward` and `nat` (crs-rqvn; 2 had not been released before them): a helper without
them answers `err unknown command`, which the server reports as it stops, and a client that
sends neither works with any helper of protocol 2.

## Who may use it

The helper asks the kernel for the peer's uid (`SO_PEERCRED`), which the peer cannot forge, and
serves it only if the uid was named with `--allow-user NAME` or `--allow-uid UID`. It has no
default: started without one, it refuses to run. A peer that is not allowed gets
`err not allowed` for every command. The socket's file mode is 0666 on purpose: the uid check is
the authentication, and the mode of its directory can narrow who can reach it.

The names it will create start with a prefix (`--tun-prefix`, default `chisel`) and are at most
15 letters, digits, `-`, `_` and `.`, so it cannot be asked to touch `eth0`. One connection may
hold at most 4 TUNs and 256 routes.

## Forwarding and NAT (`--allow-nat`, crs-rqvn)

Off unless the helper was started with both `--allow-nat PREFIX` (an IPv4 prefix, repeatable) and
`--nat-out IFACE` (repeatable); one without the other is refused at start. Without them `forward`
and `nat` answer `err not allowed: the helper was started without --allow-nat`. This is what lets
the server's `--vpn-l3-nat` make the VPN pool reach the internet (decision 0019 §4) without the
server ever holding a privilege: the helper's own start, written by the operator, bounds what the
unprivileged side can ask for.

- **Narrow arguments.** `nat` takes a TUN this connection opened, a prefix inside an `--allow-nat`
  prefix (`err … is not inside --allow-nat`) and an interface named by `--nat-out`
  (`err … is not a --nat-out interface`); interface names follow the same rule as TUN names
  (at most 15 letters, digits, `-`, `_` and `.`), and nothing from the client reaches a rule except
  those checked words. A connection holds at most 8 masquerades. `forward` takes only a TUN this
  connection opened.
- **One table.** Every rule lives in the nftables table `ip chisel_tun_helper`, rebuilt whole in one
  `nft -f` transaction on each change, so the kernel holds exactly what live connections asked for:
  a masquerade per entry (chain `postrouting`) of what came in on its TUN (`iifname`), and, in chain
  `forward`, traffic to a TUN the helper masquerades or forwards, from any interface, only as
  replies (`ct state established,related`), so no destination (a LAN host, a container on a bridge
  that already forwards) can reach the clients unasked (decision 0007). `nft` runs by absolute
  path, like `ip`.
- **What a forwarded TUN may send.** From a TUN whose forwarding the helper switched on, chain
  `forward` accepts only a source inside one of its masquerades' prefixes leaving through that
  masquerade's interface, and drops everything else from it: another interface, another TUN, a
  source outside its prefixes, or anything at all before its first `nat`. The table holds the TUN
  before its forwarding is switched on, and lets go of it only after it is switched off, so whoever
  holds the TUN's descriptor (the server) can never use it to forward past its masquerades.
- **The outgoing interface.** IPv4 forwards a packet when forwarding is on for the interface it came
  in on, so the replies arriving on `<oif>` need forwarding on `<oif>` too. If `<oif>` does not
  forward already, the helper switches it on and adds a guard: forwarded traffic arriving on
  `<oif>` may go only to the TUNs that masquerade through it, and everything else is dropped, so no
  other path through the host opens. It switches it back when its last masquerade goes; if that
  fails, it logs it and keeps the interface guarded, and with no masquerade left the guard drops
  everything forwarded from it. An interface that already forwarded is left as it was, without a
  guard: that routing is the operator's.
- **Teardown, also after a crash.** Closing the TUN or dropping the connection removes its entries
  and switches back what was switched for it. A TUN whose forwarding will not switch off (other than
  because it is gone) keeps its drop in the table, logged, and stays noted for the next start. The outgoing interfaces and the TUNs the helper
  switched on are written to a state file (`--state PATH`, default
  `/run/chisel-tun-helper/nat-state`; `out <name>` and `tun <name>` lines) before they are
  switched. A helper that starts switches back what the file lists, then removes its table, before
  it serves anyone. An interface that is gone (`ENOENT`, `ENODEV`: a `ppp0` or `wg0` that went with
  its link) is logged and passed over; another failure leaves the table and the names left in the
  file, and the helper refuses to start. Without `--allow-nat` none of this runs unless an earlier
  run left a state file: a missing state directory is nothing to clean, and the helper creates it
  (0700) only with `--allow-nat`, so a helper run by hand with its own `--socket` needs no
  `/run/chisel-tun-helper`.
- **The state file's directory.** It is opened once (not through a link) and must be owned by the
  helper's effective uid and writable by no one else; every later open, write, rename and removal of
  the file goes through that directory's descriptor (`openat`, `renameat`, `unlinkat`). The file is
  written to a fresh file, created new (0600), then renamed over; it is read with `O_NOFOLLOW` and
  `O_NONBLOCK`, only if it is a regular file of at most 64 KiB, so a planted link, FIFO or huge file
  is refused rather than followed, waited on or read whole. The fresh file is synced before the
  rename and the directory after, so a power loss leaves the old file or the new one, never an
  empty one. A name read back is used only if it is an interface name on an `out` line (whatever
  `--nat-out` says now: a run with NAT that crashed is undone by a start without it) or a TUN of
  the helper's prefix on a `tun` line.
- **When the helper goes first.** The server holds the TUN's descriptor, so a helper that crashes
  while the server runs would leave the device, its routes and its forwarding in place, unguarded
  once a restarted helper removed its table. So the server watches its connection to the helper,
  and when it closes the server stops with `--vpn-helper: the TUN helper's connection closed`,
  closing the device, which takes its routes and forwarding with it. The restarted helper switches
  back whatever the state file still names. A killed helper therefore leaves nothing forwarding:
  not past the server noticing, and not past the helper's next start.
- **IPv6 is not covered.** The table is family `ip`: every rule above, the TUN's egress limit, the
  replies-only rule into the TUN and the guard, applies to IPv4 alone. `forward` is IPv4 only:
  per-interface IPv6 forwarding does not make the kernel forward (`net.ipv6.conf.all.forwarding`
  does), and a routed IPv6 pool needs no NAT, so IPv6 forwarding, and any firewall for the IPv6 pool
  the server routes into its device, stay the operator's. A host with IPv6 forwarding on forwards
  the IPv6 pool as its own rules say.

The unit keeps `/proc/sys` read-only (`ProtectKernelTunables=yes`), so NAT needs a drop-in that
opens the per-interface IPv4 switches and keeps the state file across restarts:

```ini
# /etc/systemd/system/chisel-tun-helper.service.d/nat.conf (sudo systemctl edit chisel-tun-helper)
[Service]
ExecStart=
ExecStart=/usr/local/bin/chisel-tun-helper --allow-user alice --socket /run/chisel-tun-helper/helper.sock --allow-nat 100.64.0.0/10 --nat-out eth0
# `forward` writes /proc/sys/net/ipv4/conf/<if>/forwarding, which ProtectKernelTunables= makes read-only.
ReadWritePaths=/proc/sys/net/ipv4/conf
# The state file lives in /run/chisel-tun-helper: keep it when the helper stops or crashes, so its
# next start can switch back what it switched on.
RuntimeDirectoryPreserve=yes
```

## The server's L3 device (`--vpn-helper`)

`chisel server --vpn-l3 --vpn-helper /run/chisel-tun-helper/helper.sock` opens the L3 mode's device,
`chisel-l3`, through the helper (in place of `--vpn-tun-fd`) and routes both halves of the VPN pool
into it. The server's user must be one the helper allows. Making the pool reach beyond the server is
then either yours or, with `--vpn-l3-nat IFACE`, the helper's: the server asks for `forward chisel-l3
on` and `nat chisel-l3 <the pool's IPv4 prefix> IFACE`, which the helper grants only under the
drop-in above. All of it goes when the server stops, and the server stops when the helper's
connection closes (see "When the helper goes first" above).

```sh
chisel server --extended --extension-domain example.org --quic --vpn --vpn-l3 \
  --vpn-pool 100.64.0.0/16 --vpn-pool fd64::/64 --identities ./identities.json \
  --vpn-helper /run/chisel-tun-helper/helper.sock --vpn-l3-nat eth0
```

Without `--vpn-l3-nat`, the same by hand (the masquerade for IPv4; route the IPv6 prefix to the
server upstream instead):

```sh
sudo sysctl -w net.ipv4.conf.chisel-l3.forwarding=1 net.ipv4.conf.eth0.forwarding=1
sudo nft add table ip chisel_nat
sudo nft add chain ip chisel_nat postrouting '{ type nat hook postrouting priority srcnat; }'
sudo nft add rule ip chisel_nat postrouting ip saddr 100.64.0.0/16 oifname eth0 masquerade
```

Forwarding on `eth0` forwards whatever arrives there by the host's routes; firewall it (the helper's
guard does this for you).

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

`chisel client --vpn-helper /run/chisel-tun-helper/helper.sock` is the client's VPN over a TUN the
helper opens, symmetric with the server's `--vpn-helper` (above): one command, no launcher, and the
client's user needs no privilege, only to be one the helper allows. The client opens `chisel-vpn`
(its own name, so both ends can share a host) at MTU 1400, the packet channel's, and carries it as it
would a `--vpn-tun-fd`, in the stream mode or, with `--vpn-l3 auto|strict` and `--quic`, the L3 mode.
On every grant (after each connection) it gives the TUN exactly what the server granted:

- **its addresses**, each as a host address (`/32`, `/128`), once: the helper cannot take one back,
  so a later grant that moves the address stops the client (`--vpn-helper: the server moved this
  client's VPN address from … to …`), to be started again;
- **its routes**, as granted, **less the client's own path to the server**: the address of every
  hop's server and of the `--proxy` it dials, and of the QUIC peer once attached, is cut out of any
  granted route that holds it (`0.0.0.0/0` becomes the 32 prefixes around the server's address), so
  the session never carries itself. A later grant drops the routes it no longer has before adding
  new ones. A plan of more than 256 routes, the helper's limit a connection, stops the client.

The client logs `VPN: TUN chisel-vpn: addresses …, N routes, the path to the server (…) kept out`.
A refusal from the helper, or its connection closing (which takes the routes with it), stops the
client with the reason. Nothing is added to the client's routing beyond what the server granted;
DNS and anything else stay yours.

```sh
chisel client --extended --extension-domain example.org --quic --vpn-l3 strict \
  --identity ~/.chisel/id_ed25519 \
  --vpn-helper /run/chisel-tun-helper/helper.sock server.example.com:8080
```

`--vpn-tun-fd N` stays for a launcher of your own that opens the TUN and passes it down; then its
addresses and routes are yours too. A program embedding the client does what `--vpn-helper` does
with `chisel_rs::client::vpn::TunHelper` (`open_tun`, `add_addr`, `add_route`, `del_route`),
`Tun::from_fd(name, mtu, fd)` and `into_device` for `VpnConfig::new`, `tun_plan` for the plan of a
grant, and `Client::transport_addrs` and `Client::transport_changed` for the path to keep out.
`from_fd` sees from the descriptor whether it carries offloaded frames. Every helper reply is
checked: a descriptor is taken only with the reply to `open-tun`, at most one, and a truncated
control message is refused. Each command has a 15 s deadline.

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
skipped. `crates/tun-helper/tests/real_nat.rs` applies the NAT table and the forwarding switches
to a dummy interface and removes them, and skips the same way (it also needs `nft`). Forwarding and
NAT are otherwise tested against the recording backend: the policy checks, the per-connection limit,
teardown on close and on drop, a shared outgoing interface, and the startup cleanup of a crashed
run's state.

Both ends together: `crates/cli/tests/real_l3.rs` puts a server and a client in two network
namespaces joined by a veth pair, each with this helper (the real binary, `CHISEL_TUN_HELPER_BIN`),
runs both chisel ends with no capability at all, and pings through both TUNs in the L3 mode, checking
that the route to the server stays off the client's TUN. It needs root as the tests above do
(`unshare -rn` is enough) and runs under `sudo` in the same CI job, which fails if it skipped.
