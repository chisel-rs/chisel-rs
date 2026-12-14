# VPN mode

VPN mode lets a client reach a private network through a chisel-rs server, with no
administrator rights on either side. It is a chisel-rs extension
([decision 0007](decisions/0007-vpn-mode.md)), so both sides need `--extended`. Go chisel has no
VPN mode.

> **How this guide was checked.** The flags are spelled as `chisel server --help` and
> `chisel client --help` print them. Every JSON example below is loaded by the identities parser in
> a unit test (`crates/core/tests/vpn_guide.rs`). The flows in the worked examples are the ones the
> engine and conformance tests exercise (see [Where it is tested](#11-where-it-is-tested)). The
> command lines were not run by hand for this guide.

## 1. What it is

VPN mode carries **flows, not packets**. When a program on the client opens a TCP connection or
sends a UDP datagram into the VPN, the *server* makes that connection or sends that datagram, from
its own network. The server never forwards raw IP packets, so it needs no TUN device, no routing
changes and no root. The only packets it carries are ICMP echo (`ping`), which it answers through
unprivileged ICMP sockets.

([The L3 packet mode](#10-the-l3-packet-mode) is the opt-in exception: it carries packets, over QUIC.)

What follows from that:

- The client sees an address of its own in the VPN, and the routes it was granted.
- What a client may reach is decided by the server, per identity, and checked on every flow.
- Traffic to the server's own loopback, link-local and unspecified addresses is refused unless the
  identity was granted that block on purpose (see [Security notes](#7-security-notes)).

The client side has two modes today:

- **Userspace, no device.** The client serves a local SOCKS5 and/or HTTP proxy
  (`--vpn-socks`, `--vpn-http`); everything sent through the proxy goes into the VPN. This needs
  no privileges.
- **Packet device.** The client builds with the additive `vpn` cargo feature, which brings a
  userspace TCP/IP stack (smoltcp) that turns packets into flows. It is off by default and used by
  the embedding API (`Client::vpn_connect`). On Linux a user-owned TUN adapter, or one
  a helper owns, can be that device ([vpn-tun](vpn-tun.md), [vpn-helper](vpn-helper.md)); the CLI
  takes such a device as a descriptor, `--vpn-tun-fd N`, and has no flag that names a device.

## 2. Server setup

You need three things: extension mode, a domain for the extension's own wire names, and an
identities file.

```sh
chisel server --extended --extension-domain example.org --vpn \
  --identities ./identities.json --port 8080
```

- `--extended` turns the extensions on. Extension flags without it are a usage error.
- `--extension-domain` is a hostname you control. The VPN's SSH requests and channels are named
  `vpn-setup@example.org`, `vpn-tcp@example.org` and so on, so they can never collide with another
  software's names. **`--vpn` without `--extension-domain` is refused at start-up** with
  `flag --vpn requires --extension-domain`, because the VPN would never be offered. The client
  needs the same domain (`--extension-domain example.org`).
- `--vpn` offers VPN mode. Only client keys that have a `vpn` entry in the identities file may use
  it.
- `--identities` lists the keys; see below.

### The identities file

Identities are the same file as [client keys](client-keys.md): a name, its ed25519 public keys and
what it may do. A `vpn` entry grants VPN access:

```json
{
  "alice": {
    "keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA… alice@laptop"],
    "vpn": { "allow": ["10.0.0.0/8", "192.168.1.0/24"] }
  }
}
```

`vpn.allow` is a list of **prefixes**, each optionally narrowed to ports and a protocol:

| Entry | Meaning |
|---|---|
| `10.0.0.0/8` | every port, TCP and UDP, and ping, on that network |
| `10.1.2.3` | one host (the same as `10.1.2.3/32`) |
| `10.1.2.3/32:443/tcp` | TCP port 443 on one host |
| `10.0.0.0/8:22,443,8000-8099` | a list of ports and ranges |
| `fd00::5/128:53/udp` | an IPv6 host, UDP port 53 (an IPv6 prefix needs its length when ports follow) |

An entry **with ports** allows flows only. Ping, which is not a flow, needs an entry without ports
that covers the host. The first example above allows all three; the next one allows web traffic and
one resolver, and no ping:

```json
{
  "ci": {
    "keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA… ci-runner"],
    "vpn": { "allow": ["10.20.0.0/16:80,443/tcp", "10.20.0.53/32:53/udp"] }
  }
}
```

The file is **reloaded while the server runs**, as the authfile is (see
[client keys](client-keys.md)). A key that is removed or moved loses its sessions at once; a
changed `allow` applies to the next flow.

### Addresses and the pool

Each connected client gets an address in the VPN, the same one on every connection. By default the
server uses a /16 in `100.64.0.0/10` and a ULA /48 derived from its key (so they are stable across
restarts when you give `--keyfile` or `--key`), and derives each client's address from its identity
name.

- `--vpn-pool 10.99.0.0/24` replaces the IPv4 default; `--vpn-pool fd42:1::/64` replaces the IPv6
  one. Repeat the flag for both. The IPv4 prefix must be /8 to /30, the IPv6 one /16 to /126.
- `--vpn-dns 10.20.0.53` offers a resolver to clients (repeatable). A client gets the resolvers its
  `allow` list can reach.
- An identity can fix its addresses and resolvers itself:

```json
{
  "alice": {
    "keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA… alice@laptop"],
    "vpn": {
      "allow": ["10.0.0.0/8"],
      "address4": "100.64.0.7",
      "address6": "fd00::7",
      "dns": ["10.0.0.53"]
    }
  }
}
```

A `dns` entry outside the identity's own `allow` is refused when the file loads, so a typo shows up
at reload and not as a silent hole.

## 3. Client setup

The client needs its key (an unencrypted ed25519 key from `ssh-keygen`; see
[client keys](client-keys.md)), the same domain, and a local address to serve a proxy on:

```sh
chisel client --extended --extension-domain example.org \
  --identity ~/.chisel/id_ed25519 \
  --vpn-socks 1080 \
  server.example.com:8080
```

- `--vpn-socks 1080` serves SOCKS5 on `127.0.0.1:1080` (a bare port listens on `127.0.0.1`; give
  `host:port` to bind elsewhere). Each connection through it is made by the server.
  UDP ASSOCIATE works too.
- `--vpn-http 8118` serves an HTTP proxy (`CONNECT` only) the same way, beside `--vpn-socks` or
  instead of it.
- `--vpn-route 10.0.0.0/8` limits the client to one network (repeatable). The server grants the
  request narrowed to the identity's `allow`. Without it the client asks for everything it is
  allowed. A route needs `--vpn-socks` or `--vpn-http`.
- With a VPN proxy flag, **no remote is needed** on the command line.

## 4. Worked example: reach an internal web server

An internal host `10.20.0.10` serves HTTP on port 80, and the chisel server sits in the same
network.

On the server, the identities file grants exactly that:

```json
{
  "alice": {
    "keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA… alice@laptop"],
    "vpn": { "allow": ["10.20.0.10/32:80/tcp"] }
  }
}
```

```sh
chisel server --extended --extension-domain example.org --vpn \
  --identities ./identities.json --port 8080
```

On Alice's laptop:

```sh
chisel client --extended --extension-domain example.org \
  --identity ~/.chisel/id_ed25519 --vpn-socks 1080 server.example.com:8080
curl --socks5-hostname 127.0.0.1:1080 http://10.20.0.10/
```

The HTTP request leaves the *server* for `10.20.0.10:80`. A request to `10.20.0.10:22`, or to any
other host, is refused by the server's policy, whatever the client asks. The same flow, with the
server and client binaries, is what `conformance/ext` drives.

## 5. Worked example: DNS over UDP and ping

A resolver at `10.20.0.53` and the network around it:

```json
{
  "alice": {
    "keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA… alice@laptop"],
    "vpn": { "allow": ["10.20.0.53/32:53/udp", "10.20.0.0/24"], "dns": ["10.20.0.53"] }
  }
}
```

The first entry allows UDP to the resolver, the second (no ports) allows every flow and ping
inside `10.20.0.0/24`. With a SOCKS5 client that speaks UDP ASSOCIATE (for example `dig` through
`proxychains`, or any program with a SOCKS5 UDP library), queries to `10.20.0.53:53` are sent by
the server. A UDP flow that stays idle for a while is closed by the server.

Ping goes through the packet device, which carries ICMP echo as packets; see
[Troubleshooting](#6-troubleshooting) for what the server needs for that.

## 6. Troubleshooting

**`flag --vpn requires --extension-domain`** (server): VPN mode has wire names, so it needs
`--extension-domain`. Add one, and give the clients the same value.

**The client says VPN is not available.** Check, in order:

1. both sides have `--extended`;
2. both have the same `--extension-domain`;
3. the server has `--vpn`;
4. the client signed in with a **key**, not a password, and the key's identity has a `vpn` entry
   (VPN is never granted to a password user).

**A connection is refused by the proxy.** The server logged it; look for the destination in the
identity's `allow`. An entry with ports allows flows to those ports only, and an internal address
(loopback, link-local, unspecified) is never covered by a wider prefix such as `0.0.0.0/0`.

**Ping does not work.** The server answers ICMP echo through unprivileged ICMP datagram sockets.
On Linux the server's group must be in `net.ipv4.ping_group_range`:

```sh
sysctl net.ipv4.ping_group_range
sudo sysctl -w net.ipv4.ping_group_range="0 2147483647"
```

Windows has no such setting. When the server cannot open an ICMP socket it logs
`vpn: ICMP echo is unsupported on this server: <reason>` once, and TCP and UDP flows still work.
Ping also needs an `allow` entry **without ports** that covers the host.

**Large transfers stall or are dropped.** The VPN's MTU is 1400 by default, never below 1280, and
the server never fragments: a packet bigger than the MTU closes the VPN channel. The server grants
the lesser of what the client asks and its own limit, so a client behind a smaller path MTU should
ask for less.

## 7. Security notes

- **The policy lives on the server.** A client asks; the server grants what the identity's `allow`
  covers, narrowed to the request, and checks every TCP flow, UDP datagram and ping against it.
  A modified client gets nothing more.
- **The internal-address rule.** Loopback (`127.0.0.0/8`, `::1`), link-local and unspecified
  addresses, and IPv4-mapped forms of them, are reached only through a prefix that lies wholly
  inside that block, such as `127.0.0.1/32:5432/tcp`. `0.0.0.0/0` or `::/0` never reaches the
  server's own services. This is what keeps a "reach the internet" identity from also reaching the
  server's admin ports or cloud metadata endpoint.
- **What the operator sees.** The server makes every connection, so its operator sees every
  destination address and port, the timing and the volume. Inside TCP the server sees the bytes
  unless the application uses TLS or SSH on top. The VPN does not hide your traffic from the
  chisel server's operator; it hides it only from the network between you and the server.
- **What the operator cannot see.** The client's private key never leaves the client, and
  the server cannot sign in elsewhere as it.
- **Revocation.** Remove the key (or its `vpn` entry) from the identities file and reload. Sessions
  of a removed key close at once; a narrower `allow` applies to the next flow.
- **The global policy file.** `--vpn-policy FILE` holds the operator's lists for every identity, as
  `from -> to` rules. A `deny` rule whose `from` names the identity (by name, or by its pool address)
  wins over its own `allow` and `reach`, and an `allow` list, when the file has one, must cover a flow
  as well. They hold through another client's offer and for discovery as they do for egress. The file
  is reloaded with the identities: a flow it no longer allows is closed. Design: decision 0013 §10.
- **L3 mode.** Every packet is judged against `allow` and its source address checked against the
  identity's own, and the server sends a client packets only as replies to its flows (§10).
- **The TUN helper.** A server or client that is not root opens its TUN through `chisel-tun-helper`,
  which serves only the users named with `--allow-user` or `--allow-uid` (checked by the kernel's peer
  credentials), touches only interfaces with its own prefix, and forwards or masquerades only with
  `--allow-nat` ([vpn-helper.md](vpn-helper.md#who-may-use-it)).

## 8. Names in offered networks

A client can offer a network **with its names**: `nas.home.lan` resolves on the offering client,
with the resolver inside the offered network, never on the server. The server only sees the name.

```
chisel client --extended --vpn-offer 192.168.1.0/24@192.168.1.1+home.lan  <server>
```

The form is `NET[:PORTS][/PROTO]@RESOLVER[,..]+DOMAIN[,..]`; `@` and `+` are each optional. A
suffix has two or more labels. Without `@`, the owner's own resolver is used.

The server authorises the suffixes with `domains` on the identity's `offer` rule. A resolver bound
to them in the file (`resolvers`) is what other clients are granted for split DNS:

```json
{
  "lab": {
    "keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA… lab"],
    "vpn": {"offer": [{"to": "192.168.1.0/24", "domains": ["home.lan"], "resolvers": ["192.168.1.1"]}]}
  },
  "alice": {
    "keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA… alice"],
    "vpn": {"reach": [{"from": "lab", "to": "192.168.1.0/24"}]}
  }
}
```

- **The server's proxies** (`--vpn-offer-socks`, `--vpn-offer-http`) pass a name under an offered
  suffix to its owner, which resolves it and dials; a name no offer answers for is refused
  (SOCKS5 "address type not supported", HTTP 400). `@local` rules judge a name on the host rule, or
  on a rule that covers the whole offered network; a `deny` that could cover any address of the
  offer refuses it. `UDP ASSOCIATE` datagrams to a name are dropped.
- **The owner's checks.** It resolves only names under the suffixes it offered, and drops every
  answer outside its accepted offers, so a name cannot lead out of them.
- **VPN clients** get a `Split` list in the setup reply: the suffixes of the offerers their `reach`
  rules name, with the resolvers the file binds to them, when `reach` covers each resolver on udp
  and tcp 53 and no `deny` stops it. Their engine asks those resolvers, longest suffix first, for a
  name under it, through the VPN; other names use the granted `Dns`.
- **Refusals** have their own codes in the offer reply: `domain-not-authorised`, `domain-overlap`
  (the same or a nested suffix is held by another identity) and `resolver-outside-offer`. The
  network is still accepted, without names.

Library users call `Offer::with_names(resolvers, domains)`. Design: decision 0013 §15.

### Two sites with the same LAN (translated offers)

Two sites often both use `192.168.1.0/24`, and only one of them can hold a prefix. Offer each LAN
under a range of its own, as `REAL=VIRTUAL`:

```
site a:  chisel client --extended --vpn-offer 192.168.1.0/24=10.201.1.0/24  <server>
site b:  chisel client --extended --vpn-offer 192.168.1.0/24=10.201.2.0/24  <server>
```

The server and everyone using the offers see only the virtual ranges: `10.201.2.7` is host `.7` at
site b. The offering client maps each address 1:1 to its real LAN when it dials.

- **Rules name the virtual range**: both the identity's `offer` rule and `reach`. The two ranges
  must be the same size and family.
- **Names** work as above, with resolvers written as real addresses
  (`192.168.1.0/24=10.201.1.0/24@192.168.1.1+a.lan`). Give each site its own suffix. `A` and `AAAA`
  answers to DNS queries sent through the offer are rewritten to virtual addresses; DNSSEC
  validation of those answers fails, and `PTR`, `SVCB`/`HTTPS` hints and `TXT` are not rewritten.
- **Not carried:** discovery (`~mdns`, `~ssdp`) is refused with a translated offer, and ping reaches
  no offered network.

Design: decision 0013 §17.

## 9. Discovery of an offered LAN (mDNS and SSDP)

Printers, casting targets, NAS boxes and Home Assistant announce themselves by multicast, which does
not cross a routed VPN. An offering client can **relay** those announcements, without layer 2:

```
chisel client --extended --vpn-offer 192.168.1.0/24~mdns=_ipp._tcp;_airplay._tcp  <server>
```

The form is `NET[:PORTS][/PROTO]@RESOLVER+DOMAIN~KIND[,KIND][=TYPE;TYPE]`, with every part after
the network optional. `KIND` is `mdns` or `ssdp`; `TYPE`s are mDNS service types (`_ipp._tcp`), SSDP
`ST`/`NT` values (`upnp:rootdevice`) or `*`. With no types the **built-in list** applies: printers and
scanners, casting (Chromecast, AirPlay), Home Assistant and web UIs. File sharing and remote login
(`_smb`, `_ssh`, …) are never built in.

**It is off unless the server says so.** The identity's `offer` rule allows it:

```json
{
  "lab": {
    "keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA… lab"],
    "vpn": {"offer": [{"to": "192.168.1.0/24", "discovery": ["mdns"], "services": ["_ipp._tcp", "_airplay._tcp"]}]}
  }
}
```

`discovery` lists the kinds; `services` is the ceiling of types (absent: the built-in list). A request
beyond the rule is refused **whole** with `discovery-not-authorised`; the network stays accepted
without discovery.

- **What crosses.** Only datagrams from hosts inside the offer, for allowlisted types, carrying only
  addresses inside the offer (so a link-local-only answer is dropped), at most 20 a second per kind,
  with repeats within 2 seconds collapsed. Nothing is rewritten.
- **What goes back.** Only queries from VPN clients, sent from ports of the relay's own so answers
  return by unicast and never loop; an answer from the VPN is never put on the LAN.
- **What cannot work this way:** non-IP protocols, Wake-on-LAN, services that insist on being
  on-link, DHCP, and a device that must appear on the LAN with its own MAC. These are layer 2
  (decision 0014).
- **Who sees it.** Only a consumer whose `reach` rule for the offerer says `"discovery": true`
  (`{"reach": [{"from": "lab", "to": "192.168.1.0/24", "discovery": true}]}`), and only for the hosts
  that rule covers: a `deny` entry hides the host it names, and so does the global policy file
  (§7): a global `deny` that names the consumer, or a global `allow` list that leaves the host out.
  An answer that names no host (only PTR, SRV or TXT records) reaches only a consumer who may see
  **every** host of the offer, so one allowed a part of it never learns the services announced in
  the rest; it still gets the answers that name a host in its part. The consumer runs
  `--vpn-discover ADDR`, the address of the local interface to put the answers on and to hear local
  queries on. The server's hub re-checks every frame, so a client that lies about what it relays gets
  nothing across. The emitter also drops an answer naming an address outside its granted routes.
- IPv4 only for now (the IPv6 groups need an interface index).

Library users call `Offer::with_discovery`. Design: decision 0013 §16.

## 10. The L3 packet mode

Everything above is the **stream mode**. **L3 mode** ([decision 0019](decisions/0019-l3-packet-mode.md))
is a second way to carry a session: a TUN device at **each** end, and every IP packet that enters one
TUN and is allowed leaves through the other, inside a QUIC datagram. Both kernels run TCP themselves,
so no userspace TCP stack or per-flow stream sits on the data path. It is off by default and chosen per
session.

**What is built so far** is narrower than the decision:

- **IPv6 and IPv4.** Each family the identity has an address of; the IPv4 one is checked as a source
  as the IPv6 one is, and an oversize IPv4 packet is answered with ICMP "fragmentation needed".
- **Routing, and NAT if asked.** The server writes admitted packets to its TUN. Forwarding beyond the
  server host, return routes and firewalling are the operator's, unless the server opens its TUN
  through `chisel-tun-helper` (`--vpn-helper`) and asks it to masquerade the pool's IPv4
  (`--vpn-l3-nat`, [vpn-helper.md](vpn-helper.md#forwarding-and-nat---allow-nat-crs-rqvn)).
- **The client starts every flow.** A packet from the server's side goes to a client only as a reply.
- **TCP, UDP and ICMPv6** (the allowed types), with `allow` judged per packet.
- **One session per identity** (per address); a second one gets the stream mode, and so does a client
  that reconnects before the server has dropped its old session.
- **Linux**, with a binary built with the `vpn` feature (`cargo build --release -p chisel-rs
  --features vpn`; the release archives are built without it).

### Turning it on

Three places opt in, and any one missing gives the stream mode:

1. **The server** runs `--vpn-l3` (with `--vpn` and `--quic`) and is given its device with
   `--vpn-tun-fd`, or opens it through the helper with `--vpn-helper`
   ([vpn-helper.md](vpn-helper.md#the-servers-l3-device---vpn-helper)).
2. **The identity** has `"l3": true` in its `vpn` entry, and an `allow` entry for a network of a
   family it has an address of.
3. **The client** runs `--vpn-l3 auto` or `--vpn-l3 strict`, with `--quic` and its own device
   (`--vpn-tun-fd`).

`--vpn-tun-fd` takes the descriptor of an open TUN without packet information. No launcher that opens
one for you ships yet, so use your own, for example this `tunfd` script.

> **Not yet run end to end.** The script and the commands below are written from the flags and from
> what the Bench-VPN harness does; they have not been run as written here.

```python
#!/usr/bin/env python3
"""tunfd DEVICE COMMAND...: open the TUN on descriptor 3 and become COMMAND."""
import fcntl, os, struct, sys

fd = os.open("/dev/net/tun", os.O_RDWR)
# TUNSETIFF with IFF_TUN | IFF_NO_PI
fcntl.ioctl(fd, 0x400454CA, struct.pack("16sH22x", sys.argv[1].encode(), 0x1001))
os.dup2(fd, 3)
os.set_inheritable(3, True)
os.execvp(sys.argv[2], sys.argv[2:])
```

An example with a pool of `fd64::/64`, a server whose own address `fd98::1` the client may reach, and
a client at `fd64::2`. The identities file:

```json
{
  "alice": {
    "keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA… alice@laptop"],
    "vpn": { "allow": ["fd98::1/128"], "address6": "fd64::2", "l3": true }
  }
}
```

On the server (the device and its route are made once, as root; `$USER` then opens it unprivileged):

```sh
sudo ip tuntap add dev chisel0 mode tun user "$USER"
sudo ip link set dev chisel0 mtu 1400 up
sudo ip addr add fd98::1/128 dev lo nodad
sudo ip route add fd64::/64 dev chisel0
./tunfd chisel0 chisel server --extended --extension-domain example.org --quic \
  --vpn --vpn-l3 --vpn-tun-fd 3 --vpn-pool fd64::/64 --identities ./identities.json --port 8080
```

On the client:

```sh
sudo ip tuntap add dev chisel0 mode tun user "$USER"
sudo ip link set dev chisel0 mtu 1400 up
sudo ip addr add fd64::2/128 dev chisel0 nodad
sudo ip route add fd98::1/128 dev chisel0
./tunfd chisel0 chisel client --extended --extension-domain example.org --quic \
  --identity ~/.chisel/id_ed25519 --vpn-l3 strict --vpn-tun-fd 3 server.example.com:8080
ping fd98::1
```

The MTU of the mode is fixed when it is granted: the smaller of what one QUIC datagram carries and
the server device's MTU, never below 1280. A larger packet is answered with ICMPv6 "packet too big"
(ICMP "fragmentation needed" for IPv4). Changing `"l3"` in the identities file reloads with it:
taking it away, or moving the session's address, closes the lane of a running session.

### When there is no L3: the fallback

L3 never runs over a stream, because TCP inside TCP collapses under loss. It exists only where QUIC
does, so a blocked UDP port or a proxy that passes only TCP means no L3:

| Client flag | L3 unavailable | Result |
|---|---|---|
| `--vpn-l3 auto` | yes | the stream mode, and one log line, `L3 VPN unavailable (…): using the stream mode` |
| `--vpn-l3 strict` | yes | the VPN setup fails with the reason; nothing is routed |
| `off` (default) | n/a | the stream mode, as before |

The server logs `vpn: L3 unavailable: <why>` when it cannot grant it. The mode never changes during a
session: if QUIC drops, packets are dropped until the session ends and reconnects. With
`--require-pq`, a QUIC handshake that is not post-quantum gives no L3.

### Targets and measurements

[Decision 0019 §10](decisions/0019-l3-packet-mode.md#10-benchmark-plan-with-targets) sets targets and
floors. They do not gate anything; a missed floor files a tuning bead. Below they are set beside one
recorded Bench-VPN run, [49017796776](bench/history/2026-12-12-49017796776.md) (2026-12-12, commit
`ca0a2a7`, a GitHub-hosted runner, one 5 s measurement each way per row). Throughput is download and
upload in Mbit/s; "offload" is the `+offload` row. The `lan` target "after L6" waits for that slice,
which is not built.

| Case | Target | Floor | Measured: `vpn-l3`, beside WireGuard (kernel) and stream mode (`vpn-tun`) | Verdict |
|---|---|---|---|---|
| `lan` throughput | now: at least 2x stream mode; after L6: at least WireGuard | below 1.5x stream mode after L6 | L3 1805 / 1996, offload 2711 / 3034; WireGuard 2059 / 2059; stream 2792 / 2183, offload 3745 / 2631 | **2x missed**: 0.6x and 0.9x stream mode (offload 0.7x and 1.2x). Against WireGuard 0.9x and 1.0x (offload 1.3x and 1.5x) |
| `wan` (100 Mbit, 20 ms) | within 5% of WireGuard | below stream mode | L3 77.8 / 86.0, offload 86.0 / 85.9; WireGuard 88.7 / 88.6; stream 93.3 / 91.6 | download **12% below** WireGuard (offload 3%), upload 3%; **below the floor**, stream mode being faster |
| `lossy` (1%) | at least WireGuard's | below stream mode | L3 7.0 / 4.5, offload 4.5 / 3.1; WireGuard 3.1 / 6.9; stream 5.7 / 3.8, offload 3.7 / 6.3 | not settled: single runs here vary by several times |
| `lan` latency, median | within 50 µs of WireGuard | worse than stream mode | L3 0.2 ms; WireGuard 0.1; stream 0.1 | not settled: the report rounds to 0.1 ms |
| CPU and memory, `wan` | no worse than stream mode | a leak across sessions | host CPU 4.6 s against 2.0 s; tunnel memory 44 MB against 41 MB | **CPU missed** |

Connecting is slower too: 506 ms against stream mode's 68 on `lan`, and 1041 ms against 745 (WireGuard
176) on `wan`. The causes of these gaps have not been looked into. The latest numbers are in
[bench/vpn-compare.md](bench/vpn-compare.md), and [the first local run](bench/vpn-l3.md) records what
slice L3 measured on a laptop.

## 11. Where it is tested

- **Engine and flows:** `crates/client/tests/vpn.rs` (TCP, UDP, ICMP, closed ports, MTU, IPv4 and
  IPv6, bulk transfer, idle expiry) against a real server.
- **Policy and grammar:** `crates/core/src/vpn.rs`, `crates/core/src/identities.rs` and
  `crates/core/tests/vpn_guide.rs` (this guide's JSON).
- **Server:** `crates/server/tests/handle.rs` (the domain rule) and the server's own VPN tests.
- **Binaries:** the `conformance/ext` suite, run with `EXT=1 make ratchet`.
- **L3 mode:** `crates/client/tests/vpn.rs` (packets between two devices, the policy and flow checks,
  packet too big, reload).
- **Behaviour rows:** B-190 to B-197, B-370 to B-374, B-380 to B-387 and B-501 in
  [behaviour.md](behaviour.md).
