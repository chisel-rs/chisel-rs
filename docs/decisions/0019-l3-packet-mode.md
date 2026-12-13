# 0019: An L3 packet mode for the TUN VPN over QUIC datagrams (v0.5)

Status: accepted (bead crs-glf7, label design, v0.5; the maintainer accepted every recommendation of
"Open questions" on 2026-12-11). Design only: the code comes from the beads of "Implementation order"
(L1 to L9, cut). It absorbs crs-080x (the QUIC amendment for a VPN packet channel
over datagrams) and builds on [0007](0007-vpn-mode.md) (today's stream mode), [0008](0008-quic-data-path.md)
(QUIC, keys through the SSH session), [0013](0013-reverse-vpn.md) (offers, translated offers),
[0017](0017-role-symmetry.md) (role symmetry) and [0018](0018-direct-paths.md) (datagram lanes, §7).

Protocol sections (§n) refer to the sections of this record unless another record is named. Related:
[vpn-helper.md](../vpn-helper.md) (the privileged TUN helper), [vpn-bench.md](../vpn-bench.md) and
[bench/vpn-compare.md](../bench/vpn-compare.md) (the numbers). The threat-model entry is
[§4.15](../security/threat-model.md).

## Context

Today's TUN VPN terminates every TCP connection in a userspace stack (smoltcp) on the client and carries it
as one SSH stream; the server only dials (0007 §1). That design was chosen for good reasons (no
TCP-over-TCP, no privilege on the server) and it is **slow on fast links**: the Bench-VPN run for v0.4.1
puts the TUN VPN at 1.3 Gbit/s download on `lan` (3.2 upload), against WireGuard 4.2 and Tailscale with the
kernel datapath 6.4 (crs-74xw). Every byte crosses a userspace TCP stack, an SSH channel window and the
kernel twice more than it would in a packet VPN.

The maintainer's order of work is: tuning of the current mode (crs-74xw), batched and offloaded TUN I/O
(crs-obsp), then **this record**, then QUIC tuning and direct paths (0018). The principles apply: defaults
off with easy overrides, live reload, client and server symmetry, and faster data paths always encrypted,
with keys from the SSH session and `--require-pq` honoured.

The remedy is the one WireGuard uses: **carry raw IP packets end to end**, so both kernels run TCP and no
userspace TCP stack is needed. 0007 §1 called this "out of scope: TCP-in-TCP, and it needs privileges on the
server", and named it as a separate extension, `vpn-l3`, with its own design. This is that design. The
TCP-in-TCP objection is answered by §2 (packets only ever travel on unreliable datagrams); the privilege
objection by §4 (an opt-in, bounded helper on the server, and an unprivileged server process).

## Decision

### 1. What the mode is, and what it is not

**L3 mode** is a second VPN mode, chosen per session next to 0007's **stream mode**. A session in L3 mode
has a TUN device at each end, and every IP packet that enters one TUN (and is allowed, §6) leaves through the
other peer's, inside a QUIC datagram (§2). TCP, UDP, ICMP and anything else the policy permits are the
kernels' business, not chisel's. There is no smoltcp on that session's data path, no per-flow SSH channel
and no per-flow server socket.

It is **not** a layer-2 VPN (0014 stays the answer to broadcast and DHCP), not a new grant (an identity
needs the same `vpn` entry, `allow` list and `reach` rules as in stream mode, §6), and not the default.
Stream mode stays, whole, as the mode that works on every path (§3) and with an unprivileged server.

### 2. Transport: QUIC datagrams, keys from the SSH session

**The lane.** L3 packets travel as QUIC datagrams (RFC 9221) on the connection of 0008: set up through
`quic-endpoint@D`, the certificate hash from the SSH session, the token, ALPN `chisel-rs/1`. A **packet
lane** is registered over the attach stream like any datagram flow (0008 §5, 0018 §7, B-417): the entry side
asks for `lane <id> → l3`, the other side runs its decision procedure (§6) and answers. Each datagram is
`varint lane-id | one IP packet`, with no other framing: the version nibble says IPv4 or IPv6, as on 0007's
packet channel. One lane per session in the first slice; §7 adds more for multi-queue.

**Always encrypted, keys from the SSH session.** There is no plaintext lane and no skip option: QUIC's TLS
1.3 protects and authenticates every datagram, and the connection exists only because the SSH session's
authenticated channel supplied its pinned hash and token (0008 §4, A1). An attacker who is not the peer
cannot inject a packet (QUIC's AEAD and packet numbers also stop replay), and a lane belongs to the identity
of the session that attached it.

**`--require-pq` holds.** The QUIC TLS configuration is the one of 0008 A2: with `--require-pq` only the two
hybrid groups are offered, on the aws-lc provider. If either side requires it and the QUIC handshake cannot
be post-quantum, **there is no L3 session**: the setup fails over to stream mode (§3) and says why, and that
path is itself held to `--require-pq` (B-360). A classical L3 lane is never used when PQ was required.

**Datagram size and the MTU.** QUIC guarantees only 1200-byte UDP payloads. quinn starts there and raises
the packet size by DPLPMTUD up to a ceiling (1452 by default). `max_datagram_size()` is about 1150 at the
minimum and about 1400 at the default ceiling, after QUIC and lane-id overhead (0008 §8). That budget **is**
the inner MTU, minus the one-byte lane id:

- An IPv6 inner packet must be able to be 1280 bytes. That needs an outer path of about 1350 bytes
  (1280 + lane id + QUIC header and tag + datagram frame header + UDP/IP). A path that cannot carry it
  gives **no L3 session** (stream mode, §3), as 0008 §8 says for VPN over QUIC.
- The ceiling is raised by a flag (`--quic-mtu-ceiling`, default unchanged) for networks that carry more.
  On a LAN with jumbo frames the inner MTU can follow it up to 9000, which cuts packets per second.
- **The TUN's MTU is set once, from the budget**, after DPLPMTUD has had up to one second to settle (an
  upper bound that costs one second at setup, not per packet). The helper opens the TUN with that value.
- **If the budget later shrinks** (a path change), a packet over it is dropped, counted, and answered by
  the node itself with ICMP "fragmentation needed" or ICMPv6 "packet too big" for the source (§7), so the
  kernel's own path-MTU discovery lowers its per-route MTU. No outer network is involved in that error, so
  it cannot be filtered on the way.
- **Inner packets are never fragmented across datagrams** (0008 §8): it would multiply loss. IPv4
  fragments are dropped (§6).

**Congestion and loss.** Datagrams are congestion-controlled with the rest of the connection (CUBIC, 0008
§8). When the sender's window is full the datagram queue tail-drops and counts, as 0007 §5 does for the
packet channel: the inner TCP sees loss and slows down, exactly as on a real link. Inner TCP is the only
loss recovery: **there is no retransmission inside retransmission**, and no head-of-line blocking between
inner flows, which stream mode has by construction (one outer TCP).

### 3. The websocket-only path: fall back, never TCP-over-TCP

Where QUIC is unavailable (the server's UDP is blocked or fronted by a TCP-only proxy, `--require-pq`
without a PQ-capable QUIC, a path under the minimum MTU), packets could only travel on the SSH session, a
TCP connection: an inner TCP over an outer TCP. Two retransmission timers stack, and under loss the outer
connection's recovery stalls everything while the inner ones time out and retransmit: the classic
TCP-over-TCP collapse (the bench's `lossy` case is where it would show).

**Decision: L3 mode does not run over a stream.** The client asks for `Mode: "l3"` in `vpn-setup@D` only
when a QUIC connection is attached (or, in `auto`, awaits one for at most 3 s). Otherwise:

| `--vpn-l3` on the client | QUIC unavailable | Result |
|---|---|---|
| `auto` | yes | stream mode, one log line: `L3 VPN unavailable (QUIC: …): using the stream mode` |
| `strict` | yes | the VPN setup fails with the same reason; nothing is routed |
| `off` (default) | n/a | stream mode, as today |

`strict` is for operators who need what only L3 gives (inbound traffic, protocols other than TCP, UDP and
ICMP, server-originated flows) and would rather have an error than a silent downgrade. **No L3-over-stream
option is offered:** the only workloads it could suit (ICMP, a few UDP packets) are already served by stream
mode's packet channel (0007 §2.2), and a flag that makes the worst case reachable invites its use.

**The mode is fixed for a session.** If QUIC drops during an L3 session, the TUN and its routes stay (a
full-tunnel client must not leak, T-VPN-7), packets are dropped and counted, and 0008 §6's reconnect runs
with its backoff. Kernel TCP inside rides out an outage of seconds as it would a flaky link. Nothing
switches to stream mode mid-session: kernel TCP connections cannot be moved to userspace ones. If the
session ends, the client's existing teardown applies. (This is one place where 0018 §7's lane rule is
narrower for L3: **an L3 packet never takes the SSH lane**, where it would be TCP-over-TCP. 0018's rule
still holds for stream mode's packet channel, which keeps ICMP only.)

### 4. The server side: a TUN, routing, and an optional NAT, through the helper

**One TUN per server pool, shared by all L3 sessions** (like one WireGuard interface for many peers), not
one per client.

- **From a client:** a datagram on a lane passes the checks of §6, then is written to the server's TUN (a
  packet for the kernel: forwarded, or delivered locally if the policy allows it), **or** is switched in
  process to another session's lane when its destination belongs to one (§5, offers and client-to-client).
- **To a client:** the server reads the TUN; the destination address picks the session (the table of §5:
  per-identity addresses and offered prefixes, longest prefix wins) and the packet goes on that session's
  lane, after the checks of §6. A packet for no session is dropped and counted.

**Privilege stays out of the server process.** The TUN comes from `chisel-tun-helper` (CAP_NET_ADMIN only,
vpn-helper.md): `open-tun`, `addr`, `route-add`, as the client uses them, with `--vpn-tun-fd` (or the helper's
socket) on the server. The server holds the descriptor and nothing else. Two additions to the helper are
proposed (slice L4):

- `forward <name> on|off`: per-interface forwarding for the TUN (the `conf.<if>.forwarding` sysctls), not the
  global one; undone when the connection closes. Whether the kernel needs it on the egress interface too is
  to be settled in the slice by test.
- `nat <name> <prefix> [oif]`: one masquerade rule for traffic from a prefix leaving through the given
  interface, in a table of its own that the helper owns, removed when the connection closes. The helper
  accepts it only for prefixes named at its own start (`--allow-nat PREFIX`, none by default), so a
  compromised server process cannot masquerade arbitrary traffic.

**Routing and NAT are the operator's by default.** Without `--vpn-l3-nat`, the server only creates the TUN,
addresses it and routes the pool into it; making the pool reachable (`ip_forward`, a masquerade or a routed
prefix upstream) is the operator's, documented with copy-paste snippets. chisel does not edit a firewall
unless asked, and a server that does not run the helper cannot be asked to. With `--vpn-l3-nat` (and a
helper that allows it) the server asks for the one masquerade rule. The same is true on a client that
serves an offer (§5): the pair is symmetric.

**IPv6 first.** A routed IPv6 prefix needs no NAT: the pool's `--vpn-pool` IPv6 prefix can be a prefix the
operator routes to the server, and each client has a real address. The first slice is IPv6 and routing
only; IPv4 follows with masquerade, since the default IPv4 pool (a `/16` in `100.64.0.0/10`, 0007 §3) is not
routable on the internet. A dual-stack session works as soon as both exist.

**Addresses and pools are 0007 §3, unchanged:** per-identity, derived from the name or static, collisions
probed. The difference is that in L3 the address is no longer informational: it is a **source address the
kernel and the network see**, and the identity's allowed source (§6). `vpn-setup@D`'s reply carries them as
before.

### 5. Offers, translated offers and overlapping LANs

0013's offers (a client offers a network the server's proxies and other VPN clients reach) work in L3 mode
as the same grant, with a different data path.

- **The table.** The server keeps one table keyed by prefix: each L3 session's own addresses, plus the
  prefixes it offers (the **virtual** prefix of a translated offer, 0013 §17.2). Offers never overlap (0013
  §7), so the owner of a destination is unique and longest-prefix lookup is unambiguous. A packet from the
  kernel or from another session whose destination is in an offer goes on the offerer's lane.
- **On the offering node** (a client today, a dialing server after 0017 B6) the TUN is the entry to its own
  LAN. A packet arriving on the lane whose destination is in the offered (virtual) range:
  1. is checked against **its own lists** (0013 §10: the `offer` ports and protocols, the internal-address
     rule on the real address, deny wins), as the performer decides (0017 §2);
  2. has its destination **rewritten from virtual to real** (§5, below), with checksums fixed;
  3. is written to the TUN and routed by the offerer's kernel onto its LAN, behind a masquerade rule so
     that LAN hosts reply to the offerer rather than to a pool address they cannot route. That is the
     helper's `nat` command (§4) on the client, same as on the server; it is **off unless requested**
     (`--vpn-offer … ` already is an explicit act, and the client asks for the rule only with it).
  4. A reply the kernel sends back to the pool address is read from the TUN, its **source rewritten from
     real to virtual**, and sent on the lane.
- **The rewrite is stateless and one to one**: the network bits are replaced, the host bits kept
  (`NETMAP` for IPv4; checksum-neutral NPTv6 for IPv6, RFC 6296). TCP, UDP and ICMP checksums are
  adjusted incrementally; **ICMP errors carry an inner IP header, which is rewritten too**; IPv4 header
  checksum is recomputed. Fixed-size A and AAAA records on UDP port 53 are rewritten in place as 0013 §17.3
  does, which keeps DNSSEC from verifying (as stated there). **Not carried, as there:** discovery payloads,
  addresses inside other record types, DNS over TCP (a byte stream spanning packets; stream mode's
  forwarder can do it, an L3 node cannot without reassembly), and any protocol that embeds addresses
  (FTP, SIP). A translated offer in L3 mode therefore has one more gap than in stream mode; the operator
  who needs TCP DNS through a translated offer uses stream mode.
- **Overlapping LANs.** Two sites with `192.168.1.0/24` offer different virtual ranges (0013 §17), so the
  server's table and every consumer see unique prefixes. The only new collision is a virtual or pool range
  that overlaps a consumer's **own local route** (its own LAN): the client refuses to install an
  overlapping route and says which, as stream mode's adapters do (0007 §8).
- **Client to client** (0013's hub) is switched **in the server process** from one lane to the other, with
  the destination session's `reach` rules and the source session's `allow` both checked per packet (§6).
  The kernel never sees it: no NAT, no extra TUN crossing, and no dependence on forwarding being on.

### 6. Per-packet policy, and what a peer can now inject

In stream mode a client can only ask the server to connect to an address, and policy is evaluated per
flow. In L3 mode a peer hands the other side's **kernel** whole IP packets. Policy must therefore be applied
per packet, by the receiving node, before the packet reaches a TUN or another lane. Nothing is trusted that
the sender says about itself. For each datagram, the receiving node:

1. **Parses and validates the header**, bounded work: IP version 4 or 6 only; IPv4 header length at least
   20, total length equal to the datagram, no options (a packet with options, and so source routing, is
   dropped); IPv6 with at most eight extension headers in the fixed order, **routing headers dropped**;
   the length at least the protocol's minimum; no checksum verification (the kernel does it). Anything that
   does not parse is dropped and counted, never forwarded, never closing the lane (a malformed packet is
   not a protocol error; the lane stays up).
2. **Checks the source address (anti-spoofing).** The source must be in the session's **allowed sources**: its
   assigned `address4` and `address6` (0007 §3), plus the real or virtual prefixes of its accepted offers
   (a translated offer's real range is never a source on the wire). Anything else is dropped and counted.
   This is cryptokey routing: the sender's identity decides what it may claim to be. A client that sends
   another client's address is dropped; a client cannot reach a network by forging its way in.
3. **Checks the protocol and, for TCP and UDP, the ports.** Allowed protocols are TCP, UDP, ICMP and ICMPv6
   (echo, and the errors needed for path-MTU discovery and port-unreachable) by default; others (GRE,
   IPsec, SCTP, raw) are dropped unless an identity's `vpn.protocols` lists them. **Non-first fragments
   are dropped** (they carry no ports, so no rule can judge them) and counted: in v1 a fragmented packet
   is a legitimate rarity, since the MTU is set from the datagram budget. First fragments are dropped too.
4. **Checks the destination against the identity's `allow` list and the internal-address rule**, per
   packet, exactly as 0007 §7 does per flow: a prefix, optional ports and protocol, the rule that loopback,
   link-local, metadata and mapped forms are reached only by a prefix wholly inside the block. **L3 adds
   one thing to that rule: every address of the server itself is internal**, including the TUN's own
   address and every interface address, since a packet addressed to them would otherwise reach the server's
   own listening services (§ threat model). They are reachable only when `allow` names them exactly.
5. **Direction and state.** For a packet **toward** a client that did not come from another session's
   lane (so from the kernel: the internet, or the operator's network), the server delivers it only if it is
   a **reply to a flow that client started** (or an ICMP error related to one), kept in a bounded
   userspace flow table (5-tuple, idle timeout as `CHISEL_UDP_DEADLINE` for UDP, a fixed one for TCP,
   LRU eviction at a cap), or if a `reach` rule (0013 §6) permits the new flow. So the server's network
   cannot start connections to clients unless an operator grants it (0007's "destinations cannot reach
   clients", kept), and an operator who routes the pool upstream does not thereby expose the clients. With
   the masquerade of §4 the kernel's conntrack already ensures this, and the flow table is the belt to the
   braces.
6. **Limits.** Per session: a packet-rate and byte-rate bucket (default off, `vpn.rate`), the flow table cap,
   and a bounded datagram queue with tail drop (0007 §5). A violation drops and counts; the log line is
   rate-limited.

Reloading the identities file re-evaluates the allowed sources, `allow` list, and protocols for the next
packet and **closes a lane whose policy no longer allows L3** (0007 §7: a reload closes what the new policy
refuses). **Hardening that is not policy:** the server also recommends (docs, not enforced, since chisel
does not own the firewall) an `input` chain that drops traffic arriving on the TUN to the host, as
defence in depth to check 4.

### 7. MTU, ICMP, path MTU and multi-queue

- **ICMP and PMTUD.** The node generates, and answers on its side of the lane: ICMP "fragmentation needed"
  (type 3 code 4, with the MTU) and ICMPv6 "packet too big", for a packet over the budget (§2). It relays
  ICMP errors it receives from the lane as policy allows (§6, protocols and the flow table). ICMPv6 neighbor
  and router messages do not exist on a TUN (no link layer). Echo works end to end, replacing 0007's
  unprivileged-ICMP-socket workaround in L3 mode.
- **MSS clamping.** TCP inside a path-MTU blackhole is the usual VPN failure; here the "too big" error is
  generated at the TUN, so it cannot be dropped in transit, and PMTUD works. The node also **clamps the MSS
  of SYNs** it carries to the inner MTU less 40 or 60 bytes by default, a cheap safety for peers that ignore
  ICMP. `--vpn-l3-mss-clamp=off` disables it.
- **GSO and GRO (crs-obsp).** L3 is where batched TUN I/O pays most: the TUN is opened with the vnet header,
  reads return a segment of up to 64 KiB, and the node **segments it to the datagram budget** before the
  lane (software GSO, as wireguard-go does); on receive it coalesces runs of in-order TCP segments of one flow
  into one write (GRO) to cut the kernel's per-packet cost. The outer UDP socket uses UDP GSO and
  `recvmmsg` where quinn offers them. A node whose kernel lacks any of it works without it: capability
  checked, fallback one packet per read.
- **Multi-queue.** The TUN can be `IFF_MULTI_QUEUE`; quinn's connection is driven by one task, so scaling
  past one core means **several QUIC connections per session (one lane each)**, steered by a hash of the
  5-tuple so a flow stays on one lane and order within a flow is kept. Default one lane; N lanes is
  `--vpn-l3-lanes N` (question 9). Each lane is attached and authorised like the first.
- **Jumbo.** With the ceiling raised (§2) a LAN VPN can use a TUN MTU up to 9000, but a **fixed inner MTU
  across all peers of a pool**: one jumbo-capable and one not cannot share the pool; the lowest budget wins
  at setup and the server logs when it clamps one.

### 8. Negotiation and coexistence with stream mode

- **Capability.** `vpn-l3` is an extension capability under the runtime domain (0005 §2), offered only with
  `--extended` and `--vpn-l3`; **a Go peer, or any peer without it, never sees a change**, and a chisel-rs
  node without `--extended` behaves as Go does.
- **Setup.** `vpn-setup@D`'s request gains an optional `Mode` (`"stream"` default, `"l3"`) and the reply an
  optional `Mode` (what the server granted) and the lane's `Mtu`. A peer that does not know the field
  ignores it and answers as stream mode: the client sees the reply's `Mode` and uses it. One mode per
  session (§3); both modes can be served by one server at once, to different sessions.
- **Opt-in at three places, from each side's own files** (0017: the performer decides): the server runs
  `--vpn-l3` (with a TUN and optionally `--vpn-l3-nat`); the identity has `"vpn": {"l3": true, …}` in its
  entry (absent means stream mode only, so existing identities files change nothing); the client runs
  `--vpn-l3 auto|strict`. Any one missing gives stream mode (or, in `strict`, an error).
- **Live reload.** `vpn.l3`, `protocols`, `rate` live in the identities file and reload with it (§6). Flags
  change at restart, as `--quic` does. The pool, the table and the flow table are rebuilt on reload without
  dropping lanes whose policy still holds.
- **Replaced paths.** In L3 mode no `vpn-tcp@D`, `vpn-udp@D` or `vpn-packets@D` channel is opened for that
  session. 0018 D1 (datagram lanes for stream mode's UDP flows and its ICMP channel) is unaffected and
  proceeds independently; the lane-registration code is shared.

### 9. Symmetry (0017) and direct paths (0018)

- **Either role may serve and either may consume.** The packet engine (§6) and the lane are
  role-neutral: each end has a TUN, an allowed-source table for the peer, its own `allow`/`reach`
  evaluation, and optionally an egress (routing or NAT). A client can serve an offer (§5) exactly as the
  server serves the pool; a dialing server (0017 B6) is a client of this mode too. The one asymmetry is
  the same as 0008's: **the node with the UDP listener offers the QUIC endpoint**, which is transport, not
  role (0008 A3).
- **Direct paths.** A direct path (0018) carries the same lane, with 0018 §7's rule applied as L3 states it
  (§3: no SSH lane). Between two nodes, packets use the direct datagram lane when up, else the relayed
  one through the introducer's hub (§5, switched in process), else are dropped. Each node enforces §6
  itself, on its own files; the introducer's rules only narrow. The performer needs the peer's addresses
  to check sources: the offer message carries them, and **the performer's own entry for the peer** (a pinned
  `address`) wins over what the introducer says, so a compromised introducer cannot name another node's
  address as the peer's. This composes with 0018's per-pair `--direct` flags and costs no change to its
  record beyond the address field (a slice, L9).
- **`--require-pq`** holds on every lane of every path, as in 0018 §4.

### 10. Benchmark plan, with targets

Add an `l3` contender to Bench-VPN (vpn-bench.md) beside `vpn` (stream mode), with WireGuard (kernel),
Tailscale (kernel) and OpenVPN as references, on `lan`, `wan` and `lossy` as now, each result recorded in
`docs/bench/` through a pull request (the maintainer's rule), with dated history.

| Case | Target (L3, IPv6 first) | Floor that files a tuning bead |
|---|---|---|
| `lan` download and upload | after slice L3: at least 2x stream mode today; after L6 (GSO/GRO, crs-obsp in): **at least WireGuard (kernel)** on the same runner | below 1.5x stream mode after L6 |
| `wan` 100 Mbit, 20 ms | within 5% of WireGuard | below stream mode |
| `lossy` 1% | no collapse: at least WireGuard's | below stream mode (the TCP-over-TCP case that stream mode avoids) |
| latency median and p95 | within 50 µs of WireGuard on `lan` | worse than stream mode |
| CPU per Gbit, tunnel RSS | no worse than stream mode | a leak across sessions |

A shared runner is noisy: the ratios are read, not the digits, as the bench says. Also measured, since they
decide the defaults: single against several lanes (§7), with and without GSO/GRO, the cost of per-packet
policy (§6) with a full table, MSS clamping on or off, and ring against aws-lc (0008 §11). **No gate** (the maintainer, 2026-12-12): every slice
is built whatever the numbers say. A missed floor files a tuning bead with the numbers and does not stop or
reorder the slices; a leak across sessions is a bug and is fixed before the next slice. L3 stays opt-in
(open question 15) until the bench justifies more.

### 12. A userspace end: L3 without a kernel TUN (the maintainer, 2026-12-11)

Either end of an L3 session may run **without a kernel TUN and without privilege**: the node terminates the
peer's packets in a userspace network stack inside the chisel process (smoltcp, the stack stream mode
already uses), as Tailscale's userspace networking does. The packets on the wire, the lane, the
negotiation and every per-packet check of §6 are unchanged; only what sits behind the policy differs.

- **A server without the helper** accepts L3 sessions and turns each inbound flow into an ordinary socket
  of its own (egress), so an operator gets L3's packet transport and ICMP without a TUN, root or NAT.
- **A client without a TUN** (no privilege, a container, a locked-down laptop) reaches the L3 network
  through a local SOCKS5 proxy and port forwards, served from the same userspace stack.
- It is chosen per node: `--vpn-l3-userspace` (or `vpn.l3.userspace` in the config file), and `auto` uses it
  when no TUN can be opened. A kernel-TUN peer and a userspace peer interoperate: neither can tell.
- **Expected speed:** near stream mode, below the kernel ends (the benchmark measures it as its own
  contender, `l3-userspace`). It exists for reach, not speed, and is held to no floor of §10.
- **Scope of the stack:** TCP, UDP and ICMP echo; no raw IP. The limits and flow table of §6 bound its
  memory as they bound the kernel path.

### 11. Test plan

- **Unit and fuzz** (tunnel crate): header parser and validator (every §6 rule, with truncated, oversize,
  options, extension-header chains, fragments); the allowed-source table; the flow table; the NETMAP and
  NPTv6 rewrite including checksum and ICMP inner headers, against fixtures generated by `nft` or
  `iptables` NETMAP in a namespace. Fuzz targets: the parser and the rewrite.
- **Network namespaces in CI** (D5 of 0018 shares the harness): two clients and a server in namespaces, real
  TUNs through the helper, with and without NAT; IPv6 first. Cases: ping, TCP and UDP bulk, a spoofed source
  dropped, a forbidden destination dropped, the server's own address unreachable, a fragment dropped, a
  non-allowed protocol dropped, MTU shrink answered with "too big", reload closing a lane, QUIC loss and
  recovery with routes kept, overlapping translated LANs, `--require-pq`.
- **Conformance** (`conformance/expectations/`): the Go-parity combos run unchanged: a Go peer never sees
  L3; a chisel-rs server without `--vpn-l3` answers `Mode: "l3"` as stream; both new in the rust-rust
  expectation file. The behaviour rows are cut with the slices.
- **Negative tests the record demands:** no UDP on the wire without QUIC; L3 over a websocket-only path
  falls back (`auto`) or fails (`strict`); a classical QUIC handshake with `--require-pq` gives no L3.

## Implementation order

Proposed child beads (L1 to L9), cut on acceptance, each through red, green, refactor and its own pull
request.

1. **L1: Negotiation** (§3, §8): the `vpn-l3` capability, `Mode` in `vpn-setup@D`, `vpn.l3` per identity,
   `--vpn-l3`, fall back and `strict`. No data path.
2. **L2: The packet engine** (§6): the validator, allowed sources, protocol filter, flow table, with unit
   tests and fuzz targets. Pure code in the tunnel crate.
3. **L3: IPv6 packets over a datagram lane, routing only** (§2, §4): the lane registration (shared with
   0018 D1, crs-ueue), server TUN through the helper, MTU from the datagram budget, "too big" generation,
   the client side. The first benchmark (§10).
   *Built (crs-2oa0, B-501, [numbers](../bench/vpn-l3.md)). Where it differs from §2: the datagram's
   prefix is the **4-byte flow id** of B-417, not a one-byte varint lane id, which would collide with
   the flow ids on the same connection, so the inner MTU is `max_datagram_size() - 4`. The server's
   TUN is passed in with `--vpn-tun-fd`, as on the client; no launcher of the helper ships yet.
   The MTU is fixed when the mode is granted; a budget that later falls
   below 1280 drops the packets over it, unanswered. `--quic-mtu-ceiling` and MSS clamping are not built.*
4. **L4: IPv4, the pool and NAT** (§4): the helper's `forward` and `nat` commands with `--allow-nat`,
   `--vpn-l3-nat`, masquerade, operator documentation.
   *Built (crs-rqvn, B-511 to B-513). Narrower than §4 in three places: `nat`'s interface is
   required, and must be one the helper's start names (`--nat-out`); `forward` is IPv4 only (a
   per-interface IPv6 switch does not make the kernel forward, and a routed IPv6 pool needs no NAT);
   and the question of §4 is settled: IPv4 forwards by the incoming interface, so the masquerade's
   replies need forwarding on the outgoing one too. The helper switches it on only if it was off,
   with a guard that lets forwarded traffic from it reach only the TUNs masquerading through it.
   Server only: a client that serves an offer (§5) gets the same when offers are built.*
5. **L5: Policy per packet in full** (§6): `allow`, internal addresses including the server's own, reach
   and the stateful inbound rule, limits, reload.
   *Built (crs-z84y, B-510). The server's own addresses are the kernel's local and anycast routes,
   read every 5 s, with multicast and broadcast; an address family whose routes
   cannot be read gets no L3 session (fail closed), and a failed later read keeps the family's last
   set. **§6.5's "a reach rule permits the new flow" is built as an `inbound` rule in the destination
   client's own entry** (`"inbound": ["PREFIX[:PORTS[/PROTO]]"]`, empty by default), not as `reach`:
   `reach` says what an identity may reach as a consumer (0013 §6), and reading it as who may reach
   the identity would make every wide grant (`@any -> *`) a door into the client. A reply on a live
   flow passes only while `allow` still covers its other end; an ICMP error from the client about a
   flow the network started passes only toward that flow's remote end, while the `inbound` rule holds,
   and an ICMP error toward the client about its reply in such a flow (a router's packet-too-big)
   passes on the same condition, so path-MTU discovery works for it. The server's IPv4 own addresses
   include fib_trie's anycast entries; with L4 (crs-rqvn) an IPv4 session fails closed on them
   as an IPv6 one does on its own.
   `protocols`, `rate` and `l3: false` reload to the next packet. The flows the network
   starts have their own table with the same cap; `vpn.rate` has a full bucket in each direction, so a session moves up to twice the rate in all. The client
   end still screens what it is sent by its routes alone.*
6. **L6: Offload and multi-queue** (§7): GSO/GRO on the TUN and outer socket (consumes crs-obsp), lanes N.
7. **L7: Offers and translation** (§5): the prefix table, client-as-egress, the stateless rewrite, in-process
   switching between sessions.
8. **L8: Bench and docs** (§10): the `l3` contender, recorded numbers, `docs/vpn.md`, README rows.
9. **L9: Direct paths** (§9): the address field in 0018's offer and the lane rule; needs 0018 D3 to D6.
10. **L10: A userspace end** (§12): the smoltcp-backed end for a node without a TUN (server egress, client
    SOCKS and forwards), `--vpn-l3-userspace` and `auto`, the `l3-userspace` bench contender. After L5.

## Consequences

- **A fast path, with a real cost in trust.** The server's kernel (conntrack, routing, fragment handling)
  now processes packets built by clients; stream mode only ever let a client ask for a socket. §6 narrows
  this to validated, source-checked, protocol-limited, policy-checked packets, and the mode is off unless
  three parties opt in. Operators who cannot accept it keep stream mode.
- **Needs UDP.** L3 mode exists only where QUIC does; stream mode remains for everything else, with the
  fall back in §3. It is a second mode to maintain: shared code is the lane, the pool and the policy
  evaluator.
- **Needs privilege at the edges** (the helper on the server, optionally with NAT). The server process
  stays unprivileged; an operator without the helper has stream mode.
- **No new cryptography.** QUIC's keys from the SSH session, PQ when required.
- **It may not win, and it ships anyway.** The maintainer (2026-12-12) wants L3 mode in chisel even if the
  floors of §10 are missed: every slice is built, a miss files a tuning bead with the numbers, and the mode
  stays opt-in. Stream mode remains the default VPN until L3 earns more.
- The threat model gains §4.15.

## Open questions and the maintainer's decisions

The maintainer accepted all fifteen recommendations as written (2026-12-11), and added §12: either end may
run in userspace, without a kernel TUN, even though it is slower (slice L10). Both ends use the kernel TUN
device; a userspace network stack stays the province of stream mode and `vpn-socks`.

1. **Name and shape of the flag.** `--vpn-l3 off|auto|strict` on a client and `--vpn-l3` on a server, with
   `vpn.l3` per identity. **Recommendation: yes** (§8): three values keep the fallback explicit and
   `auto` is the "just make it fast" choice.
2. **On a websocket-only path, fall back to stream mode, or carry packets over a stream with warnings?**
   **Recommendation: fall back** (§3), with `strict` to refuse. A stream carriage makes TCP-over-TCP
   reachable, and the one case it helps (ICMP) is already covered.
3. **Who owns forwarding and NAT on the server?** The operator by default, or the helper. **Recommendation:
   operator by default; `--vpn-l3-nat` opt-in** through a helper that must allow it (§4): chisel does not
   edit a firewall unasked, and the helper never learns to masquerade anything its own start did not name.
4. **May the server's network start connections to clients?** **Recommendation: no, replies only** (§6.5),
   except by a `reach` rule: today's 0007 behaviour, so enabling L3 widens nothing.
5. **Which protocols by default?** **Recommendation: TCP, UDP, ICMP and ICMPv6 only**; others per identity
   (`vpn.protocols`). The kernel attack surface of GRE, IPsec and SCTP is real and rarely wanted.
6. **Clamp the TCP MSS by default?** **Recommendation: yes** (§7), with `off`: it protects peers that ignore
   "packet too big" and costs nothing.
7. **TUN MTU: from the datagram budget at setup (with the raised ceiling configurable), or always 1280?**
   **Recommendation: from the budget** (§2), after at most one second of DPLPMTUD; 1280 would halve the
   LAN throughput for no gain.
8. **Fragments and options: drop in v1?** **Recommendation: drop and count** (§6): they carry nothing a
   rule can judge, and the MTU makes them rare. Reassembly can come later if a real case appears.
9. **One lane or several by default?** **Recommendation: one in L3, `--vpn-l3-lanes N` in L6**, and the
   default decided by the bench: auto (`min(4, cores)`) only if it wins on `lan` without costing latency.
10. **When QUIC is lost mid-session, hold the routes or tear down?** **Recommendation: hold and fail
    closed** (§3): dropping packets while reconnecting. Tearing the routes down would leak a full tunnel.
    An operator who wants a hard stop kills the client.
11. **Switch client-to-client packets in the server process, or through the kernel?** **Recommendation: in
    process** (§5): per-packet `reach` on both sides, no forwarding sysctl, no NAT.
12. **Are the server's own addresses internal by default?** **Recommendation: yes** (§6.4), reachable only
    when an identity's `allow` names one exactly: otherwise L3 exposes every service bound to `0.0.0.0`.
13. **Platforms.** **Recommendation: Linux first** (helper, `IFF_VNET_HDR`, multi-queue); macOS (`utun`)
    and Windows (Wintun) follow the adapters' own beads, one packet engine for all.
14. **TCP DNS through a translated offer in L3 mode.** Not carried (§5). **Recommendation: accept the
    gap**; stream mode serves it. A packet node that reassembles TCP is the thing L3 exists to avoid.
15. **Does L3 stay opt-in even if it wins the bench?** **Recommendation: yes, until at least two releases
    on defaults-off with no policy findings**; stream mode keeps the websocket-only and unprivileged-server
    cases forever, so it is never removed.
