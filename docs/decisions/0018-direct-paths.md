# 0018: Direct paths between nodes (v0.7)

Status: proposed (bead crs-2iw4, label design, release v0.7). The maintainer answered all eight open
questions on 2026-12-12 ([decision log](#decision-log)); [Amendment 1](#amendment-1-mesh-resilience) adds
mesh resilience. Design only: the code comes from the beads of "Implementation order", cut on acceptance. It builds on [0008](0008-quic-data-path.md) (the QUIC data path,
whose amendment 1 §A6 reserved this) and [0017](0017-role-symmetry.md) (role symmetry, the peers file, the
node model), and it answers the VPN-over-QUIC question of crs-ueue. It also covers the idea of crs-agsy.

Protocol sections (§n) refer to the sections of this record unless another record is named. Related:
[0007](0007-vpn-mode.md) (the VPN), [0013](0013-reverse-vpn.md) (offers and the hub),
[0015](0015-fleet-admin.md) (fleet admin). The threat-model entry is [§4.13](../security/threat-model.md).

## Context

Two nodes that each hold a session to a server reach each other only through it: every byte goes node →
server → node (the hub of 0013 §6, a chain of 0012). That costs the server's bandwidth, adds a detour to
every round trip, and lets the server read what passes. The same is true in a smaller way of one node and
its own server when the session happens to run over IPv4 while both have working IPv6.

The maintainer's request (2026-12-10): upgrade such a data path to a **direct node-to-node QUIC connection**,
even behind NATs and firewalls. The server introduces the nodes, both try their candidate addresses in
parallel as ICE does, and the order of preference is **direct IPv6, then hole-punched IPv4, then relayed
through the server**.

## Decision

### 1. What a direct path is, and the two pairs

A **direct path** is a QUIC connection between two nodes, set up through chisel sessions, that carries flows
which would otherwise travel over those sessions. It is a transport, not a new feature and not a new grant:
**if two nodes cannot exchange a flow today, a direct path does not let them.**

The existing session stays as the control channel (config, keepalive, setup, revocation, fallback) and the
relayed path stays up the whole time. Nothing waits for a direct path.

| Pair | Introduced by | The QUIC handshake trusts | Relayed path meanwhile |
|---|---|---|---|
| **Node and its own peer** (a client and its server) | nobody: they already talk | the certificate hash from their session (0008 §4), as today | the session itself, or 0008's data path |
| **Two nodes** that each hold a session to an introducer | the introducer (§2) | each other's **node key**, from their own files (§4) | the introducer's hub or chain |

The **introducer** is any accepting node with `--direct` that holds both sessions and has a UDP listener.
Usually it is the server; an accepting client (0017 B5) can be one too.

### 2. Candidates and the introduction

**Candidates.** A candidate is `(type, address, port)`:

| Type | What it is | How the node learns it |
|---|---|---|
| `ipv6` | a global unicast IPv6 address of a local interface (temporary addresses preferred) | the interfaces |
| `reflexive` | the IPv4 address and UDP port the introducer sees | the introducer observes it (below) |
| `local` | a private, shared (`100.64.0.0/10`) or unique-local address of a local interface | the interfaces |

Loopback, link-local, multicast and unspecified addresses are never candidates, in either direction. A node
sends at most 8, and a receiver ignores the rest.

**One UDP socket per node, per family.** The quinn endpoint that connects to the introducer's UDP listener is
the one that connects to, and accepts from, the peer. That is what makes the introducer's view of the source
address and port the one the NAT will keep for the peer, on a NAT with endpoint-independent mapping. The
port of the TCP session is no use here. A node connects its QUIC data path to the introducer over IPv4 when
the introducer has an IPv4 address, even if the session runs over IPv6, so that there is something to
observe. There is no third-party STUN server.

**The exchange.** It is `quic` version 2 (the version 0008 amendment 1, A6, reserved), offered only with
`--direct`:

1. `direct-introduce@D {"Peer":"office"}`: a node asks its session's other end to introduce it to a named
   node. Either node of a pair may ask.
2. The introducer checks its grant (§5), then sends each of the two nodes `direct-offer@D` with an
   introduction id, the other node's name and key fingerprint, and the flow rules that bound the pair (§5).
3. Each node answers with its candidates, only of the types it shares (§6), or refuses. The introducer adds
   the `reflexive` candidate itself, if the node shares that type, and passes each node the other's list.
4. Both nodes connect (§3). Each reports `direct-state@D` (up, with the candidate type used; or failed).
5. `direct-revoke@D {id}` ends it: the grant was removed, either session ended (§8), or an operator asked.

A refusal at any step leaves the relayed path as it is and logs one line saying why.

### 3. Trying the candidates

Both nodes **connect to every candidate of the other, and accept from it, at the same time**. The outgoing
QUIC Initials are what punch the holes: each node's NAT or stateful firewall (IPv6 firewalls included) sees
outbound traffic to the peer before the peer's packets arrive. No separate probe protocol and no raw packets
are needed.

- **Order.** `ipv6` pairs start at once; `reflexive` and `local` start 250 ms later (as Happy Eyeballs
  does). The preference among successful connections is `ipv6`, then `local` (same LAN, no NAT in the way),
  then `reflexive`, then the relay. A better path that succeeds later replaces a worse one.
- **One connection per pair.** Several may succeed. The node with the **lower key fingerprint** chooses, by
  preference, and closes the rest with an application code.
- **Deadline.** 5 s per round. A failed round is retried with backoff up to 10 minutes, and at once when a
  node's addresses change (it sends new candidates for the same introduction).
- **A path that is lost** (idle timeout 60 s, keepalive 15 s, as 0008 §6) falls back to the relay and starts
  a new round. A node whose own address changes keeps the connection by QUIC migration where it can.
- **Symmetric NAT on both sides** (the mapping changes per destination) cannot be punched: the round fails
  and the pair stays relayed. A symmetric NAT on one side often still works. MASQUE (0009) is one more form
  of the relay when it lands.

**A session over IPv4 upgrading to a direct IPv6 path** is the node-and-own-peer pair, and needs no
introduction: the `quic-endpoint` reply of 0008 §3 gains an optional `Candidates` list (ignored by older
clients, as A6 reserved), holding the offerer's `ipv6` and `local` addresses when it shares them. The client
tries `ipv6` first, then `Addr` as today. The pin and the token are unchanged, so the new address is trusted
no more than the old one. QUIC replaces the IPv4 data path; the TCP session stays where it is, as control.

For two nodes it is the same preference: if both have global IPv6, the `ipv6` pair wins although both
sessions run over IPv4, even if the introducer has no IPv6 at all.

### 4. Authentication: each node by its own key

The introducer chooses addresses and delivers messages. **Nothing it says authenticates a node.**

- **The node key** is the key the node already has: `--identity` for a node that dials, `--keyfile` for one
  that accepts (0017 question 2 lets them be one file). A node with only a password has no node key and gets
  no direct paths.
- **TLS 1.3, both directions authenticated.** At start and every 24 hours (0008 A5) a node makes an
  ephemeral TLS key and a certificate for it, which carries the node's public key and an SSH signature
  (SSHSIG, namespace `chisel-rs-direct@D`) over the ephemeral public key and its expiry. The verifier checks
  the TLS handshake signature as usual, then that signature, then that the node key's fingerprint is the one
  **in its own peers or identities file** for this peer. The long-lived key signs once a day, not per
  handshake, so an agent or hardware key works.
- **The expected key comes from the file, never from the introducer.** The fingerprint in `direct-offer@D`
  only selects the entry. An entry with no pinned or already recorded key refuses the introduction: **no
  trust on first use** across an introducer, which would then choose the first key (0017 §4 keeps first use
  for a dial the operator made).
- **Attach.** The first stream carries the version byte, purpose `1` ("attach to an introduced peer",
  reserved by A6) and the introduction id. No flow is processed before it, and an id the node did not agree
  to closes the connection. No token is needed: both ends proved their keys.
- **Always encrypted, one verifier.** There is no plaintext mode and no skip option. `--require-pq` restricts
  the TLS groups to the two hybrids, exactly as B-412; if either node requires it, a classical handshake
  fails and the pair stays on the relayed path, itself held to `--require-pq`.

### 5. Grants: who may be introduced, and what may flow

Three parties must each say yes, from their own files:

1. **The introducer.** The identity that asks needs `"direct": ["office"]` in its entry: the names it may be
   introduced to. Absent means none. The `reach` rules of 0013 §6 still decide which flows it may send; a
   `direct` entry adds no reach.
2. **Each node, about the other.** The peers file entry (or identities entry) listing the other node's key
   needs a `direct` field: `true`, or `{"candidates":["ipv6"]}` to share less with this peer than the node's
   flag allows. A key listed in both files with `direct` is refused and logged: grants are never merged.
3. **The performer, per flow.** What node B performs for node A over a direct path is decided by **B's own
   entry for A** and B's own lists (0013 §4, §10; the internal-address rule), **and** narrowed by the flow
   rules the introducer sent with the offer (A's `reach` rules and the server-side deny list for this pair).
   The introducer's rules can only narrow. A compromised introducer that sends wider rules gains nothing
   that B's own files refuse, and **grants never compose** (0017 §2): nothing about the pair lets A use what
   anyone else granted.

Reverse flows keep their meaning: `Src` and `Via` are as in 0013 §6, except that on a direct path B knows
`Via` is true, because A proved its key.

**What the introducer no longer sees.** It cannot count, log or deny a direct flow. The nodes log their own
flows as today, and an operator who needs the server's per-flow record or checks does not grant `direct`.

### 6. Defaults off, flags and reload

| Flag (client and server) | Meaning |
|---|---|
| `--direct` | use direct paths; on an accepting node also introduce. Needs `--extended` and `--extension-domain`; implies `--quic` |
| `--direct-share LIST` | the candidate types this node reveals: any of `ipv6`, `reflexive`, `local`, or `none`. Default with `--direct`: `ipv6,reflexive` (question 1) |

`Config.direct` and `Config.direct_share` in both libraries, additive. With `none` a node reveals nothing and
can still connect out to a peer's candidates. A server shares its own addresses with its clients (§3) only
under the same two flags.

Without `--direct` on both nodes and the introducer, and a grant in all three places, today's behaviour is
unchanged byte for byte. A Go peer never sees any of it.

**Live reload.** No new file. The `direct` fields live in the identities and peers files and reload with them:
removing a grant or a key revokes the introduction and closes the connection; adding one lets the next
request succeed. Flags change at restart, as `--quic` does.

### 7. Moving a live flow between paths, and the VPN over QUIC

A flow can start before a better path exists, and a path can disappear. The rule differs by what the flow
promises.

**Datagram flows: two lanes, switched per packet.** UDP remotes, `udpsocks` associations, `vpn-udp` flows
and the VPN packet channel promise neither order nor delivery. So each has the **reliable lane** it was
opened on (its SSH channel) and, when QUIC is attached or a direct path is up, a **datagram lane**:

- The flow opens on SSH at once, as today. When a datagram lane appears it is registered by a setup stream
  naming the flow, as B-417, and only then used.
- Each sender uses the best lane that **fits the packet**: the direct datagram, the relayed datagram, then
  the SSH channel. A packet too big for the datagram lane goes on the SSH channel, so upgrading a live flow
  never starts dropping what it carried before. (A flow *opened* on QUIC keeps B-418: drop and count.)
- Receivers accept from every lane of the flow at all times, so no handover message is needed.
- When a lane dies, the next packet takes the next one. Nothing is retransmitted.

**This is the design for the VPN over QUIC** (crs-ueue; it replaces the separate amendment of crs-080x):
the packet channel `vpn-packets@D` opens on SSH before QUIC attaches, as now, and gains a datagram lane
afterwards. The forwarder's state is keyed by session and flow, not by channel. `vpn-tcp@D` flows are
streams (below), `vpn-udp@D` flows are datagram flows. The TUN's MTU does not change when lanes change,
since oversize packets have the SSH lane. `--require-pq` holds on every lane.

**Streams (TCP): new ones first, a live one by offset.** New TCP flows use the best path available when they
open; if it fails before the flow is accepted, the next path is tried, and a refusal is never retried
(B-416). A live stream may move **from the relay to a direct path**, each direction on its own:

1. Both ends open the new stream for flow id N.
2. A sender stops writing the old path and sends `direct-move@D {flow N, offset X}` on the control channel:
   X is the bytes it wrote to the old path. It writes byte X onwards on the new stream.
3. The receiver reads exactly X bytes from the old path, then reads the new stream. When both directions
   have moved, the old channels are closed without ending the flow.

The relay is a byte pipe, so the offsets are the same at both ends, and no framing or acknowledgement is
added to the old path. There is **no move back**: bytes in flight on a lost direct path are gone, so a stream
on it ends when it is lost, as a stream on a lost SSH session does today. QUIC migration covers address
changes in the meantime.

### 8. Lifetime

An introduction lives while both nodes' sessions with the introducer do. When one drops, the direct
connection is kept for **60 s**: if the node reconnects and the introducer re-affirms the introduction under
its current files, flows continue; otherwise the nodes close it (question 4). Each node enforces the timer
itself, and a node may opt out of it ([Amendment 1](#amendment-1-mesh-resilience)). A node's own reload (a removed key or grant) closes the connection at once, with or without the
introducer.

### 9. Remote node admin over a direct path (0017 question 5, route 2)

The admin is a node like any other: it holds a session to the introducer, asks to be introduced to the
target, and both authenticate by key (§4). On the direct connection it opens a stream with the header
`admin@D`, carrying 0015 §4's frames unchanged.

- **The node decides**, from its own identities file: the authenticated fingerprint must be a key identity
  with an unexpired `admin` grant and a `direct` field. The introducer's `direct` grant only introduces; it
  gives no admin right.
- `--admin`, the capability rules, scopes, signatures, rate limits, `--require-pq` and the audit of 0015
  apply as on a session; the audit line records `via direct`.
- Nodes that cannot be punched are administered by route 1 (through the held session, crs-nnhn) or route 3
  (`--admin-listen`). Route 1 should authenticate by the same keys so a node has one rule.

### 10. And the other role? (0017)

- **Asking for an introduction, sharing candidates, accepting and connecting:** either role, the same code.
  A direct path has no dialer or acceptor: both do both, and the key order only breaks ties.
- **The node-and-own-peer upgrade (§3):** either peer may offer `Candidates`, as either may offer the QUIC
  endpoint (0008 A3). The first slice, like 0008's, wires the SSH dialer as requester.
- **Moving flows and lanes (§7):** both directions.
- **Introducing** is the one asymmetry: it needs a node that holds both sessions and has a reachable UDP
  listener, which is what an accepting node is. The reason is transport, not role: any accepting node can.

## Implementation order

Proposed child beads (D1 to D8), cut on acceptance, each through red, green, refactor and its own pull
request.

1. **D1: Datagram lanes** (§7): the two-lane rule for UDP flows and the VPN packet channel over the existing
   client-server data path. Replaces crs-080x and crs-x9y2; closes crs-ueue. Needs nothing else here.
   *The VPN packet channel's half is built (crs-x9y2, B-564): the stream mode's `vpn-packets@D` channel
   opens on SSH as before, and the client registers a lane named `vpn-packets` (0019 §2's registration,
   `u32` flow id) on each QUIC connection the session attaches; the server takes it only for a session
   whose packet channel is served, and a refusal is final. Both ends run one pump: a packet that fits
   the lane's budget takes the lane, any other (and every packet once the lane is gone) the channel, and
   packets from either are judged by the same `deliver` (the server's live policy). A lane packet
   outside 20..=MTU is dropped and counted; the lane's queue is the 2048 of 0019's lanes. Where it
   differs from this section: only the client registers the lane, since it alone opens the packet
   channel (the server has no packet channel to offer), and a reconnecting QUIC path gives a new lane
   rather than moving the old one. The two-lane rule for UDP remotes, `udpsocks` and `vpn-udp@D` flows
   is built too (crs-c9ye, B-569): a flow the client opened on SSH registers the lane `flow/<n>`, n the
   client's number for its SSH channel, and each lane datagram is whole frames of the channel's own
   framing, handed to the reader only between the channel's frames. Reverse `/udp` remotes and hub
   `vpn-udp@D` flows, which the server opens, gain no lane yet.*
2. **D2: The node-and-own-peer upgrade** (§3, §6): `--direct`, `--direct-share`, candidate gathering, the
   `Candidates` field, IPv6 first.
3. **D3: Node-key authentication** (§4): the certificate, the verifier and attach purpose 1, in the tunnel
   crate with unit tests; fuzz target for the certificate extension.
4. **D4: The introduction** (§2, §5, §8): `quic` version 2, the `direct` fields, revocation, audit. Needs the
   peers file (crs-0cfq) and D3.
5. **D5: Connecting** (§3): simultaneous connect, preference, retries. Tests in Linux network namespaces with
   nftables NAT (endpoint-independent, symmetric, IPv6 firewall), in CI, since runners allow `sudo`.
6. **D6: Flows on a direct path** (§5, §7): new hub flows and mappings between introduced nodes, the
   performer's checks narrowed by the introducer's rules, fallback. Needs the hub (0013) and crs-3c3m.
7. **D7: Moving live streams** (§7).
8. **D8: Admin over a direct path** (§9), with crs-nnhn and 0015's admin beads.

Tests that every slice carries: a Go peer sees no new message and no UDP; no `--direct` leaves behaviour
unchanged; an introducer that substitutes a key, an address or wider rules gets no connection or no flow.

## Consequences

- Node-to-node traffic can leave the server out: less bandwidth and latency, and the server can no longer
  read it. It also can no longer police or record it (§5).
- A node that opts in reveals addresses to the peers it grants. A direct peer learns its public address
  whatever it shares, as any network connection does.
- Nodes accept inbound QUIC from the internet while introductions are live, the first listener on a
  dial-only node. It does nothing before mutual authentication.
- New code in the data path: candidate gathering (platform specific), the lane rule, the stream move.
- The introducer needs a UDP listener. A server behind a TCP-only front cannot introduce `reflexive`
  candidates; nothing else changes for it.
- The threat model gains §4.13.
- A pair that opts in to mesh resilience outlives its introducer, and the introducer's revocation of it is no
  longer bounded in time ([Amendment 1](#amendment-1-mesh-resilience)).

## Open questions and the maintainer's decisions

All eight are answered: each question below keeps its recommendation, and the [decision log](#decision-log)
says what was decided.

1. **What does `--direct` share by default?** `ipv6,reflexive`, or nothing until `--direct-share` is given.
   **Recommendation: `ipv6,reflexive`.** They are addresses the peer sees on connecting anyway; `local`,
   which shows the LAN's layout and is what the privacy rule is about, stays opt-in. Cost: two nodes on one
   LAN need `local` (or hairpinning) to find each other over IPv4.
2. **Node key as the TLS key, or a signature by it over an ephemeral TLS key?** **Recommendation: the
   signature** (§4): the SSH key is not reused in a second protocol, works from an agent or hardware token,
   and the TLS key rotates daily. The cost is a certificate extension of our own to fuzz.
3. **Does introduction need its own grant on the server, or follow `reach`?** **Recommendation: its own
   `direct` field** (§5): an introduction discloses addresses and moves flows out of the server's sight,
   which no `reach` rule ever did.
4. **What happens to a direct path when a node loses the introducer?** Close at once, keep for a grace
   period, or keep until the path itself fails. **Recommendation: 60 s** (§8): a server restart does not cut
   live flows if it re-affirms in time, and revocation by the server is delayed by at most a minute.
5. **Move live TCP streams to a direct path, or only new ones?** **Recommendation: new ones in D6, moving as
   D7**, last and measured first: a moved stream dies with the direct path, which the relayed one would not.
6. **Authenticate at QUIC, or run a nested end-to-end SSH session through the server and use its data path?**
   **Recommendation: at QUIC** (§4), as asked. The nested session would end the server's reading of relayed
   flows too, and is the likely shape of admin route 1 (crs-nnhn), but it changes what the hub can police.
7. **Ask the router for a port mapping (PCP, NAT-PMP, UPnP)?** **Recommendation: not in v0.5.** It changes
   the router's state, adds platform code and an attack surface; IPv6 and punching come first.
8. **Add a UDP packet relay on the server, so a relayed pair keeps end-to-end encryption?**
   **Recommendation: no.** The relay stays the session path, as asked, with MASQUE as another form of it; a
   packet relay is its own design if wanted.

## Decision log

| Date | Question | Decision (the maintainer) |
|---|---|---|
| 2026-12-12 | 1. What `--direct` shares by default | **As recommended:** `ipv6,reflexive`; `local` stays opt-in. |
| 2026-12-12 | 2. Node key as the TLS key, or a signature by it | **As recommended:** the node key signs an ephemeral TLS key (§4). |
| 2026-12-12 | 3. A grant of its own for introductions | **As recommended:** its own `direct` field, apart from `reach` (§5). |
| 2026-12-12 | 4. A direct path when a node loses the introducer | **Amended:** by default it survives for 60 s (§8). A node may opt in to mesh resilience, keeping its direct paths until they fail, and its peers may opt in to re-admitting it among themselves after a failure ([Amendment 1](#amendment-1-mesh-resilience)). |
| 2026-12-12 | 5. Moving live TCP streams | **As recommended:** new streams in D6; moving live ones is D7, last and measured first (§7). |
| 2026-12-12 | 6. Authenticate at QUIC, or a nested SSH session | **As recommended:** at QUIC (§4). |
| 2026-12-12 | 7. Router port mapping | Opt-in and much later, with PCP and NAT-PMP first. No UPnP by default. |
| 2026-12-12 | 8. A UDP packet relay on the server | No custom UDP packet relay. The end-to-end relayed form is MASQUE ([0009](0009-masque.md)) only. |

## Amendment 1: mesh resilience

Added 2026-12-12 (bead crs-ivp8.1), from the answer to question 4. It adds to §6 and §8 and to the
threat model's §4.13. Design only. Without the two flags below, §8 stands: 60 s.

### A1. The two opt-ins, both off by default

| Flag (client and server) | Meaning |
|---|---|
| `--direct-resilient` | when this node loses the introducer, keep its direct paths until each path itself fails (§3: the 60 s idle timeout), and try to get a failed one back |
| `--direct-readmit` | also take a peer back after the path to it fails, without the introducer. Implies `--direct-resilient` |

Both need `--direct`, and both libraries gain `Config.direct_resilient` and `Config.direct_readmit`. The
`direct` object of a peers or identities entry takes `resilient` and `readmit`, which override the flags for
that peer. Either role may set either (0017).

**Which side opts in:** each node, for its own end, from its own flags and files. Neither the introducer nor
the peer can switch it on. Each node runs its own timer, so a path outlives the 60 s only if **both** ends
are resilient, and a failed one comes back only if the peer also re-admits.

### A2. Re-admission after a failure

- Only the same pair, under the same introduction: its id and the flow rules the introducer last sent, which
  are never widened.
- Both ends connect and accept as in §3, to the other's last candidates and the address the failed path used,
  with §3's backoff. If both addresses have changed, they wait for the introducer.
- §4 applies unchanged: each node authenticates the other by the key in its own current file, and
  `--require-pq` holds.
- The introduction is kept in memory only, so a restart of either node ends it.
- **No peer vouches for another**, and no introduction is passed on: grants never compose (§5).
- It applies to two-node direct paths. The node-and-own-peer upgrade (§3) still ends with its session.
- While the introducer is away there is no relayed path to fall back to, so flows on a failed path end (§7).
- A node logs one line when it keeps a path past 60 s, and one when it re-admits a peer.

### A3. How revocation still reaches a resilient path

- **The node's own files.** A reload that removes the key or the grant closes the connection at once and
  forgets the introduction, so it is never re-admitted (§8).
- **The introducer, through either end.** A revocation is not a lost session. The introducer sends
  `direct-revoke@D` to every node of the pair that still holds a session, and a resilient node obeys it. So a
  node revoked at the introducer, whose own session is closed, loses the path at the other end.
- **On reconnecting.** A node reports each path it kept with `direct-state@D`. The introducer re-affirms it
  under its current files or revokes it, and a node closes what is not re-affirmed.
- **What it does not reach:** a peer that cannot reach the introducer learns of no revocation for as long as
  it stays cut off. Removing the key from that node's own file is then the only way.

### A4. What the threat model gains and loses

- **Gained:** availability. A restart of the introducer, or a partition from it, longer than 60 s no longer
  cuts the flows between opted-in nodes.
- **Lost:** the introducer's revocation of such a pair is no longer bounded at 60 s (T-DIR-8, T-DIR-11), and
  anyone who can block a node's session to the introducer can delay it. The node also accepts inbound QUIC for
  longer, and the introducer's log does not show a re-admission; the two nodes' logs do.
