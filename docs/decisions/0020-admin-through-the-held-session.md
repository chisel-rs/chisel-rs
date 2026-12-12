# 0020: Remote node admin through the session a node already holds (v0.5)

Status: proposed (bead crs-nnhn, role symmetry B10, label v0.5). Design only: the code comes from the beads of
"Implementation order", cut on acceptance. It is the first of the three remote admin routes of
[0017](0017-role-symmetry.md) §3.7 (the maintainer's answer to its question 5): an admin reaches a node through
the server the node is connected to, so a node behind NAT needs no listener, and **the node authenticates the
admin end to end, by its own key and its own grant, never on the server's word.**

Go source references are relative to `upstream/chisel/`; protocol sections (§) refer to
[protocol.md](../protocol.md) unless another record is named. Related: [0005](0005-extension-mode.md)
(capabilities), [0006](0006-client-key-identity.md) (identities, §4 key sign-in, §5 reload, §8 grants),
[0012](0012-one-command-chains.md) (a session nested in a channel), [0015](0015-fleet-admin.md) (the admin
protocol, grants, limits and audit, all unchanged here), [0018](0018-direct-paths.md) (route 2, §4 and §9).
The threat-model entry is [§4.16](../security/threat-model.md).

## Context

0017 §3.7 names three remote routes to a node's admin. Two are designed: over a direct path (0018 §9) and, opt-in,
on the node's own listener (`--admin-listen`, 0015 §2). The third is the one a NAT'd node needs most, and nothing
designs it: **through the session the node already holds.** Such a node dialed a server and keeps that session
up. The admin is also a client of that server. Both are connected to one machine, and neither can reach the other.

Three things make it more than "open a channel":

1. **The session authenticates the wrong thing.** The node's session with the server proves the node to the
   server and the server to the node (by pin). The admin's session with the server proves the admin to the
   *server*. Neither proves the admin to the *node*. If the server only tells the node "this is admin X", the
   node trusts the server's word, and a compromised server is a fleet admin (0015 §10 spends a whole section on
   what a stolen admin key is worth; a stolen *server* must not be worth more).
2. **Grants never compose** (0017 §2, T-SYM-3). The server's grants to the admin are not the node's grants to the
   admin. The node must decide from its own files.
3. **The server must not read it.** Admin traffic is the highest-value traffic in the system (bundles, config,
   audit). A route through the server that the server can read or edit is a worse route than the direct ones.

0015 §4 already says how admin reaches a node *through others* by a chain: each hop dials the next hop's address.
That does not work here, because a NAT'd node has no address to dial (it is the reason for the route). 0018 §4 and
§6 question 6 anticipated the answer: "a nested end-to-end SSH session through the server ... the likely shape of
admin route 1", and 0018 §9 asks that route 1 "authenticate by the same keys so a node has one rule". This record
is that design.

## Decision

### 1. A new record, not an amendment to 0015

0015 is the admin *protocol* and its policy: the `admin@D` channel, bundles, scopes, limits, audit, enrolment.
**None of that changes**, and this record does not touch its frames, grants or limits. What is new is a
*transport*: a way to carry a session through a node that holds two sessions, with its own wire pieces (a
capability, a channel type, a nested session), its own grants (on the node, its peer entry and the carrier) and
its own threat entry. It also reaches into 0017 (the peers file gains a field) and uses the extension capability
exchange of 0005. A section in 0015 would be a second, different subject inside an 839-line record that is
already two features (admin and enrolment); 0018 made the same choice for the other transport. So: **a new record,
0020.** It gets one pointer from 0017 §3.7 and from 0015 §2, and adds no section to either.

### 2. The shape: a nested SSH session over a relayed stream

Names. The **admin** is the node that wants to administer. The **target** is the node being administered. The
**carrier** is the node that holds a session with each of them, usually the server both are connected to; it is
a node like any other (0017 §2), so a client that accepts (0017 B5) can be a carrier too. The target may have
dialed the carrier or accepted it, and so may the admin: the route needs two live sessions and nothing else.

```text
admin ---- session A ---- carrier ---- session T ---- target
  |                                                      |
  +-- nested SSH session: admin is client, target is server, over the stream spliced by the carrier
         (the carrier sees ciphertext; it cannot sign for either end)
```

1. The admin opens a channel `admin-relay@D` on **session A**, with extra data `{"v":1,"node":"lab-b"}`, the name
   the carrier knows the target by (the target's identity name in the carrier's files, or its peer name).
2. The carrier checks its own grant for the admin (§5), finds the target's live session T (the most recent, if
   two), and opens a channel `admin-relay@D` **to the target on session T**, with extra data
   `{"v":1,"id":"<128-bit relay id>","from":"<the admin's name at the carrier>"}`.
3. The target checks the channel against its own files (§4) and accepts or rejects it. The carrier answers the
   admin's channel open with the same result: confirmed, or an open failure with one of a few reason codes (§7).
4. The carrier **splices** the two channels: bytes in, bytes out, no framing, no inspection. The splice is a pair
   of bounded copies with SSH's own flow control at both ends, so a slow end slows the other and nothing is
   queued without bound (the way a `chisel` channel and a `stdio` hop are carried today, 0012 §2).
5. On the spliced stream, **the admin runs an SSH client and the target runs an SSH server**: a *nested*
   session, with a key exchange, host key, user authentication and its own keys. The admin pins the target's key
   from its fleet file, and the target authenticates the admin from its identities file (§3).
6. In the nested session the only thing accepted is the channel `admin@D` of 0015 §4, with the frames of 0015,
   byte for byte. Nothing else is: no `config`, no `chisel` channel, no forwarding, no shell, no subsystem, no
   extension request. A nested session is an admin session or nothing.

This is 0012's idea applied to a session instead of an address. A chain hop opens a `chisel` channel whose data
is a *destination* the next server dials; a relay opens a channel whose data is a *node* the carrier already
holds, and the channel becomes the transport of the next SSH session in the same way (`into_stream`, 0012 §2).
The generic transport of 0012 (a connect that takes any `AsyncRead + AsyncWrite`) is the code this reuses.

**Why a new channel type, and not a `chisel` channel to the target.** The `chisel` channel carries a destination
that the carrier's user ACL checks and the carrier dials (`tunnel_out_ssh.go:55-77`). The target is not an
address. And an extended peer must be able to refuse it as a different thing: a Go node answers an unknown channel
type with a refusal (and the capability exchange stops it being asked, §9).

**The admin's own transport to the carrier.** Session A is whatever the admin has: a direct client session, or a
chain (0012) to a carrier it cannot reach in one hop. A relay is one hop of "through the held session"; a path
that needs more is a chain to the carrier first, then this route (§10). Nothing here nests relays.

### 3. Authentication and authorisation at the target

**The target decides, from its own files, from what it verifies itself.** The carrier's word is an input to
logging and to nothing else.

**The target proves itself to the admin by its node key.** The nested server presents the node's key (0017
question 2: `--keyfile`, or `--identity` when that is the only key; they may be one file; 0018 §4 calls the same
key the *node key*). Its fingerprint is the node id of 0015 §3, and it is the `fingerprint` the admin's fleet file
holds for the node. The admin **checks it before it sends anything** that authenticates it: a mismatch aborts the
session, nothing is sent, the carrier learns nothing more than that a handshake failed. This is what stops a
carrier (or anyone on the path) from standing in for the target: it holds neither the target's key nor the
admin's. A node with neither a keyfile nor an identity (a password-only client) has no node key and cannot be
reached by this route, as it cannot by 0018.

**The admin proves itself to the target by its key, in the nested SSH sign-in.** The target runs the sign-in of
0006 §4: `publickey`, ed25519, the key found in **its own identities file**, the username empty or the identity's
name. The key must belong to an identity that holds an `admin` grant (0015 §2) that is **not expired**, whose
routes name this one (below). The signature covers the nested session's id, which includes the target's key and
both ephemeral keys of the nested exchange: a signature given to a man in the middle is no use on another
session. The nested session id is not the outer session's, so nothing the admin signs for the carrier can be
replayed to the target, and the reverse.

**The grant is the existing one, plus a route filter.** One new field in the `admin` object of 0015 §2:

```json
"admin": {
  "role": "operator", "scopes": ["read", "plan", "apply"], "not_after": "2026-12-14T00:00:00Z",
  "routes": ["relay", "listen"]
}
```

- `routes` lists the routes this grant may use: `listen` (a session the node accepts, on its own server or
  `--admin-listen`: what 0015 describes today), `relay` (this record) and `direct` (0018 §9). **Absent means
  `["listen"]`**: every grant written under 0015 keeps meaning exactly what it did, and a route is opened only by
  naming it. The loader refuses `relay` when `--admin` is off, as it refuses `admin` itself (0015 §2).
- Role, scopes, `not_after`, `signers` and `approvals` apply to a relayed session exactly as to any other.
  Bundles are still signed by the admin's signing keys and checked by the target (0015 §5); the carrier has no
  part in it.
- A route is a property of the **grant**, not of the node, because the operator may want one admin reachable by
  every route and another only on the listener.

**The target accepts a relayed channel only from a carrier it has granted that** (0017 §3.5: a peer that matches
no peers entry has no grants). The peers entry for the carrier (0017 §4) gains one field:

```json
"hub": { "keys": ["SHA256:…"], "carry": ["admin"] }
```

`carry` lists what this peer may *carry to this node for others*. The only value now is `admin`. Absent means
nothing: a channel `admin-relay@D` from a peer without it is rejected as an unknown channel type, so a node that
did not opt in is not even recognisably a target. The field is read at each channel open from the live peers
file, and reloads like the file.

**The target's checks on the relayed channel, in order, each from its own state.**

1. `--admin` is on and the session T was agreed with the `admin-relay` capability (§9). 
2. The session's peer is a pinned peer with `carry: ["admin"]`. (A trust-on-first-use entry that has not yet
   recorded a key never matches: 0017 §4.)
3. The caps of §6 hold (nested sessions, unauthenticated handshakes).
4. The channel is accepted and the **nested SSH server** starts on it. It has an authentication timeout (10 s,
   like the `config` timeout, B-109) and the throttle of 0017 §3.1, keyed by the offered key's
   fingerprint, because the source address is the carrier's and says nothing about the attacker.
5. Sign-in by the rules above. Failure ends the nested session. The reason is audited on the node and not
   returned (no oracle: the admin sees an authentication failure).
6. Then `admin@D`, with 0015's own gates: the identity's role and scopes, the node's `admin-limits`, rate limits,
   `--require-pq`.

`from` in the channel open is **never an input**. It is logged, marked as the carrier's claim, because an
operator reading the node's audit wants to see which admin the carrier believed it was relaying and to catch the
mismatch if it lies.

### 4. What the carrier can and cannot do

The carrier is **trusted to move bytes and to refuse, never to authenticate.** That is the same rule as the
introducer of 0018 §5, and the carrier's grants only narrow.

**It can:**

- **Refuse, delay, drop or cut** a relay: denial of service, as any hop of a chain can.
- **See that a relay exists, between whom and when:** the admin's authenticated identity at the carrier (session
  A), the target's name, the time, the duration and the volume in each direction, and the traffic's timing.
- **See the plaintext SSH setup** of the nested session: both version strings, the key exchange offers, the
  target's public key (which it already holds) and the key exchange messages. Nothing after the encrypted
  transport starts: not the admin's key, not the user name, not a channel, not a frame.
- **Open many relays** to one target (a flood): bounded by the target's caps (§6) and its own (§5).

**It cannot:**

- **Impersonate the target** to the admin: it lacks the target's key, and the admin checks it before
  authenticating (§3).
- **Impersonate the admin** to the target: it lacks the admin's key, and the signature is bound to the nested
  session.
- **Read, modify, inject, reorder or replay** a nested session's traffic: SSH's encryption and MAC with sequence
  numbers. A change closes the session. A truncation is an end of file, and a result frame the admin did not
  receive is not a result (§8).
- **Substitute another node for the target:** the host key check fails, so a name the carrier maps wrongly
  yields a failed handshake, not a session with the wrong node.
- **Widen anything.** The target's grants (`admin.routes`, `carry`, role, scopes, ceilings) are its own files'; the
  carrier's `relay` rule (§5) can only deny what the target would otherwise have accepted.
- **Forge the audit.** The target's audit carries what it verified itself.

**A carrier that is also an admin** gains nothing from being a carrier: its own admin grant at the target is its
own, as any admin's, and it needs its key to use it.

### 5. The carrier's own opt-in and grant

Defaults off, on both of its parts, as everything else in 0017 §5:

- **A flag**: `--admin-relay`, on any node (a server by default, a client that accepts with `--accept`). Needs
  `--extended`. Without it the carrier never accepts the `admin-relay` request or offers the capability to its
  peers.
- **A grant**, in the admin's identity at the carrier, a new field read with the rest of 0006 §8's grammar:

  ```json
  "ops-laptop": { "keys": ["ssh-ed25519 AAAA…"],
                  "relay": { "admin": ["gw-a", "lab-b"] } }
  ```

  `relay.admin` lists the node names this identity may be relayed to. **Names only, exact, no patterns** (the
  matchers of 0006 §11.1 are exact for the same reason). Absent means none. Key identities only: a password
  user holds no extension feature (0006 §8). It reloads live with the identities file, and a removed name or key
  closes the splice at once.
- **Limits**, each with a default and a flag: relays per identity (default 4), relays per target (default 2), a
  relay's idle time (none: the nested session keeps itself alive, §6), the bytes it will carry (none: an admin
  session is small, a long `watch` is not a flood).
- **The target must itself have offered `admin-relay`** (§9). The carrier never opens the channel to a session
  that did not, so a node that never opted in sees nothing.
- **The carrier relays to nodes it holds a session with, one hop.** It does not resolve a name through anyone
  else.

The carrier's rule is **not** `reach` (0013 §6): `reach` is about network flows. A relay discloses a node's
existence and moves bytes out of the reach rules' sight, so it is its own field, as 0018 §5 argued for `direct`.

### 6. Limits on the target

The target is an SSH server on a stream the carrier chose, so it carries the limits of an acceptor (0017 §3.1) on
this path too:

- **Unauthenticated nested handshakes: 2 at a time** (the default of this route; the generic unauthenticated cap of
  the acceptor applies on top), each with a 10 s authentication timeout and at most 3 attempts.
- **Admin sessions at once: 4** (readers, a watcher, one operator). `apply` remains one at a time per node (0015
  §4).
- **Keepalive**: the nested session sends SSH keepalives (15 s, three missed ends it), on both ends. A carrier
  that stops moving bytes cannot hold a session open, and a vanished admin does not hold a slot.
- **Grant expiry and revocation close the nested session** (§8): a relayed session is a session in the node's
  table, like any other, keyed by identity.
- The `admin-limits` file, scopes, ceilings, approvals, `apply: local-approval`, `freeze` and `revoke` of 0015 §7
  apply untouched. `freeze` and `revoke` are local acts and need no carrier.

### 7. Audit, on three sides

0015 §9's principle holds: **the target's log is the evidence.** Each side logs what it can know.

| Where | What | Authority |
|---|---|---|
| **Target** (the admin audit file, 0015 §9) | every relay channel offered, accepted or refused (carrier's peer name and pinned fingerprint, the relay id, the carrier's claim `from`, the reason: no `carry`, no `--admin`, cap, no capability); each nested sign-in (key fingerprint, identity, success or the specific refusal: unknown key, expired grant, `relay` not in `routes`); then every op and result as 0015 §9, with `via: relay`, the carrier and whether the nested kex was post-quantum | the identity and key are what the **target verified**; `from` is labelled unverified |
| **Carrier** | open, close, refusal (the admin's identity and key fingerprint at the carrier, the target name, the relay id, duration, bytes each way, the cause of the close) | what the carrier authenticated: the admin's session, never an admin grant |
| **Admin** | its own tool's log | not evidence (0015 principle 4) |

The **relay id** (128 random bits, chosen by the carrier) correlates the carrier's line with the target's. It is
for the operator reading both, and nothing trusts it. No frame, bundle, key or secret is in any carrier line.

### 8. Revocation, and what happens when a link drops

**Revocation, all live:**

- A key removed from the target's identities file, an identity's `admin` removed, `relay` taken out of `routes`,
  or `not_after` reached: the target closes that identity's nested sessions (0006 §5), and the expiry is a timer
  per session, so a long `watch` does not outlive its grant.
- `carry` removed from the carrier's peers entry, or the entry's key no longer listed: the target closes the
  relayed sessions that peer carried (the transport lost its permission; the admin may reconnect by another
  route).
- The admin's `relay.admin` name removed, or its key removed, at the carrier: the carrier closes the splice.
- The target's `freeze` and `revoke` (0015 §7): as today, with no carrier.
- A carrier's own revocation (session T or A ends): the splice ends, the nested transport ends, the session
  ends. The node's client then reconnects by its own backoff (0012 §5 style), and the admin's tool retries with
  its own.

**The peers file and the `carry` field are local-only.** 0015 §6 lists what a bundle cannot touch (keys, the
admin set, limits). This record adds the peers file, `carry` and the identity's `admin.routes` to that list: a
relay grant, like the admin grant, is never pushed. A pushed policy can narrow an identity, never open a route.

**Failure modes, and what each side sees:**

| Failure | Admin sees | Node and carrier |
|---|---|---|
| Admin has no session to the carrier, or it never agreed `admin-relay` | `NotNegotiated(carrier)` locally, before any request | none |
| Carrier has no `relay.admin` entry for the name, or `--admin-relay` is off | channel open refused `denied` | carrier logs |
| Target has no live session at the carrier, or has not offered `admin-relay` | refused `offline` (the two are indistinguishable: the carrier says no more) | carrier logs |
| Target rejects the channel (no `--admin`, no `carry`, caps) | refused `refused`, one code for all of them | the target audits the exact reason |
| Host key does not match the fleet file | `HostKeyMismatch(node)`, nothing sent | target sees a handshake that ended |
| Sign-in refused (unknown key, expired grant, `relay` not in `routes`) | an authentication failure | the target audits the reason; throttle counts it |
| Carrier restarts or either session drops | the session ends with an I/O error | the target's confirm window of 0015 §8 runs on its own timer |
| Carrier truncates or stalls a stream | a reset (MAC) or a missed keepalive | an unfinished request: see below |
| Two sessions for one node name | the most recent is used; a wrong pick fails the host key check, and a retry finds the other | carrier logs |

**A request whose answer did not arrive.** After a truncation or a drop the admin cannot know whether an `apply`
ran. The existing remedy is enough: bundles are idempotent and versioned (0015 §1, §5), so the tool reads the
node's `seq` and `hash` (`config.get`) on a new relay and sees what holds. A confirm window that is open waits
for a `confirm` from a session of the same identity, on any route: reconnecting over a new relay is exactly that
proof (0015 §8).

**An `apply` that touches the route.** 0015 §6 requires a confirm window when a push changes the listener the
admin rides on. On a relay the admin rides on the *carrier's* session, which no bundle can change (§8: the peers
file is local-only), so the usual rule is enough: a bundle that removes the admin's own access fails to confirm
and rolls back.

### 9. Wire summary, and the compatibility boundary

- **Capability** `admin-relay`, version 1, in the offer of 0005 §2, in the direction of the session in question
  (0017 §2: peers, whatever the transport role). The **target** offers it to its carrier if it has `--admin` and its
  peers entry for that carrier carries `admin`. The **admin** offers it to its carrier. The **carrier** accepts the
  admin's only if it has `--admin-relay` and the identity has a `relay` field, and accepts the target's only if
  it has `--admin-relay`. Then:
- **Channel type** `admin-relay@D` (the runtime domain of 0005 §4, so the name never collides with Go's). On the
  admin's session it is opened by the admin with `{"v":1,"node":…}`. On the target's session it is opened by the
  carrier with `{"v":1,"id":…,"from":…}`. After the open succeeds the channel is a raw byte stream.
- **The nested SSH** uses the version strings `SSH-chisel-admin-v1-client` and `SSH-chisel-admin-v1-server`
  (never Go's, so a stream sent to the wrong place cannot be mistaken for a chisel session), the key exchange,
  ciphers and MACs of the vendored russh (`vendor/russh/CHISEL_PATCHES.md`), and no `config`. `--require-pq`
  applies to **the nested key exchange**, by the check of 0015 §10 layer 5, whatever the outer sessions
  negotiated: the carrier's strength is not the route's strength.
- **No change for anyone else.** A Go node or carrier never sees the capability (silence means plain chisel,
  0005 §2, 0017 §1); a chisel-rs node without `--extended` neither. With all of `--admin`, `carry` on the node,
  `--admin-relay` and `relay.admin` on the carrier and a route in the admin's grant absent, **nothing is
  exchanged and no byte differs**: the four conformance combos are untouched (0017 §1 point 3). The new tests are
  extension-lane tests (0005 §6), rust-rust only, plus one that a Go peer is never offered the capability.
  The route needs **three parties to opt in** (the node, the carrier, the admin) and **three files to say yes**
  (the node's identities and peers files, the carrier's identities file).

### 10. How this relates to the other routes, and to the control socket

All of them carry the **same** `admin@D` protocol, grant, limits and audit (0017 §3.7), and each says how the
node knows the admin is who it claims.

| Route | Transport | The node authenticates the admin by | The node is authenticated to the admin by | Needs | The middleman sees |
|---|---|---|---|---|---|
| 1. **Held session** (this record) | nested SSH in a channel the carrier splices | its key in the **nested SSH sign-in**, from the node's identities file | its node key, pinned in the fleet file | a carrier both can reach, three opt-ins | metadata, never content |
| 2. **Direct path** (0018 §9) | QUIC, mutual TLS | its key, proved by the QUIC handshake (a signature over a TLS key, 0018 §4), matched against the node's own file | the same, the other way | a punchable path, UDP, an introducer | none (the introducer sees the introduction) |
| 3. **Node listener** (`--admin-listen`, 0015 §2) | an ordinary chisel session the node accepts | its key in the session's own SSH sign-in (0006 §4) | its host key (`--fingerprint` or the fleet file) | a reachable address | the network |
| The **control socket** (0011 §8) | a Unix socket | peer credentials of the local OS user | n/a | being on the host | n/a |

- **The rule is one rule.** Every route ends in: a key the node verified, found in the node's own identities file,
  carrying an unexpired `admin` grant that names the route. `routes` is the only thing that differs.
- **The control socket is not a route, and this record adds nothing to it** (0017 §3.7, question 5): nothing
  remote ever goes through it, and a carrier has no way to reach it.
- **Direct as an upgrade.** 0018 moves flows to a direct path when one exists. It does not move a nested session:
  the admin's tool prefers a direct path when one is introduced and falls back to this route, by opening a new
  `admin@D` session on the better one (the fleet file lists the preference). A relay is the route that always
  works when the node is online at its carrier. 0018 §9 can reuse this record's reasoning in one place: 0018 asks for
  a `direct` field on the node's identity; this record proposes `admin.routes` for all three (question 4).
- **A longer path** is a chain (0012) from the admin to the carrier, then this route. The fleet file of 0015 §3
  gains a node entry of kind `relay`, beside `via`:

  ```json
  "lab-b": { "fingerprint": "SHA256:…",
             "relay": { "carrier": "gw-a", "as": "lab-b" },
             "routes": ["direct", "listen", "relay"] }
  ```

  `carrier` is a fleet node the admin already reaches (its `url`, `fingerprint` and `via`), `as` the name the
  carrier knows the target by. A node entry has an address (`url`, for `listen` and `direct`), a relay, or both.

### 11. And the other role? (0017)

- **Admin, carrier and target are roles of nodes, not of presets.** A client can be a target (the common case, behind
  NAT), a carrier (with `--accept`) or an admin; so can a server. A server that dials another server (0017 B5) is
  a target of it, and the other server can carry admin to it.
- **The nested session's SSH roles** follow the stream, not the dial: the admin is the client, the target the server.
  The outer sessions' roles are unchanged, so the version strings of the outer sessions stay Go's.
- **The one asymmetry** is that the carrier must be a node that holds both sessions. That is a position, not a
  role, and any node can hold it.

## Implementation order

Proposed child beads (R1 to R6), to be cut on acceptance, each through red, green, refactor and its own pull
request. This design makes them in dependency order, and none is filed yet.

1. **R1: A nested admin acceptor on any stream.** The SSH server of an accepting node, made to start on an
   `AsyncRead + AsyncWrite` it is given (the generic transport of 0012's step 1) with the node key as host
   key, the sign-in of 0006 §4, the throttle and caps of §6, version strings of §9, only `admin@D`. A refactor of
   the shared acceptor plus a unit-tested entry point; no new grants. Depends on B5 (crs-2zg0) and the read-only
   admin API (crs-rdqf.1, built).
2. **R2: The grant fields.** `admin.routes` (identity), `carry` (peers), `relay.admin` (identity), their
   loaders with the refusals of §3 and §5, the "local-only, never pushed" list, reload and revocation. Depends
   on B2 (the peers file, crs-0cfq) and crs-rdqf.1; no network. Can run beside R1.
3. **R3: The target.** The `admin-relay` capability, the relayed channel and its checks (§3 list), the nested
   acceptor wired in, the caps, the audit lines and their `via: relay`, revocation closing relayed sessions.
   Depends on R1 and R2.
4. **R4: The carrier.** `--admin-relay`, the request, the session lookup, the splice with bounded buffers,
   limits, audit, revocation. Depends on R2 and B5. Can run beside R3.
5. **R5: The admin client.** `Fleet`'s `relay` node kind and route preference, the nested SSH client with the
   pinned host key, `NotNegotiated` and the error mapping of §8, `chisel admin --via` in the CLI and the control
   mirror. Depends on R3 and R4; shares the fleet client of crs-rdqf.5 and .6.
6. **R6: The lane and the docs.** The rust-rust extension-lane tests (below), the Go-peer test, `docs/fleet.md`,
   behaviour rows and the threat-model rows moving from design to built. Rides with R3 to R5 where the rows are
   made true; collected by B9 (crs-mp4v) for the role-swapped combos.

Tests that the slices carry:

- **An end-to-end test with a hostile carrier**: it substitutes the target's key, swaps the target for another
  node, edits, drops and replays the stream, and relays to a node that has not opted in. The result is, each
  time, a failed handshake or an ended session, never an admin session.
- **A compromised carrier that holds a valid admin session of its own** gets no grant at the target.
- **Each opt-in missing in turn** (the node's flag, `carry`, the carrier's flag, `relay.admin`, the route in `admin.routes`,
  an expired grant): nothing is exchanged or the route refuses with the reason of §8's table, and the node's
  audit has the exact cause.
- **No oracle**: the admin's errors are identical for "not a node", "no `carry`" and "no `--admin`".
- **Revocation**: each live-revocation line of §8, with a relayed session open.
- **The caps and the throttle**: unauthenticated flood from a carrier, many relays to one node.
- **A Go peer** is never offered the capability, and a session without `--extended` carries no new byte.
- **Log hygiene**: no key, bundle or frame in a carrier line.

## Consequences

- **A NAT'd node can be administered with no listener, no direct path and no inbound firewall hole,** and the
  server cannot read or change what passes, so the route is as strong as the direct ones for confidentiality and
  integrity. It is weaker only for availability: the carrier can refuse.
- **No new cryptography and no new trust.** A second SSH session, authenticated by the keys and files that
  already exist (0015 principle 6), reusing the acceptor, the loaders, the pin and the post-quantum check.
- **A new surface on a node that opts in:** an SSH server reachable by a carrier. It speaks only after a pinned
  peer with `carry` opens a channel, and only to an admin whose key it already lists. It is off by default in each
  of three places.
- **A carrier learns that a relay exists, between whom and when.** That cannot be hidden from the one moving the
  bytes. An operator who cannot accept it does not grant `relay`.
- **Nothing in Go compatibility changes** (§9).
- **One more field in two files,** and one more route name. The cost is the `routes` field, whose default keeps
  existing grants as they are.
- **0017 §3.7 and 0015 §2 gain a pointer.** The threat model gains §4.16.

## Open questions for review, with a recommendation each

1. **Nested SSH, or a smaller end-to-end protocol (a Noise handshake between the node key and the admin key)?**
   **Recommendation: nested SSH** (§2). The acceptor, the sign-in, the pin and the PQ check already exist and are
   reviewed; a second authentication protocol is a second thing to get wrong. Cost: SSH's larger setup, which an
   admin session's length makes irrelevant.
2. **Which key does the target present?** The node key: `--keyfile`, else `--identity` (0017 question 2), no
   separate admin host key. **Recommendation: the node key.** One key per node, one fingerprint in the fleet file
   (0015 §3's node id). The same key signs the outer sign-in and the nested kex hash; the signed data differ in
   form and each is bound to its own session (§3), so neither can be replayed as the other. A dedicated
   `--admin-key` stays open for operators who want one, as a later addition.
3. **Does the target need `carry` in its peers entry, or is `--admin` enough?** **Recommendation: `carry`.**
   Without it any pinned peer, including a server it only asked for a tunnel, could open SSH servers on the node.
   Cost: one more field in a file the operator already writes.
4. **A route filter `admin.routes`, and 0018's `direct` field.** 0018 §9 asks for a `direct` field on the
   node's identity entry to allow admin over a direct path; this record proposes `routes` for all three.
   **Recommendation: `routes`, with absent meaning `["listen"]`**, and 0018 §9 changed to read
   `routes ∋ "direct"` when this record is accepted (a one-line amendment to a proposed record). 0018's `direct`
   field on the *server's* identity (the introduction grant) is a different thing and stays.
5. **Does the carrier's `relay.admin` name nodes by identity name, or by fingerprint?** **Recommendation: name.**
   It is the label the operator sees in the carrier's files and logs, and a wrong mapping fails the host-key
   check at the admin, so the name cannot be abused. A fingerprint would need the carrier to know the node key,
   which differs from the login key when the operator keeps two.
6. **One carrier hop, or relays through relays?** **Recommendation: one hop** (§2, §5). A longer path is a chain
   (0012) to the carrier, then a relay; a graph search for routes is a fleet-client feature, not the wire's.
7. **A bound on a relayed session's life?** **Recommendation: none beyond the grant's `not_after`, the keepalive
   and live revocation** (§6, §8). A `watch` is long by design, and every way a session should end already
   closes it.
8. **What does the admin hear when the target says no?** **Recommendation: one code, `refused`** (§8): no oracle
   about whether a node has `--admin`, a peers entry or a grant. The audit on the node has the exact reason. The
   cost is a harder time debugging; `chisel admin` can print the checklist (which opt-ins to check) with the code.
9. **A different nested version string, or a chisel one?** **Recommendation: a distinct
   `SSH-chisel-admin-v1-*`** (§9), so a mis-routed stream is rejected at the banner and the carrier can see it is
   not an ordinary chisel session. The carrier learning that it is admin, not what, is stated in §4.
