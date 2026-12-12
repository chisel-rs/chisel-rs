# 0020: Remote node admin through the session a node already holds (v0.5)

Status: proposed (bead crs-nnhn, role symmetry B10, label v0.5). Design only: the code comes from the beads of
"Implementation order", cut on acceptance. Revised on 2026-12-12 with the maintainer's answers (decision log at
the end): wildcard carriers as an option, node names by default with fingerprints allowed, and relays through
relays (§12). It is the first of the three remote admin routes of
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
that needs more goes through several carriers (§12), or, where the first carrier cannot be dialed directly, a
chain to it first (§10). However many carriers there are, there is **one** nested session, between the admin and
the target.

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
no peers entry has no grants). The entry that names the carrier on that session gains one field: the peers entry
(0017 §4) when the target dialed the carrier, the identity entry when the carrier dialed the target:

```json
"hub": { "keys": ["SHA256:…"], "carry": ["admin"] }
```

`carry` lists what this peer may *carry to this node for others*. The only value now is `admin`. Absent means
nothing: a channel `admin-relay@D` from a peer without it is rejected as an unknown channel type, so a node that
did not opt in is not even recognisably a target. The field is read at each channel open from the live peers
file, and reloads like the file.

**The target's checks on the relayed channel, in order, each from its own state.**

1. `--admin` is on and the session T was agreed with the `admin-relay` capability (§9). 
2. The session's peer is a pinned peer (or an authenticated identity) with `carry: ["admin"]`, or a dialed peer
   that only the wildcard entry matches (below). (A trust-on-first-use entry that has not yet recorded a key never
   matches: 0017 §4.)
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

#### 3.1 Wildcard carriers (an option)

An operator whose nodes attach to carriers that change (a fleet of relays behind one name, or a control plane
that is re-keyed) may not want to name each. Naming them stays the rule. As an option, the peers file may hold
**one entry under the reserved name `*`**:

```json
"*": { "carry": ["admin"] }
```

It means: **a peer this node dialed, and that no other entry matches, may carry admin to it.** It is syntax for
exactly that and nothing more:

- **Off by default, in two places.** The entry loads only with the node flag `--allow-any-carrier`; without it
  the file fails to load and names the flag. `--peers-strict` refuses it too.
- **Only `carry`.** Any other field (`keys`, `remotes`, `mappings`, `vpn`, an extension section) fails the load. A
  wildcard peer gains no other peer feature, and the session stays otherwise ungranted (0017 §4).
- **A specific entry wins, and is never merged with `*`.** A peer matched by name or key is judged by that entry
  alone, so an entry without `carry` denies that peer even with `*` present.
- **Dialed peers only.** The identities file has no wildcard: a carrier that dials the target must authenticate
  there as it does today.
- **It never reaches an admin identity by itself.** A relay whose carrier was matched only by `*` can sign in only
  as an identity whose grant lists the route **`relay-any`** (which includes `relay`). `relay` alone means named
  carriers. So an operator who adds `*` to the peers file changes nothing about which admins can be reached
  through an unnamed carrier until a grant says so too.
- **Logged.** A warning at every start and reload (`peers: any dialed peer may carry admin to this node`), and
  every relay it admits is audited with `match: wildcard` and the carrier's presented key fingerprint, marked
  unpinned when the node has no pin for it.
- **Removing it, or `relay-any` from a grant, closes** the relayed sessions that depended on it (§8).

What it gives up: the node no longer chooses who may open a nested SSH server on it. A man in the middle of an
unpinned dial, or any server the node is told to connect to, can then try the sign-in (bounded by §6), see that
the node is an admin target, and see the metadata of a relay. It still cannot sign in, impersonate the node or
read anything (§4). The carrier's own `relay.admin` stays exact: there is no wildcard at the carrier.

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
                  "relay": { "admin": ["gw-a", "lab-b",
                                       "SHA256:Zm9v…",
                                       {"name": "vault", "fingerprint": "SHA256:YmFy…"}] } }
  ```

  `relay.admin` lists the next nodes this identity may be relayed to. **Names are the default; fingerprints are
  allowed** (§5.1). Exact, no patterns (the matchers of 0006 §11.1 are exact for the same reason). Absent means
  none. Key identities only: a password user holds no extension feature (0006 §8). It reloads live with the
  identities file, and a removed entry or key closes the splice at once.
- **Limits**, each with a default and a flag: relays per identity (default 4), relays per target (default 2),
  carriers in one route (default 4, §12), a relay's idle time (none: the nested session keeps itself alive, §6),
  the bytes it will carry (none: an admin session is small, a long `watch` is not a flood).
- **The next node must itself have offered `admin-relay`** (§9). The carrier never opens the channel to a session
  that did not, so a node that never opted in sees nothing.
- **A carrier opens only on a session it holds.** It never resolves a name through anyone else and never searches
  for a route: a longer route is named whole by the admin (§12).

The carrier's rule is **not** `reach` (0013 §6): `reach` is about network flows. A relay discloses a node's
existence and moves bytes out of the reach rules' sight, so it is its own field, as 0018 §5 argued for `direct`.

#### 5.1 How a name or fingerprint resolves to a node

The target in a request is one string: a name, or a `SHA256:…` fingerprint (a name cannot contain `:`, so the
two never collide). The carrier accepts it only if `relay.admin` lists **that string**, or an object that has it
as its name or fingerprint. It then picks from its **own** sessions:

- **A name** is the carrier's own label: the identity name the session authenticated as (the node dialed the
  carrier), or the peers entry the carrier dialed. The key behind it is the one the carrier verified on that
  session, and the carrier's files say which keys a name may use.
- **A fingerprint** is matched against that verified key: the node's login key when it dialed the carrier, its
  host key when the carrier dialed it. It need not equal the node key the admin checks, when an operator keeps
  two (0017 question 2).
- **The object form pins both.** If the session under `name` authenticated with another key than `fingerprint`,
  the carrier refuses (`denied`), logs both fingerprints and opens nothing. This catches a name whose keys were
  changed or whose label moved to another machine.
- **No live session** matching gives `offline`; several give the most recent (§8).

**At the admin the name is never trusted.** The fleet file holds the node key's fingerprint, and the nested
handshake is checked against it before anything is sent (§3): a carrier that maps a name to the wrong node, or a
node whose key changed, ends in `HostKeyMismatch`, naming the expected and the presented fingerprint. The admin's
tool never updates the fleet file by itself.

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
| **Target** (the admin audit file, 0015 §9) | every relay channel offered, accepted or refused (carrier's peer name and fingerprint, how it was matched (named or wildcard), the relay id, the carrier's claim `from`, the signed route if one came with it (§12), the reason: no `carry`, no `--admin`, cap, no capability); each nested sign-in (key fingerprint, identity, success or the specific refusal: unknown key, expired grant, `relay` not in `routes`); then every op and result as 0015 §9, with `via: relay`, the carrier and whether the nested kex was post-quantum | the identity and key are what the **target verified**; `from` is labelled unverified |
| **Carrier** | open, close, refusal (the admin's identity and key fingerprint at the carrier, the target name, the relay id, duration, bytes each way, the cause of the close) | what the carrier authenticated: the admin's session, never an admin grant |
| **Admin** | its own tool's log | not evidence (0015 principle 4) |

The **relay id** (128 random bits, chosen by the carrier) correlates the carrier's line with the target's. It is
for the operator reading both, and nothing trusts it. No frame, bundle, key or secret is in any carrier line.

### 8. Revocation, and what happens when a link drops

**Revocation, all live:**

- A key removed from the target's identities file, an identity's `admin` removed, `relay` taken out of `routes`,
  or `not_after` reached: the target closes that identity's nested sessions (0006 §5), and the expiry is a timer
  per session, so a long `watch` does not outlive its grant.
- `carry` removed from the carrier's entry (or the `*` entry it was matched by), or the entry's key no longer
  listed: the target closes the
  relayed sessions that peer carried (the transport lost its permission; the admin may reconnect by another
  route).
- The admin's `relay.admin` entry removed, or its key removed, at any carrier of the route: that carrier closes
  its splice. So does a carrier that loses `carry` for its predecessor. The closes propagate to both ends.
- The target's `freeze` and `revoke` (0015 §7): as today, with no carrier.
- A carrier's own revocation (session T or A ends): the splice ends, the nested transport ends, the session
  ends. The node's client then reconnects by its own backoff (0012 §5 style), and the admin's tool retries with
  its own.

**The peers file and the `carry` field are local-only.** 0015 §6 lists what a bundle cannot touch (keys, the
admin set, limits). This record adds the peers file, `carry`, the identity's `admin.routes` and `relay` to that
list: a
relay grant, like the admin grant, is never pushed. A pushed policy can narrow an identity, never open a route.

**Failure modes, and what each side sees:**

| Failure | Admin sees | Node and carrier |
|---|---|---|
| A route too long for a carrier's limit, or without its fingerprint, or a repeated nonce | refused `denied` | that carrier logs which |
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
  entry for that carrier carries `admin`. The **admin** offers it to its carrier. A **carrier** also offers it to
  the carrier before it, if it has `--admin-relay` and `carry` for that peer (§12). The **carrier** accepts the
  admin's only if it has `--admin-relay` and the identity has a `relay` field, and accepts a next node's only if
  it has `--admin-relay`. Then:
- **Channel type** `admin-relay@D` (the runtime domain of 0005 §4, so the name never collides with Go's). On the
  admin's session it is opened by the admin with `{"v":1,"node":…}`. On a session towards the target it is opened
  by a carrier with `{"v":1,"id":…,"from":…}`. A route of more than one carrier adds `"route"`, the signed ticket
  of §12, to both (and `node` is then ignored). After the open succeeds the channel is a raw byte stream.
- **The nested SSH** uses the version strings `SSH-chisel-admin-v1-client` and `SSH-chisel-admin-v1-server`
  (never Go's, so a stream sent to the wrong place cannot be mistaken for a chisel session), the key exchange,
  ciphers and MACs of the vendored russh (`vendor/russh/CHISEL_PATCHES.md`), and no `config`. `--require-pq`
  applies to **the nested key exchange**, by the check of 0015 §10 layer 5, whatever the outer sessions
  negotiated: the carrier's strength is not the route's strength.
- **No change for anyone else.** A Go node or carrier never sees the capability (silence means plain chisel,
  0005 §2, 0017 §1); a chisel-rs node without `--extended` neither. With all of `--admin`, `carry` on the node,
  `--admin-relay` and `relay.admin` on every carrier and a route in the admin's grant absent, **nothing is
  exchanged and no byte differs**: the four conformance combos are untouched (0017 §1 point 3). The new tests are
  extension-lane tests (0005 §6), rust-rust only, plus one that a Go peer is never offered the capability.
  The route needs **every party to opt in** (the node, each carrier, the admin) and **each one's files to say
  yes** (the node's identities and peers files, each carrier's identities file and, past the first, the entry that
  grants `carry` to the carrier before it).

### 10. How this relates to the other routes, and to the control socket

All of them carry the **same** `admin@D` protocol, grant, limits and audit (0017 §3.7), and each says how the
node knows the admin is who it claims.

| Route | Transport | The node authenticates the admin by | The node is authenticated to the admin by | Needs | The middleman sees |
|---|---|---|---|---|---|
| 1. **Held session** (this record) | nested SSH in a channel one or more carriers splice | its key in the **nested SSH sign-in**, from the node's identities file | its node key, pinned in the fleet file | a carrier both can reach, three opt-ins | metadata, never content |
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
- **A longer path** is a route through several carriers (§12) when the next node is only reachable over a
  session it holds, and a chain (0012) from the admin when the first carrier simply has to be dialed through
  another server. The two combine. The fleet file of 0015 §3 gains a node entry of kind `relay`, beside `via`:

  ```json
  "lab-b": { "fingerprint": "SHA256:…",
             "relay": { "through": [ {"carrier": "gw-a", "as": "site-gw"},
                                     {"carrier": "site-gw", "as": "lab-b"} ] },
             "routes": ["direct", "listen", "relay"] }
  ```

  Each `carrier` is a fleet node (its `fingerprint` is what a route ticket names; the first also gives `url` and
  `via`), and `as` is the name, or fingerprint, that carrier knows the next node by. One element is the ordinary
  one-carrier relay. A node entry has an address (`url`, for `listen` and `direct`), a relay, or both.
- **A control plane is a carrier** ([0010](0010-gui.md) §15.2, revision 2 under review, crs-jnep.1): a
  self-hosted service that nodes dial is exactly a carrier here. It splices ciphertext, holds no admin key and
  signs nothing, and it needs no **admin** grant on any node. It does need the node's transport permission,
  `carry` for its peers entry, and the operator's `relay.admin` at the service; 0010's status reports and release
  store need neither. A multi-tenant carrier resolves names only among the signed-in operator's tenant's nodes.

### 11. And the other role? (0017)

- **Admin, carrier and target are roles of nodes, not of presets.** A client can be a target (the common case, behind
  NAT), a carrier (with `--accept`) or an admin; so can a server. A server that dials another server (0017 B5) is
  a target of it, and the other server can carry admin to it.
- **The nested session's SSH roles** follow the stream, not the dial: the admin is the client, the target the server.
  The outer sessions' roles are unchanged, so the version strings of the outer sessions stay Go's.
- **The one asymmetry** is that the carrier must be a node that holds both sessions. That is a position, not a
  role, and any node can hold it.

### 12. Relays through relays

A node two NATs deep is reachable only through a node that is itself reached through another: admin to `gw-a`,
`gw-a` to `site-gw` (which dialed it), `site-gw` to `lab-b` (which dialed `site-gw`). The same splice repeats.

```text
admin ---- gw-a (carrier 1) ---- site-gw (carrier 2) ---- lab-b (target)
  |                  splice                splice              |
  +------------------ one nested SSH session ------------------+
```

**The route is the admin's, named whole and signed.** There is no routing protocol, no discovery between carriers
and no search: the admin's fleet file says the path. With more than one carrier the admin signs a **route
ticket** with its login key (SSHSIG, namespace `chisel-admin-route@D`, the form of 0015 §5's signatures) over:

```json
{ "v": 1, "nonce": "<128 random bits>", "not_after": "<at most 5 minutes ahead; the tool uses 60 s>",
  "route": [ {"carrier": "SHA256:<gw-a's node key>",    "next": "site-gw"},
             {"carrier": "SHA256:<site-gw's node key>", "next": "lab-b"} ] }
```

**Authority at each hop. Every carrier decides for itself, from its own files, and no carrier's decision stands
in for another's** (grants never compose, 0017 §2). Carrier *k* opens the next channel only if all hold:

1. **The neighbour may ask.** Carrier 1: the session is the admin's own, and its authenticated key is the
   ticket's signer. Carrier *k* > 1: the channel came from a peer for which this node has `carry: ["admin"]` (a
   named entry, or `*` under `--allow-any-carrier`, §3.1).
2. **The admin may be relayed.** The ticket's signature verifies under a key of an identity in **this carrier's
   own** identities file, and that identity's `relay.admin` lists this entry's `next`. So a carrier learns who is
   asking from a signature, not from its neighbour's word. An admin must be listed (keys and `relay`, no login
   needed) at every carrier it passes.
3. **The route is sound.** The ticket is in date, exactly one entry names this node's key, the carriers are all
   different, their number is within this node's limit, and the nonce has not been seen here before.

The target does none of this: it authenticates the admin in the nested session (§3) and its security does not
depend on the route at all. If a ticket came with the channel it verifies and logs it, as what the admin asked
for; it is not proof that the carriers followed it.

**What each hop sends.** The same channel open, with `"route"`: the ticket, unchanged, and the carrier's own
`id` and `from` claim. The first carrier picks the relay id and the others pass it on, for the logs.

**Loops.** The route is finite and signed, its carriers must be distinct, and each carrier takes a nonce once. So
a channel that comes back to an honest node, by a naming mistake or a hostile neighbour, is refused; two hostile
carriers can only loop bytes between themselves, which they could do anyway.

**Hop limit.** `--admin-relay-max-hops`, **default 4 carriers, hard maximum 8**, checked by every carrier against
the whole route. A chain to the first carrier (0012) is counted by its own limit.

**A stolen ticket** opens a path, not a session: without the admin's key the nested sign-in fails. It dies with
`not_after` and is single use at each carrier. A hostile carrier can use it early at a later carrier it can
reach, which costs the real relay a `denied` and nothing more than the carrier could already do by refusing.

**Latency.** A splice adds no round trip of its own once open. Setting up costs one channel open along the whole
route (about the sum of the links' round-trip times), then the nested SSH key exchange and sign-in, several
end-to-end round trips; after that a request costs one. With three links of 50 ms that is of the order of a
second to set up and 150 ms per request (an estimate, to be measured in R7). Each link has its own SSH flow
control, so the slowest link bounds throughput, and nothing queues without bound. The admin tool's timeouts grow
with the number of hops; the target's 10 s sign-in timeout (§6) stays.

**What each carrier sees:** its two neighbours, **the whole route and the admin's key** (they are in the ticket),
the time, duration, volume and timing, and the plaintext setup of the nested handshake. Never the content, and it
cannot act as either end (§4). Hiding the route from each hop (layered encryption) would add a protocol for a
fleet whose operator already runs the carriers; it is not proposed.

**Failure.** A refusal at any hop comes back to the admin as `denied`, `offline` or `refused` (§8), without the
hop's number: that carrier's log has the reason. Any link dropping closes the splices on both sides of it, and
the nested session ends. Each carrier applies its own caps, keyed by the ticket's key past the first.

## Implementation order

Proposed child beads (R1 to R6), to be cut on acceptance, each through red, green, refactor and its own pull
request. This design makes them in dependency order, and none is filed yet.

1. **R1: A nested admin acceptor on any stream.** The SSH server of an accepting node, made to start on an
   `AsyncRead + AsyncWrite` it is given (the generic transport of 0012's step 1) with the node key as host
   key, the sign-in of 0006 §4, the throttle and caps of §6, version strings of §9, only `admin@D`. A refactor of
   the shared acceptor plus a unit-tested entry point; no new grants. Depends on B5 (crs-2zg0) and the read-only
   admin API (crs-rdqf.1, built).
2. **R2: The grant fields.** `admin.routes` (identity, with `relay-any`), `carry` (peers and identity, and the `*`
   entry behind `--allow-any-carrier`), `relay.admin` (identity, with names, fingerprints and pairs), their
   loaders with the refusals of §3 and §5, the "local-only, never pushed" list, reload and revocation. Depends
   on B2 (the peers file, crs-0cfq) and crs-rdqf.1; no network. Can run beside R1.
3. **R3: The target.** The `admin-relay` capability, the relayed channel and its checks (§3 list, the wildcard
   included), the nested acceptor wired in, the caps, the audit lines and their `via: relay`, revocation closing
   relayed sessions. Depends on R1 and R2.
4. **R4: The carrier, one hop.** `--admin-relay`, the request, the session lookup of §5.1, the splice with bounded
   buffers, limits, audit, revocation. Depends on R2 and B5. Can run beside R3.
5. **R5: The admin client.** `Fleet`'s `relay` node kind and route preference, the nested SSH client with the
   pinned host key, `NotNegotiated` and the error mapping of §8, `chisel admin --via` in the CLI and the control
   mirror. Depends on R3 and R4; shares the fleet client of crs-rdqf.5 and .6.
6. **R6: The lane and the docs.** The rust-rust extension-lane tests (below), the Go-peer test, `docs/fleet.md`,
   behaviour rows and the threat-model rows moving from design to built. Rides with R3 to R5 where the rows are
   made true; collected by B9 (crs-mp4v) for the role-swapped combos.
7. **R7: Relays through relays** (§12): the route ticket and its checks, the carrier-to-carrier channel, the hop
   limit, the fleet file's `through` list, a two-carrier test and a latency measurement. Depends on R4 and R5.

Tests that the slices carry:

- **An end-to-end test with a hostile carrier**: it substitutes the target's key, swaps the target for another
  node, edits, drops and replays the stream, and relays to a node that has not opted in. The result is, each
  time, a failed handshake or an ended session, never an admin session.
- **A compromised carrier that holds a valid admin session of its own** gets no grant at the target.
- **Each opt-in missing in turn** (the node's flag, `carry`, the carrier's flag, `relay.admin`, the route in `admin.routes`,
  an expired grant): nothing is exchanged or the route refuses with the reason of §8's table, and the node's
  audit has the exact cause.
- **Wildcard**: without the flag the file fails; with `*`, a grant listing only `relay` is refused over an unnamed
  carrier and accepted over a named one; a named entry without `carry` beats `*`.
- **Routes**: two and four carriers; over the limit; a repeated carrier; a replayed nonce; an expired or
  re-signed ticket; a carrier whose identities file does not list the admin; a hostile carrier that rewrites the
  route.
- **Names and fingerprints**: each form, and the pair form with a key that moved.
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
- **Deeper NATs work** (§12), at the price of listing the admin at every carrier and one more signed object. Each
  carrier learns the route.
- **A carrier learns that a relay exists, between whom and when.** That cannot be hidden from the one moving the
  bytes. An operator who cannot accept it does not grant `relay`.
- **Nothing in Go compatibility changes** (§9).
- **A few more fields in two files,** and two more route names. The cost is the `routes` field, whose default keeps
  existing grants as they are.
- **0017 §3.7 and 0015 §2 gain a pointer.** The threat model gains §4.16.

## Open questions and the maintainer's decisions

1. **Nested SSH, or a smaller end-to-end protocol (a Noise handshake between the node key and the admin key)?**
   **Recommendation: nested SSH** (§2). The acceptor, the sign-in, the pin and the PQ check already exist and are
   reviewed; a second authentication protocol is a second thing to get wrong. Cost: SSH's larger setup, which an
   admin session's length makes irrelevant.
   **Decided (2026-12-12): as recommended.**
2. **Which key does the target present?** The node key: `--keyfile`, else `--identity` (0017 question 2), no
   separate admin host key. **Recommendation: the node key.** One key per node, one fingerprint in the fleet file
   (0015 §3's node id). The same key signs the outer sign-in and the nested kex hash; the signed data differ in
   form and each is bound to its own session (§3), so neither can be replayed as the other. A dedicated
   `--admin-key` stays open for operators who want one, as a later addition.
   **Decided (2026-12-12): as recommended.**
3. **Does the target need `carry` in its peers entry, or is `--admin` enough?** **Recommendation: `carry`.**
   Without it any pinned peer, including a server it only asked for a tunnel, could open SSH servers on the node.
   Cost: one more field in a file the operator already writes.
   **Decided (2026-12-12): `carry` stays required, and a wildcard carrier is offered as an option (§3.1).**
4. **A route filter `admin.routes`, and 0018's `direct` field.** 0018 §9 asks for a `direct` field on the
   node's identity entry to allow admin over a direct path; this record proposes `routes` for all three.
   **Recommendation: `routes`, with absent meaning `["listen"]`**, and 0018 §9 changed to read
   `routes ∋ "direct"` when this record is accepted (a one-line amendment to a proposed record). 0018's `direct`
   field on the *server's* identity (the introduction grant) is a different thing and stays.
   **Decided (2026-12-12): as recommended (`relay-any` is added for §3.1).**
5. **Does the carrier's `relay.admin` name nodes by name, or by fingerprint?** Both.
   **Decided (2026-12-12): names by default, fingerprints also allowed** (§5, §5.1). A wrong mapping still fails
   the host-key check at the admin.
6. **One carrier hop, or relays through relays?** **Decided (2026-12-12): relays through relays** (§12),
   replacing the earlier one-hop recommendation. The route is the admin's, signed, and every carrier authorises
   itself.
7. **A bound on a relayed session's life?** **Recommendation: none beyond the grant's `not_after`, the keepalive
   and live revocation** (§6, §8). A `watch` is long by design, and every way a session should end already
   closes it.
   **Decided (2026-12-12): as recommended.**
8. **What does the admin hear when the target says no?** **Recommendation: one code, `refused`** (§8): no oracle
   about whether a node has `--admin`, a peers entry or a grant. The audit on the node has the exact reason. The
   cost is a harder time debugging; `chisel admin` can print the checklist (which opt-ins to check) with the code.
   **Decided (2026-12-12): as recommended.**
9. **A different nested version string, or a chisel one?** **Recommendation: a distinct
   `SSH-chisel-admin-v1-*`** (§9), so a mis-routed stream is rejected at the banner and the carrier can see it is
   not an ordinary chisel session. The carrier learning that it is admin, not what, is stated in §4.
   **Decided (2026-12-12): as recommended.**

Raised by the amendment, open:

10. **Is `relay-any` the right explicit grant for wildcard carriers** (§3.1), or should `relay` cover them once
    the operator has set `--allow-any-carrier`? **Recommendation: `relay-any`**, so that a change to the peers
    file alone never opens an admin identity to an unnamed carrier.
11. **The default hop limit.** **Recommendation: 4 carriers, hard maximum 8.**
12. **May each carrier see the whole route** (§12)? **Recommendation: yes**, without layered encryption.

## Decision log

- **2026-12-12, the maintainer:** Q3, keep `carry` and offer wildcard carriers as an option; Q5, names by
  default, fingerprints allowed; Q6, design relays through relays; Q1, Q2, Q4, Q7, Q8 and Q9 as recommended. The
  record stays proposed until the amendment is reviewed.
