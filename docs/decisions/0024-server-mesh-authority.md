# 0024: Servers as the mesh authority, with Raft failover and end-to-end encrypted relays (v0.6)

Status: proposed (bead crs-xq4v, labels design, fleet, security, release v0.6). Design only: the code comes from
the beads of "Implementation order", cut once the maintainer accepts this record. The maintainer's direction
(2026-12-14): the server role becomes the only role that admits nodes to the mesh, routes between VPNs and
manages other nodes' configs; a typical deployment of ten nodes or more runs three servers in a secure
environment and every other chisel as a node; servers hand over on failure through Raft. Three decisions were
taken with that direction and are kept exactly as given here: **reuse a mature Raft library**, **promote only
within the same security profile and location**, and **direct paths first, with end-to-end encrypted relays as
the fallback**.

Builds on [0015](0015-fleet-admin.md) (fleet admin: signed bundles, grants, the fleet CA of §14),
[0017](0017-role-symmetry.md) (every process is a node; a server accepts, introduces and relays),
[0018](0018-direct-paths.md) (direct paths, node-key authentication), [0013](0013-reverse-vpn.md) (offers,
`reach` and the hub), [0020](0020-admin-through-the-held-session.md) (a nested SSH session over a relayed
stream) and [0021](0021-fleet-config-distribution.md) (releases, private views per node, membership by
certificate). Wire names are written `<name>@D`, with the runtime domain of 0005 §4. The threat-model entry is
[§4.21](../security/threat-model.md).

## Context

Until now a chisel deployment has had no centre. 0015 says so on purpose: "there is no central server and no
cluster state", every node decides for itself, and authority lives in the admin's signatures, which each node
checks. 0017 then made every process a node, and gave the reachable one (the server) three jobs: accepting,
introducing and relaying. 0021 made releases scale to tens of thousands of nodes through stores that can
neither read nor forge.

What is missing is somewhere for the fleet's **shared, changing facts** to live while no admin is online:
which nodes are admitted and at which server each one is attached now, which offers exist and who owns them,
which certificates have been revoked since the last release, which release is current. Today those facts live
on one server at a time, or on the admin's laptop. A fleet whose one server fails loses its hub, its
introductions and its relays until a person brings it back.

The maintainer's answer is to make servers the **mesh authority**: a small set of servers, in a secure
environment, that admit nodes, route between VPNs and manage configs, and that survive the loss of one of them
through Raft. This record designs that without giving up what 0015 and 0021 established: **authority comes
from admin signatures that nodes verify themselves**. The danger in "the servers are the authority" is that a
server, or the cluster, becomes a place where authority is *created*: a stolen server would then be a stolen
fleet. The whole record is built to stop that.

## Decision

### 1. Authority and availability are separate

**The key principle: servers order and distribute changes, and never create authority.**

Three kinds of party, each with one job:

| Party | Holds | Does | Never |
|---|---|---|---|
| **The authority** (admins and the fleet CA) | admin signing keys (0015 §2 `signers`, hardware keys welcome); the fleet CA private key, **offline** (a hardware token, `ssh-keygen` per 0021 §13) **or in a cloud KMS or HSM** behind an issuer that is not a chisel server | signs bundles and releases (0015, 0021), membership changes, revocations, role grants and cluster configurations (§2, §5); issues certificates | runs on a chisel server, or hands a server any key that can sign authority |
| **Servers** (the mesh authority, in this record's sense) | their own host key, a short-lived **server-role certificate** from the fleet CA (§2), a **Raft peer key** (§5) | order the authority's signed instructions in a Raft log (§3), store and distribute them, admit nodes that present valid credentials, route and relay, enforce on their own data plane | sign anything a node treats as authority; hold the CA key or an admin signing key; add a voter, a server or an admin on their own |
| **Nodes** | their node key, a membership certificate or a joined grant (0015 §14), their own files and their signed view (0021) | verify every signature, `seq`, release number and KRL themselves (0015 §5, 0021 §4); perform under their own policy (0017 §2) | vote in Raft (§3); take a server's word for anything they can check |

What this means for each of the maintainer's three new server jobs:

- **Admitting nodes.** A server admits a node when the node presents a credential the *authority* issued (a
  membership certificate from the fleet CA, 0015 §14.3 and 0021 §13; or an admin-signed enrolment token,
  0015 §14.3) and it is not revoked. The server checks it and records the admission in the log (§3). It
  never mints a credential. A server cannot admit a node the authority never certified.
- **Routing between VPNs.** The hub of 0013 §6 runs on every server. Its rules (`reach`, deny lists) come
  from the identities and policy files, which are admin-signed content (0015 bundles, 0021 views). What the
  cluster adds is the **route table**, an operational fact (§3): which server the owner of an offer is
  attached to now.
- **Managing configs.** Servers are the 0021 stores and carriers for their fleet: they keep the signed
  releases and bundles in the log and deliver them by push or pull. Nodes check every one as 0015 §5 and
  0021 §4 say. A server can withhold or delay (T-DIST-6), never forge.

**Raft only orders.** An instruction is signed by the authority **before** it reaches the cluster. The cluster
gives it a place in the log, stores it on a majority and hands it out. Every server checks the signature when
it applies an entry, and every node checks it again when it receives the content. 0015 §10 layer 9 still
holds word for word: consensus protects against failed or partitioned replicas, not against a valid but
malicious writer. This record uses Raft for **availability**; the defence against a stolen key stays M-of-N
signing (`approvals`) checked by each node.

### 2. The role is granted, not claimed

**The server role is an attribute of the node's fleet certificate, signed by the fleet CA.** A server's host
certificate (0015 §14.3, principal `<fleet>/<name>`) carries three extensions, which this record names:

| Extension | Value | Meaning |
|---|---|---|
| `mesh-role@D` | `server` | the holder may act as a mesh server: accept members, introduce, relay, store and take part in Raft |
| `mesh-profile@D` | a profile name (§8) | the security profile the holder was provisioned under |
| `mesh-location@D` | a location path (§8) | the failure domain the holder runs in |

They are **extensions**, not critical options, so that OpenSSH and other verifiers that do not know them still
parse the certificate; chisel's verifier **requires** them for the role (a certificate without
`mesh-role@D=server` is an ordinary member, never a server). Existing checks stay as built (T-FLEET-31): the
CA compared exactly, the type `host`, the principal exact, no critical option, a non-zero serial, the window
and the KRL.

- **No self-promotion.** Nothing a server sets locally (a flag, a file, a Raft entry) gives it the role, a
  profile or a location. A server whose certificate lacks the role refuses to start in mesh mode; a server
  whose certificate expires or is revoked loses the role at once: it stops admitting, its nodes fail over
  (§6), and the other servers refuse its Raft messages (§5), so the cluster counts its slot as failed.
- **Lifetime.** A server-role certificate lives **7 days by default and 31 at most** (the existing bound),
  so a stolen one dies on its own. Where the issuer is online (step-ca with a KMS-backed CA, 0021 §13) a
  server renews it with the certificate it holds, and the issuer renews **only the same principal, role,
  profile and location**: a renewal can never widen a role. Where the CA is offline, a person renews it.
- **Standbys.** A **standby** is a pre-provisioned server: it holds a server-role certificate for a profile
  and location, runs as a Raft **learner** (§3) and serves no nodes. It becomes a voter only by a signed
  membership change (phase a) or by the slot policy (§3, phase c).
- **Automatic promotion only to pre-provisioned standbys in an approved profile and location.** The
  authority signs a **slot policy**: the voter slots, each with its profile, its location and the standbys
  that may fill it, by node id. When a voter of a slot fails (§3), the cluster may replace it with a standby
  named for that slot **whose certificate has the slot's profile and location exactly**. That is the only
  membership change the cluster makes without a fresh signature, and it executes an instruction the
  authority already signed. **Moving a slot to another profile or another location needs a new
  human-signed slot policy** (the maintainer's decision); there is no override flag.

**And the other role? (0017).** The role is granted to a *node*, not to a preset: a node started as
`chisel client` with `--accept` (0017 B5) could hold it. The asymmetry that stays has a reason: the mesh
authority must be reachable and must run in an environment its operator trusts with routing and relaying, so
only nodes certified for it hold it. Every other node keeps the full symmetry of 0017 among nodes: direct
paths, offers, mappings, admin.

### 3. What Raft decides, and what it does not

**The library: a mature Raft implementation, never our own consensus.** Recommended: **openraft** (async,
built on tokio like the rest of the tree, joint consensus for membership changes, learners, snapshots;
used in production). The alternative is the Raft crate of a large distributed database (sans-I/O, longer in
production, more glue to write). The first bead (M4) is a spike that confirms the choice against the
deterministic harness below before anything is wired in.

**Testing: a deterministic failure-simulation harness.** A simulated network and clock (a tokio-compatible
simulator such as turmoil, to be confirmed in M4) runs three to five servers through crashes, restarts,
partitions, message loss, reordering and clock skew from a seed, so a failing schedule replays exactly. Each
run checks the safety properties of §4 (no two leaders in a term, no committed entry lost, no node sees an
older serial after a newer) and a linearisability check over the history of admissions and writes. CI runs
a fixed set of seeds; a nightly job runs many more.

**Raft scope: the control plane only.** The replicated state machine holds:

| State | Kind | Written by |
|---|---|---|
| **Membership**: admitted nodes (node id, credential serial and expiry, assigned VPN address) | admission record, checked against authority | the server that admits, after checking the credential |
| **Revocations**: KRL entries, revoked node ids, revoked grants | authority | the admin, signed |
| **Config versions**: the current release header and parts, bundles per node (0015, 0021) | authority | the admin, signed |
| **Cluster configuration**: voters, learners, their Raft peer keys, the slot policy (§2, §5) | authority | the admin, signed |
| **Route table**: which server each node is attached to; which offers are live and who owns them | operational | the server holding the session |
| **Service inventory index** (for crs-bxtq) | operational | the server holding the session |

**Two kinds of entry.** An **authority entry** carries the authority's signature and its own serial; each
server verifies it on apply and refuses an invalid one (it is never applied, and the refusal is logged and
audited). An **operational entry** is written by a server and states a fact about the data plane; it is
checked against the authority state (a route only for an admitted node, an offer only within the owner's
signed grants) and is **never** a grant: nodes treat what they learn from it as a hint, and the performer's
policy still decides every flow (0017 §2).

**The data plane is active on every server.** Sessions, introductions, relaying and the hub run on every
server independently and never wait for a commit. A node is attached to one server at a time; a flow
between nodes attached to different servers crosses a **server-to-server data link**, an ordinary extended
session between the two servers (0017's dialing server), authenticated by their server-role certificates and
carrying only ciphertext (§7). Raft traffic never shares that link (§5).

**Voter placement.** Three voters, **one in each of three failure domains** (locations, §8), so the loss of
any one domain keeps a quorum; five voters across at least three domains for fleets that must survive two
failures. A cluster configuration that puts more voters in one location than a minority is refused when it
is applied, unless the signed configuration says `allow_colocated: true` (a test bed).

**Nodes are never voters.** They are not learners either: the log holds the whole fleet (every member, every
route), and 0021's rule is that a node learns only its neighbours. Learners are standbys only (§2).

### 4. Fencing, rollback and partitions

**Every signed instruction carries a monotonic serial.** Each authority stream has its own serial, inside the
signed bytes: the release number (0021 §4), a bundle's `seq` (0015 §5), a revocation serial, a cluster
configuration serial. A server or node refuses an instruction whose serial is not above the one it applied
(`Stale`), whatever path it came by.

**And the Raft term.** When a server hands an entry to a node, it sends a **commit stamp** with it: the term
and index at which the entry was committed. A node keeps, per stream, the highest stamp it has applied and
refuses an entry with a lower one. So a deposed leader, cut off on the minority side and still holding
sessions, cannot serve a node anything older than what the majority's leader already gave it. The stamp is
authenticated by the session it travels on (the server's host key and role certificate), not signed again:
it orders delivery, it grants nothing. The serial inside the signature stays the authority's order; the
stamp only refuses old deliveries.

**Servers never serve uncommitted state.** A leader answers admission and config reads from committed state
only (a read index, not a lease), so nothing a node receives can later be rolled back by Raft.

**Rollback** is a new signed instruction with a higher serial that restores an older content (0015 §8's
`rollback` is an apply like any other). Nothing moves a serial backwards.

**The minority side of a partition** (a server that cannot reach a quorum):

| It | Because |
|---|---|
| **stops admitting new nodes** and refuses config writes | it cannot commit them; a refusal says `no-quorum`, and the node tries another server (§6) |
| **keeps serving existing sessions** on the last committed policy (**fail-static**) | a partition must not cut the fleet off; this is 0021 §6's "keeps running its last config" |
| **re-admits a node it already knew** (member before the partition, credential valid, not revoked in its state) | a node that fails over to the minority server keeps working; logged as `admit-static` |
| **keeps enforcing revocations**, and **applies a new, correctly signed revocation without a quorum** | a revocation only removes rights, so applying it early is always safe; it is committed through the log once the partition heals, and an admin can deliver it to every server directly |
| **closes a session when its credential expires** | expiry needs no quorum |

The residual is stated in the threat model (T-MESH-6): a revocation committed on the majority side reaches a
minority server only when the admin delivers it there or the partition heals, bounded in any case by the
credential's expiry.

### 5. The Raft peer transport

- **A separate identity.** Each server has a **Raft peer key**, distinct from its host key, its node
  identity and its certificate, used for nothing else. Stealing a node's key gives no voice in Raft, and a
  Raft key opens no chisel session.
- **Mutual TLS 1.3, pinned keys.** Peers connect with TLS 1.3, both directions authenticated by
  self-signed certificates for the Raft peer keys, each **pinned by its SPKI fingerprint in the signed
  cluster configuration** (§3). No CA, no WebPKI, no name check, no trust on first use and no skip option.
  `--require-pq` restricts the groups to the post-quantum hybrids, as B-412.
- **A separate listener**, off unless the server runs in mesh mode, on its own port, meant for the secure
  environment's private network (a host literal, as `--admin-listen`'s rule); never the chisel listener, so a
  Go or ordinary chisel peer cannot reach it, and Raft is never visible on the public port.
- **The role is checked on Raft too.** The first message on a Raft connection is the sender's server-role
  certificate and an SSH signature by its host key over the TLS connection's exporter value (namespace
  `chisel-mesh-raft@D`), so the Raft key is bound to a server that holds the role now. A peer whose
  certificate is missing, expired, revoked, or names another profile or location than the configuration
  lists for its key, is closed; a long-lived connection is re-checked when the certificate ends.
- **Messages only from current peers.** A connection whose key is not a voter or learner of the current
  configuration is closed before any Raft message is read. Every message is size-bounded and rate-limited
  per peer.
- **Membership changes need an admin signature.** Adding or removing a voter or a learner, or changing a
  peer key, is an authority entry signed by the admin (with the `approvals` floor the configuration names,
  2 recommended). The one exception is §2's promotion, which executes the signed slot policy. A Raft-level
  membership change that no signed configuration authorises is refused by every server's state machine, so a
  compromised leader cannot add its own voter.

### 6. Node failover

- **Fleet trust names the servers.** A node's fleet trust (0015 §14.1's anchor, extended) holds the fleet
  CA's public key and a **signed server list**: each server's endpoint URL, its host-key fingerprint, its
  location and whether it is active or a standby. The list comes in the node's signed view (0021), so it
  updates like any other config and a node refuses an unsigned one.
- **No DNS-only trust.** DNS (or an address in the list) only says where to dial. A node accepts a server
  only if its host key is **pinned in the list and** it presents a valid server-role certificate from the
  fleet CA for the fleet. Either alone is not enough: the pin stops a CA-certified server the admin never
  listed, and the certificate stops a listed key whose role was revoked or has expired.
- **Reconnect.** On losing its server a node tries the active servers in the list, its own location first,
  then the others, with exponential backoff and full jitter (from 1 s, capped at 60 s) so a server's failure
  does not bring every node back at once. It stays with the server that answered. Standbys are tried only
  when no active server answers.
- **What the node keeps.** Its view and grants are its own and signed, so a failover changes no policy. The
  new server writes the node's attachment to the route table (§3), and offers and introductions resume
  through it; flows that crossed the old server end, as they do on a lost session today. Direct paths keep
  0018 §8's 60 s grace (or Amendment 1's resilience) and are re-affirmed by the new introducer.
- **Go clients** keep reconnecting to their one `server` URL, as Go does. An operator who wants them to fail
  over puts the servers behind one name or address; they never see the list (§9).

### 7. End-to-end encryption of relayed flows

**Direct first** (0018): two nodes that can reach each other use a direct path. **When they cannot**, their
flows go through a server, **end-to-end encrypted between the two nodes**, so the server forwards only
ciphertext.

**The mechanism: a nested SSH session between the two nodes, over a relayed stream.** It is the shape 0020
designed for admin, applied to data:

1. Node A asks its server for `mesh-relay@D {"Peer": "B"}`. The server checks the pair (below), finds B's
   server in the route table and opens a relay channel to B, across a server-to-server link if B is attached
   elsewhere. Each server splices bytes and nothing else.
2. Over that stream A and B run an SSH key exchange. B is the SSH server and presents its node key; A signs
   in with its node key. The key exchange is curve25519 or, under `--require-pq` on either node, the hybrid,
   so the relayed session has forward secrecy.
3. **Each node checks the other's key against its own files or its signed view**, never against anything
   the server says. The name in the request only selects the entry. As 0018 §4 says for introductions, there
   is **no trust on first use across a relay**: an entry with no pinned or certified key refuses.
4. Flows between A and B are ordinary chisel channels inside the nested session (`vpn-tcp@D`,
   `vpn-udp@D`, mappings), and the performer checks each one under its own policy (0017 §2).

**How the server is kept out.** It holds neither node key, never sees the nested session's keys, cannot
substitute a key (each end checks its own pin), and cannot read, alter, inject or replay inside the session
(SSH's encryption and MAC with sequence numbers). It sees metadata: that A and B are relayed, when, for how
long and how many bytes.

**Datagrams.** The nested session carries flows, not packets, as the stream VPN does (0007, 0019's stream
mode), so nothing runs TCP over TCP. The L3 packet mode (0019) over a relay waits for MASQUE (0009): the two
nodes' QUIC connection, authenticated as 0018 §4, carried by the server's CONNECT-UDP. That is the
end-to-end relayed form 0018 question 8 already chose, so no custom UDP packet relay is added here.

**Hub policy stays enforceable, on metadata.** The server can no longer see each flow's destination, so the
hub's rules move to where they can be checked, and nothing is lost to a compromised server:

1. **Pair admission at the server.** A relay is spliced only if A holds a `reach` rule naming B as owner
   (0013 §6) or a `direct` or `relay` grant for B, and no deny rule for the pair holds. The server logs each
   relay with both identities and fingerprints, its start, end and byte counts.
2. **Flow rules to the performer.** With the relay, the server sends B (over B's own session) the **flow
   rules** for the pair: A's `reach` rules for B's offers and the global deny rules that apply to A, as
   0018 §5 sends with an introduction. B enforces **its own policy narrowed by those rules** for every flow
   inside the nested session. The rules can only narrow: a compromised server that sends wider rules gains
   nothing B's own files refuse.
3. **Reload and revocation.** A reload that removes A's `reach` for B, or adds a deny, makes the server send
   the new rules (B closes the flows they now refuse, by the same decision that admitted them, as 0013 §6
   crs-2hc2) or cut the splice. A revoked node's relays are cut at every server.
4. **Limits.** The server caps relays per identity, per pair and in bytes per second, as for hub flows.
5. **Audit.** Each flow is audited at the performer, as for direct paths (0018 §5).

What is given up, as 0018 §5 gave it up for direct paths: the server can no longer deny or record a
single flow inside an admitted relay except through the rules it sends to the performer. An operator who
needs the server's own per-flow record keeps those pairs on the plain hub (below).

**Where it applies.** In mesh mode, flows between two mesh nodes through a server are **always** end-to-end
encrypted; there is no plaintext hub between mesh nodes. The 0013 hub as built (a server that terminates both
flows) stays for deployments without mesh mode and for peers that cannot hold a nested session (Go clients,
password users), because both ends of such a flow trust the server anyway.

### 8. Security profiles and locations

**Names.** A **profile** is a name for how a server was provisioned and is operated: who may log in to the
host, its hardening baseline, its hosting (for example `cloud-hardened`, `onprem-dmz`). What a profile
*means* is the operator's to document; chisel compares names. A **location** is a failure domain, written as
a path from the broad to the narrow (`eu-west/az1`). Both use the safe name charset of 0015 §15, at most 64
characters, case-sensitive and compared byte for byte; a location has at most four segments.

**Assigned by the authority.** Both exist only in the server-role certificate (§2), so a server cannot set its
own. The fleet model (0021) records which profile and location each server certificate should carry, so a
signer's recompile shows them, and the slot policy (§2) names them per slot.

**Checked in three places.**

- **The cluster**, when it applies a membership change: a promotion only to a standby listed for the slot
  whose certificate's profile and location equal the slot's; the placement rule of §3 on locations.
- **Every server**, when it accepts a Raft peer or a server-to-server link: the peer's certificate must
  carry the role, and its profile and location must be those the signed configuration lists for its key.
- **Nodes**, when they choose a server (their own location first, §6). Nodes never need a profile.

**The cost, stated.** Promotion within the same location means that losing a whole location leaves its voter
slot empty until a person signs a new slot policy (the maintainer's rule). With one voter per location and
three locations, the cluster keeps its quorum meanwhile.

### 9. Go compatibility

- A Go client connects to a mesh server as to any chisel server and sees a **plain server**: no capability,
  no list, no relay. It cannot be a mesh node (it has no node key or certificate) and never takes part.
- A Go server cannot be a mesh server: it holds no role certificate and runs no Raft.
- Raft listens on its own port (§5); the chisel listener's wire is unchanged byte for byte without
  `--extended`, so the four-combo conformance ratchet does not change. Mesh tests live in the extension lane
  (0005 §6), with the deterministic harness of §3 beside them.
- A Go client attached to a server that fails reconnects as Go does (§6).

### 10. Threat model

The threat model gains [§4.21](../security/threat-model.md), with rows in four groups: **server to server
(Raft)**, **admin to cluster**, **the role granted by certificate** and **relay end-to-end encryption**, and
three trust-boundary rows (§2 of the threat model). The assets table gains the Raft peer keys and the
server-role certificates. The central claim to test is the principle of §1: no server, and no majority of
servers, can make a node accept anything the authority did not sign.

### 11. Phasing

The maintainer's four phases, in order; each is usable on its own.

| Phase | What runs | Failover |
|---|---|---|
| **(a)** One active server, a warm standby | the active server keeps the state; the standby copies its committed log (no Raft yet) | a person signs a `promote` instruction (with a fencing serial); nodes move by §6 |
| **(b)** Raft with three voters | §3 to §6 | automatic leader election; voter changes need a signed configuration |
| **(c)** Automatic promotion within profile and location | §2's slot policy | a failed voter is replaced by its slot's standby |
| **(d)** Relay end-to-end encryption | §7 | (independent of a, b and c: needs only 0020's splice and the peers file) |

Phase (d) can be built beside (a) to (c), since it needs no cluster: a single server can already relay
end-to-end.

## Implementation order

Beads to be cut by the orchestrator once this record is accepted (M0 to M12), each through red, green,
refactor and its own pull request. Dependencies run downwards unless marked.

1. **M0: Amend the related records** (documentation only): 0015 §1 constraint 1 and §10 layer 9 point to this
   record (servers order, never sign); 0017 §2 adds the mesh authority's jobs; 0018 question 8 and 0020 point
   to §7; the decisions index statuses.
2. **M1: The server role in the certificate** (§2, §8): parse and require `mesh-role@D`,
   `mesh-profile@D`, `mesh-location@D`; refuse mesh mode without them; the issuer recipe for `ssh-keygen` and
   step-ca, renewal with the same attributes only. Verify only, no Raft.
3. **M2: The signed server list and node failover** (§6): the list in the view, pin and certificate both
   required, backoff with full jitter, own location first. Needs M1.
4. **M3: Phase (a), a warm standby promoted by a signed instruction** (§11): log copy from the active
   server, the `promote` instruction with its fencing serial, node-side refusal of a lower serial. Needs M2.
5. **M4: Raft spike** (§3): the library choice confirmed (openraft recommended), the deterministic harness
   (simulated network and clock, seeded), the storage of log and snapshots. Can run beside M1 to M3.
6. **M5: The control-plane state machine** (§3): authority and operational entries, signature checks on
   apply, membership, revocations, config versions. Needs M4.
7. **M6: The Raft peer transport** (§5): the separate key and listener, pinned mutual TLS, membership
   changes only by signed configuration. Needs M5.
8. **M7: Fencing and partitions** (§4): commit stamps, read index, fail-static, `admit-static`, revocations
   without quorum. Needs M6; the harness checks every property.
9. **M8: Cross-server routing** (§3): the route table, server-to-server data links, the hub across servers.
   Needs M7.
10. **M9: Slot policy and automatic promotion** (§2, §8): phase (c). Needs M7.
11. **M10: Relay end-to-end encryption** (§7): `mesh-relay@D`, the nested session between node keys, pair
    admission, flow rules to the performer, limits and audit. Needs the peers file (crs-0cfq) and 0020's
    splice; independent of M3 to M9 on a single server, and across servers after M8.
12. **M11: The datagram form of the relay** (§7): QUIC between the nodes over the server's CONNECT-UDP.
    Needs 0009's MASQUE work.
13. **M12: Mesh lanes and chaos tests**: the extension-lane combos (Go client on a mesh server sees a plain
    server; failover; relayed flows unreadable at the server), the harness's nightly seeds, operator
    documentation for a three-server deployment.

## Consequences

- **A fleet survives the loss of a server.** With three voters in three locations, any one can fail and the
  fleet keeps admitting, routing and distributing.
- **No new place where authority is made.** The CA key and admin keys stay off servers; a stolen server, or a
  stolen majority, can withhold, delay and see metadata, never forge a release, a membership or a role.
- **Servers see less.** Relayed node-to-node traffic is ciphertext to them, so the hub can no longer police or
  record single flows inside a relay; it polices pairs and ships its rules to the performer.
- **More to run.** Three servers, a Raft port on a private network, an online issuer for certificate
  renewal (or a person every 31 days at most), a deterministic harness in CI.
- **Locations are rigid by design.** A lost location's slot stays empty until a person signs a new slot
  policy.
- **Single-server deployments do not change.** Without mesh mode, nothing here runs.
- **The threat model gains §4.21.**

## Open questions, with a recommendation each

1. **Which Raft library?** openraft or the Raft crate of a large distributed database.
   **Recommendation: openraft**, confirmed by the M4 spike against the harness: tokio-native, joint
   consensus and learners built in. If the spike finds a safety bug it cannot have fixed upstream, the other
   crate is the fallback; never our own.
2. **Which simulator for the harness?** **Recommendation: a tokio-compatible network simulator (turmoil is
   the candidate)**, chosen in M4, with a history checker for linearisability.
3. **May nodes be Raft learners?** The bead allows "learners at most". **Recommendation: no.** The log holds
   the whole fleet, which a node must not learn (0021 §3); standbys are the only learners.
4. **How long do server-role certificates live?** **Recommendation: 7 days by default, 31 at most**, renewed
   online with the same attributes only; a person renews where the CA is offline.
5. **Where does the fleet CA live when the fleet wants online renewal?** **Recommendation: a cloud KMS or HSM
   behind an issuer (step-ca) on a host that is not a chisel server**, in the secure environment, with the
   KMS key never exported; an offline hardware token otherwise. No chisel process ever holds a credential that
   makes the issuer sign a new role, profile or location.
6. **May a minority server re-admit known nodes?** **Recommendation: yes, `admit-static`, and never a new
   node** (§4): a partition must not strand nodes that fail over; the residual is bounded by credential
   expiry.
7. **May a revocation be applied without a quorum?** **Recommendation: yes** (§4): it only removes rights;
   it is committed later.
8. **How many voters?** **Recommendation: three, one per location; five for two failures**; colocated voters
   only with `allow_colocated` in the signed configuration.
9. **Is relay end-to-end encryption mandatory in mesh mode?** **Recommendation: yes** for flows between mesh
   nodes; the plain hub stays for non-mesh deployments, Go clients and password users (§7).
10. **A nested SSH session or QUIC over a relayed stream for the relay?** **Recommendation: the nested SSH
    session first** (it reuses 0020's splice and works over a TCP-only session, which is when relays are
    needed most); the QUIC form over MASQUE for datagrams later (M11), as 0018 question 8 decided.
11. **Does the membership-change approvals floor default to 2?** **Recommendation: yes**, for cluster
    configurations and slot policies: they decide who orders the fleet's instructions, and two people are
    cheap at that rate of change.
