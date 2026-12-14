# 0021: Fleet config distribution at scale, one model, a private view per node (v0.6)

Status: proposed, with the maintainer's first answers of 2026-12-12 (bead crs-rdqf.10, under the fleet epic
crs-rdqf). Six of the nine questions are decided; §12 (where the model is kept), §13 (which certificate
tooling) and §14 (the static store, explained) answer the other three and wait for the maintainer; X.509
membership is decided against (§13). Design only: no code until the maintainer
accepts it and the beads of "Implementation order" are taken. It extends [0015](0015-fleet-admin.md) (fleet
admin) from a handful of nodes to tens of thousands, and changes none of 0015's rules: per-node opt-in, the
node's own ceiling, atomic apply, the confirm window, the audit on the node.

Builds on [0006](0006-client-key-identity.md) (identities and grants), [0015](0015-fleet-admin.md) (bundles,
plan, apply, pull, auto-join), [0017](0017-role-symmetry.md) (every process is a node) and
[0018](0018-direct-paths.md) (introductions). Decision 0020 (remote admin through the session a node already
holds) is proposed beside this one and is named by number only until it merges. The GUI that edits the model is
[0010](0010-gui.md) §8 and §9.

## Context

0015 gives an admin a signed bundle per node, or one bundle with per-node overrides, pushed in N independent
conversations from a fleet file on the admin's machine. That is right for ten nodes. The maintainer asks what
the structure should be for tens of thousands, and put the tension exactly:

> it would be easiest if the entire fleet had the same config that conveys the whole structure and which node
> it exists as... on the other hand, that feels like it would be sharing too much potentially confidential
> structure data by default, so I guess the flip side is like each node having the absolute minimum, but able
> to query for more info depending on the permissions that it's allowed to access... And there's other
> approaches in between.

What breaks first when 0015 is simply run bigger:

1. **Signing.** A bundle per node means a signature per node. With a hardware key that is one touch per node,
   and with two-person approval two. Nobody signs forty thousand times, so the signing key would move
   somewhere it can sign unattended, which undoes 0015 §10.
2. **Knowledge.** The alternative 0015 already has, one bundle with overrides, shows every node every other
   node's id and policy, and is capped at 1 MiB.
3. **Conversations.** One admin machine holding a `plan` and `apply` conversation with every node, each with a
   15-minute `not_after`, does not survive nodes that are offline for a day.
4. **Authoring.** Nobody writes forty thousand node configs. The operator thinks in groups and relations
   ("every edge in Paris links to the Paris hubs"), which is also what the topology editor draws.

Sizes used below, as orders of magnitude: a leaf node's pushable config is 1 to 4 kB; a hub's grows by about
300 bytes per identity it accepts, so a hub with 10 000 spokes holds about 3 MB; a fleet of 50 000 nodes
described whole is 50 to 150 MB.

## Decision

### 1. The options, compared

| | **A. One whole-fleet config** | **B. Per-node minimal configs, compiled from a central model** | **C. Minimal configs plus permissioned queries** | **D. Segmented packs** (per site or group) | **E. Signed, versioned bundles with delta distribution** |
|---|---|---|---|---|---|
| What a node holds | everything | only what it needs to run | less than it needs; asks for the rest | everything about its segment | (a mechanism: applies to A, B and D) |
| **Confidentiality** | none: any one compromised node reveals the whole structure, every name and every policy | best: a node reveals itself and its direct neighbours | best at rest; but the query service sees who asks about whom, and is an oracle to probe | a compromised node reveals its segment; hubs sit in several | unchanged by it |
| **Blast radius of a bad change** | the fleet, at once: every node reloads every change | the nodes whose view changed; the compiler is the shared risk | as B, plus the query service as a single point | a segment | staged by versioning |
| **Size and churn** | 50 to 150 MB to every node on every change; every node reloads when any node changes | kilobytes; a change touches only the nodes it concerns | smallest at rest; chatty at run time | a segment's size to each member; a change touches the segment | only what changed moves |
| **Offline nodes** | fine: the file is self-contained | fine: the view is self-contained | **poor**: a node that cannot reach the service cannot decide | fine | fine, with expiry and replay rules |
| **Signing and verification** | one signature | one per node, unless a manifest makes it one (§4) | signatures on the minimum; answers must be signed too, by an online key | one per segment | what makes one signature cover many |
| **Rollout and rollback** | all or nothing, unless nodes ignore parts | per node, in waves | policy changes take effect when the service changes: no staging at the node | per segment | versions make both exact |
| **Auditability** | simplest: one file, one hash | needs an archive of what each node was told (§8) | hardest: the effective policy depended on live answers | per segment | the version chain is the audit |
| **Fit with 0015** | breaks "nodes stay independent" in spirit: each holds everyone's policy | is 0015's per-node bundle, generated | adds the central server 0015 constraint 1 rules out | is 0015's overrides bundle, bounded | is 0015 §5, extended |

Reading the table:

- **A** is the easiest to reason about and the worst to operate: it shares the most, moves the most and
  reloads the most. Its real virtue is that the *operator* has one artefact with one version. That can be kept
  without giving the artefact to the nodes.
- **C** has the least standing knowledge, but pays for it with an online authority that every node depends on
  and that learns the fleet's traffic pattern. It moves the decision away from the node, against 0017 §2 (the
  performer's policy decides) and 0015's first constraint. Queries are right for one class of fact only (§7).
- **D** is a compromise on knowledge. Segments are valuable, but as the unit of delegation, rollout and
  failure, not as the unit of what a node knows.
- **E** is not an alternative to the others. It is the machinery that makes B affordable.

### 2. Recommendation

**One fleet model, compiled into a private, minimal view per node; released as one signed, versioned release
whose signature covers every node's view without revealing any of them to the others; delivered by push or by
pull through stores that can neither read nor forge; staged by segment; with queries only for facts that are
ephemeral and never trusted.** In the terms of §1: B for what a node knows, E for how it is signed and moved,
D for how it is delegated and rolled out, a narrow slice of C for addresses, and A only as an explicit choice
for a small group that wants it.

The operator keeps what made the whole-fleet config attractive: one model, one version number, one signature,
one diff, one thing to roll back. Each node gets what made the minimal config attractive: its own slice and
nothing else, by default.

| Property | How |
|---|---|
| least knowledge by default | the compiler's neighbour rule (§3) |
| one signature for the fleet | a release header over a Merkle root (§4) |
| a node learns nothing from the signature | salted leaves and a short inclusion proof (§4) |
| no trusted distribution point | signed, and sealed to the node (§5) |
| offline nodes | self-contained views, pull, release expiry, monotonic release numbers (§5, §6) |
| staged rollout that a store cannot rush | the wave is inside the signed leaf (§6) |
| small blast radius | waves, segments, node ceilings, a changed-node guard (§6) |
| auditable | a release archive and each node's own audit (§8) |

### 3. The fleet model and its compiler

**The model** is the admin's source of truth: a directory of text files in the fleet workspace on the admin's
machine (0010 §12), meant to live in version control. It replaces 0015 §3's fleet file by containing it. It
holds:

- **nodes**: id (host-key fingerprint), name, group path (`emea/paris/edge`), labels, how to reach it (`url`,
  `via`, `relay`), its sealing key (§5), and facts it reported (version, capabilities, known ceilings);
- **groups**: a tree; a group carries policy its members inherit and names its signers and approvals;
- **networks**: pools, offers and translated offers, with owners;
- **relations between selectors**: who links to whom, who may reach which network, who may open a direct path
  to whom, who administers whom. A selector is a group path, a label expression or a single node;
- **overrides** on one node, kept visibly apart;
- **rollout defaults**: the waves (§6).

The model holds no secret and no private key (0015 §6 is unchanged: keys stay on their nodes). Why files,
against a database, an indexing service and an event log, is §12.

**The compiler** is a pure function: `compile(model) → { node id → view }`, where a view is exactly the
pushable config of 0015 §6 for that node. It is deterministic to the byte (canonical JSON, 0015 question 7), so
two people compiling the same model get the same views and the same root, and a co-signer can verify what they
sign by recompiling (§4). It runs on the admin's machine; nodes never see the model.

**The neighbour rule** is what makes views minimal, and it is a rule about the compiler's output that tests
check directly:

> A node's view names another node (its name, key, address or group) only if a relation in the model connects
> the two, and names a network only if the node offers it, routes it or is granted reach to it.

So a leaf's view holds its own settings and the hubs it dials. A hub's view holds the identities it accepts,
because it cannot authorise them otherwise. A node does not learn the group tree, the labels of others, how
many nodes exist, or any relation it is not part of. "Which node it exists as" is the view's `target`.

Two properties are tested on generated models: **non-interference** (changing a node changes only the views of
that node and its neighbours) and **no stranger** (no view contains an id, name, key, address or CIDR that the
neighbour rule does not justify).

**Sharing more is a choice in the model, never a default.** A group may set `share: "members"`, and its nodes
then receive the group's member list, for a team that wants every node to see its peers. That is 0015 §5's
overrides bundle, bounded to one group, and the GUI shows it as widened disclosure in the risk panel.

**Large hubs.** The neighbour rule still gives a hub one entry per spoke, megabytes at ten thousand spokes,
rewritten whenever a spoke is added. Two measures, in order:

1. the node's local limits gain `max_bundle_bytes` (default 1 MiB as today; a hub's operator raises it), and
   releases are fetched as blobs rather than as one admin frame (§5);
2. later, **membership by certificate** (§9, with 0015 question 3's v2): a hub's view says "accept the
   principals of `emea/paris/edge` signed by the fleet CA, with this policy" instead of listing them, so its
   view is as large as its groups, not its spokes, and does not change when a spoke joins.

### 4. Releases: one signature over every view

A **release** is one version of the whole fleet's desired state. It has a header that is signed, and one leaf
per node that is not individually signed.

```json
{ "format": 2, "kind": "release",
  "fleet": "home", "release": 128,
  "model": "sha256:…",              // hash of the model this was compiled from
  "root": "sha256:…",               // Merkle root over the leaves
  "issued": "2026-12-12T10:00:00Z",
  "not_after": "2026-12-19T10:00:00Z",
  "signatures": [ { "key": "SHA256:…", "sig": "…" } ] }
```

- **The signature** is an SSH signature over the canonical JSON of the header without `signatures`, in a new
  namespace `chisel-fleet-release@D`, so it cannot be replayed as a 0015 bundle or anything else. It is made
  once per signer, whatever the fleet's size: one touch of a hardware key, two with two-person approval.
- **A leaf** binds a node to its view and its place in the rollout:
  `leaf = SHA-256(0x00 ‖ salt ‖ SHA-256(canonical view) ‖ canonical rollout)`, where the view is the 0015 §5
  bundle body (`format`, `fleet`, `target`, `config`) and `rollout` is `{"wave": n, "not_before": "…"}` (§6).
  Inner nodes are `SHA-256(0x01 ‖ left ‖ right)`; leaves are ordered by node id.
- **The salt** is 256 random bits per node, kept in the admin's archive and sent only to that node. Without
  it, a node could confirm a guess about another node's view by hashing the guess against the sibling hashes
  in its own proof.
- **What a node receives:** the header, its view, its salt, its rollout entry and its **inclusion proof** (the
  sibling hashes from its leaf to the root: 16 hashes, 512 bytes, for 50 000 nodes). It receives no other
  leaf. It learns the fleet's size to within a factor of two from the proof's length, which is accepted.
- **What a node checks**, before any step of 0015 §8:
  1. the header's signatures: each signer must be in **its own grant's** `signers`, and the count of distinct
     valid signers must meet its `approvals` and its local floor, exactly as for a bundle (0015 §5);
  2. `fleet`, and `release` greater than the last release it accepted (lower is `Stale`; equal is a no-op
     while the node still runs that release's view, and its whole part applies again when it does not);
  3. `issued` no later than its own clock plus a skew of five minutes (`NotYet`); `not_after` after its own
     clock, and no later than `issued` plus its local `max_release_days`, nor than its own clock plus the
     same, so a release issued far ahead is not replayable for longer than that;
  4. the proof: its leaf, computed from what it was handed, hashes up to `root`;
  5. the view's `target` is its own id;
  6. its rollout entry's `not_before` has passed (`NotYet`).

  Then 0015 §8 runs unchanged from "authorise the diff": scopes, the strict loader, ceilings on the merged
  result, the atomic swap, the confirm window, the audit.
- **Release numbers replace `prev` for releases.** 0015's `prev` detects that a node moved since a plan, which
  matters when two admins push single bundles. A release is the fleet's whole desired state with one global
  order, and a node that was offline may jump from release 120 to 128, so a release carries no `prev`: any
  higher release replaces any lower one. A single bundle (format 1) keeps `seq` and `prev` as they are.
- **Both forms stay.** A format-1 bundle signed for one node remains the tool for a small fleet and for a
  one-off change. A node's limits may say `accept: ["release"]` to refuse single bundles once it is managed by
  releases, so that one stolen key cannot quietly change one node outside the release history.
- **Unchanged nodes.** A node whose view did not change keeps its salt and its leaf from the previous release.
  It is told only the new header and its proof, records that it is current under release 128, and applies
  nothing: no reload, no session closed.
- **Segments sign their own.** A group names its signers in the model, and its nodes carry those keys in their
  local grants. A release changes only leaves whose nodes will accept its signers; the release tool refuses to
  build one that changes a node none of the present signers can sign for. A site operator can therefore ship a
  site's change alone, and cannot change another site's nodes, because those nodes do not list the key.
- **Co-signing without trust in the proposer.** A co-signer receives the model revision and the header, runs
  the compiler, and signs only if their root equals the header's. The diff they review is from their own
  compile. Nobody signs a root they did not compute.

### 5. Delivery: push, pull, stores and mirrors

A release reaches a node in one of two ways, and the node treats both the same.

**Push** is 0015's `apply`, carrying the release form: the admin's tool opens `admin@D` to the node over any of
the three routes (0017 §3.7; through a carrier by decision 0020) and sends the node its part. It is used for
the canary wave, for small fleets, and wherever the admin wants the node's `plan` first.

**Pull** is 0015 §11's node-side pull, given its mechanism. The admin publishes a release to a **store**, and
nodes fetch their part:

- **A store** is any accepting node started with `--fleet-store <dir>` (off by default). It holds, per release,
  the header and one opaque blob per node. It serves one request on an authenticated session,
  `fleet-fetch@D`: `{"fleet","have":{"release":127,"leaf":"sha256:…"},"state":{…}}`, answered with "current",
  with the newer header and proof alone (unchanged view), or with the node's blob. The session's key says
  which node is asking; a store hands a node only its own blob.
- **A mirror** is an accepting node with `--fleet-mirror` and an upstream store. It serves the same request to
  the nodes whose sessions it **already holds**, so a spoke behind NAT fetches through its hub with no new
  connection and no listener. It is the pull-side counterpart of decision 0020's relay: a carrier that helps
  and is not trusted.
- **Stores and mirrors are not trusted, by construction.** Every part is covered by the header's signatures,
  so they cannot forge or alter. Every blob is **sealed to its node**, so they cannot read: the node generates
  an X25519 sealing key pair locally, reports the public half in `describe` and at join (signed by its node
  key, pinned in the model), and the release tool encrypts the node's part to it (HPKE, RFC 9180, base mode).
  The private half never leaves the node, like every key (0015 §6). What a store can do is **withhold, delay
  or serve an old release**; §6 bounds that.
- **A plain directory works too.** Because parts are signed and sealed, a store's directory can be copied to
  any static file server and fetched over HTTPS; such a store takes no status reports. §14 explains this
  **static store** in full.
- **Status reports.** A fetch carries the node's state: the release and leaf it runs, its generation, whether
  it is drifted, and the result of its last apply. The store keeps the latest per node, and the admin reads
  them in bulk. This is how the map shows a release's progress and drift for 50 000 nodes without 50 000
  `describe` calls. A mirror sees these reports: they are metadata (a release number, hashes, a state) and no
  config.
- **Load.** Nodes fetch on their `pull` interval with jitter, and on a hint from the carrier when a release is
  published. A full release of 50 000 changed nodes at 3 kB is 150 MB in total across the fleet; a typical
  release changes a few dozen nodes and tells the rest a kilobyte each.
- **No byte-level deltas.** Views are small, and the node already computes its own diff and swaps only what
  changed (0015 §8). A binary patch format would add a parser on every node to save kilobytes. The delta is at
  the fleet level: only changed views move. Blobs may be compressed in transit; the signed bytes stay the
  canonical JSON.

**Role symmetry (0017).** A store or mirror is "an accepting node", of either preset. A fetch rides the
generic dial path or a session the node already holds; there is no second transport. A node of either preset
can be a target, a store, a mirror or the admin's workstation.

### 6. Rollout, halt and rollback

- **Waves are in the signed leaf.** The model's rollout rule ("wave 1: one canary per site; wave 2: hubs; wave
  3: the rest, twelve hours later") compiles to each node's `rollout` entry. A node applies a release only when
  its `not_before` has passed, so a store or mirror, or whoever stole one, **cannot rush a release past its
  canaries**. A node knows its own wave and nothing about the others.
- **Gates.** The admin's tool watches status reports and, when a wave fails its gate (nodes refused, rolled
  back, or did not report within the soak time), publishes a **halt**.
- **A halt** is a small signed statement, `{"kind":"halt","fleet","release":128,"action":"stop"|"revert"}`, in
  the release namespace, served by stores ahead of everything else. `stop`: nodes that have not applied the
  release never do. `revert`: nodes that applied it also return to the generation they held before it, as an
  audited rollback (0015 §8). Stopping is the safe direction, so one valid signer is enough for either
  (decided).
- **The confirm window, for a pulled release.** After the swap, the node must complete a `fleet-fetch` through
  its new config within `confirm_secs`; if it cannot, it rolls back by itself. This is 0015 §8's rule (a
  release that cuts the node off cannot be confirmed) with the store standing in for the admin's session.
- **Rollback of a release** is a new release compiled from the earlier model revision, with a new number, and
  normally a short first wave. Nothing is un-signed and the history has no gaps (0015 §8).
- **Offline nodes.** A node that returns fetches the newest release and skips those between. A release it
  could not have fetched before `not_after` is simply not applied; `not_after` is set per release, bounded on
  each node by its local `max_release_days` (default 7). The admin sees such nodes as *pending* with a date.
- **Withholding.** A store that serves nothing new looks, to the node, like no change. The node therefore
  records when it last saw a valid header, and after its local `stale_after` (default: twice the pull interval
  plus a day) reports itself **stale** in its log, in `describe` and in `watch`, and tries its other endpoints.
  It keeps running its last config (decided).
- **Blast radius.** Beside waves: every node still enforces its own ceilings, so a compiler bug cannot grant
  past them; the release tool refuses to sign when the number of changed nodes exceeds what the operator
  confirmed (`--max-changed`, shown in the GUI's risk panel); and segments keep a site's mistake in the site.
- **Long absence.** A node offline for longer than its admin grant's `not_after` refuses the release when it
  returns, as 0015 §2 requires, and must be renewed locally or enrolled again. At fleet scale this is the
  strongest argument for the certificates of 0015 question 3 (§9, D7).

### 7. Queries: hints, never policy

The "minimal config plus queries" idea is kept for one class of fact, and the rule is the same for every
present and future query:

1. **Only about a peer the asker's own signed view already names.** A query cannot widen what a node knows
   about the structure; it can refresh a fact about a known neighbour.
2. **Only ephemeral facts:** a current address, candidate paths, liveness. Never a key, a grant or a policy.
3. **The answer is a hint.** The asker checks it against its own view (the peer's key comes from the view,
   never from the answer), so a lying answerer can waste time and cannot redirect trust.
4. **The answerer decides by its own grants,** rate-limits and audits the question, and may refuse.
5. **The node works without it.** No answer means the relayed path, not a failure.

0018's introduction (candidates for a direct path, from the introducer both nodes hold a session with) is the
existing instance and already obeys all five. No general directory service is added.

### 8. Audit and proof

- **On each node**, 0015 §9's audit gains the release number, the root, its leaf hash, the signers, and how it
  arrived (`push`, `pull`, a mirror's name). The node's `config.hash` is its view's hash.
- **On the admin side**, the workspace keeps a **release archive**: the header and signatures, the model
  revision, and for every node its leaf hash, salt, rollout entry and whether its view changed. With the
  model in version control, "what was node X told in release 128, who signed it, and from which model" is
  answered from the archive alone, and can be proved to a third party by showing X's view, salt and proof
  against the signed root, without showing any other node.
- **Drift** is a node's reported view hash differing from its leaf in the release it reports. It comes from
  status reports (§5), so it is known fleet-wide at the pull interval.

### 9. What this changes in 0015, and what it leaves alone

Additions to 0015, to be folded in as amendments when this record is accepted:

| 0015 | Change |
|---|---|
| §3 fleet file | contained in the fleet model (§3 here); a fleet file alone remains a valid, small model |
| §4 limits | a release part may exceed 1 MiB up to the node's local `max_bundle_bytes`; fetched as a blob |
| §5 bundles | a second form, the release (format 2), beside the per-node bundle and the overrides bundle |
| §7 limits file | `accept`, `max_release_days`, `max_bundle_bytes`, `stale_after` |
| §9 audit | release, root, leaf, arrival route |
| §11 pull, waves | the `fleet-fetch@D` request, stores and mirrors; waves signed into the leaf; halts |
| §12 `Fleet` API | `compile`, `release`, `publish`, `status`, beside `plan` and `push` |
| §15 names | `--fleet-store <dir>`, `--fleet-mirror`, `fleet-fetch@D`, `chisel-fleet-release@D`, `chisel admin release` |

Unchanged: the two opt-ins, grants and their expiry, scopes, what is pushable and what is local, ceilings, the
strict loader, the generation store, the confirm window, `freeze` and `revoke`, `local-approval` (a release is
held as pending exactly like a bundle), the audit's place on the node, and that no node ever receives a
secret.

**Membership by certificate (later).** Lists are the first version's way to say who a hub accepts. For large
groups the model can instead state a rule over certificate principals (`<fleet>/<group path>/<name>`, signed
by the fleet CA of 0015 §14.3), which makes hub views small and stable and lets a returning node renew itself.
It inherits the fleet CA's risk (T-FLEET-12), so it stays optional and is designed with crs-rdqf.8. The
maintainer has said yes to it, with existing certificate tooling rather than a CA of our own: §13.

### 10. From the GUI's topology to what a node receives

```text
 topology editor (0010 §8)          admin's machine                         nodes
 ───────────────────────   ─────────────────────────────────────   ──────────────────────────
 drag, group, grant   ──▸  model (text, versioned)
                           │ compile (pure, deterministic)
                           ▼
                           views, one per node ──▸ local checks, predicted diffs, risk (0010 §9)
                           │ leaves + salts ─▸ Merkle root
                           ▼
                           release header ──▸ sign once (co-signers recompile)
                           │ seal each part to its node
                           ▼
                           push (canaries) / publish to store ──▸ mirrors ──▸ node: verify header,
                                                                              proof, wave; plan; apply;
                           status reports  ◂───────────────────────────────── confirm; audit; report
                           ▼
                           map: rollout rings, drift, pending, refused
```

Every arrow on the admin's side is a function of the model, so the GUI can show the consequences of an edit
before anything is signed. Every check on the node's side is the node's own, so nothing the GUI shows is taken
on trust by a node.

### 11. Test plan

| Area | Tests |
|---|---|
| Compiler | byte-stable output (golden fixtures in `fixtures/`); non-interference and no-stranger as property tests on generated models; a selector covering zero nodes is an error; `share: "members"` widens exactly one group |
| Release | header canonical form and signature (interop with `ssh-keygen -Y verify`, a namespace mismatch refused); leaf and root against fixtures; a proof for the wrong leaf, a view under another node's proof, a wrong salt: each refused |
| Node checks | a lower release is `Stale`, an equal one a no-op; an expired release, one beyond `max_release_days`, a signer not in the node's grant, too few signers: each refused with its code; an unchanged node applies nothing |
| Both forms | a node with `accept: ["release"]` refuses a format-1 bundle; without it, both work and are audited apart |
| Store and mirror | a store serves a node only its own blob; a tampered blob fails; an old release from a hostile store is `Stale`; a mirror serves over a held session with no new connection; a node without `pull` never fetches |
| Sealing | a blob opens only with the node's sealing key; a store's directory contains no plaintext view (a scan test) |
| Rollout | a node does not apply before `not_before` even when handed the release; a `stop` prevents apply; a `revert` restores the earlier generation and is audited; a pulled release that cuts the node off rolls back |
| Stale | a node that sees no valid header for `stale_after` reports stale and keeps its config |
| Scale | compile, release and proof generation for a generated 50 000-node model within a stated time and memory budget; a store serving 50 000 fetches with jitter |
| Go parity | none of this is offered outside `--extended` with the admin capability; conformance rows for rust-rust only |

### 12. Where the model is kept: the alternatives, weighed

§3 says the model is text files that can live in version control. The maintainer asked for the trade-off
against the alternatives, now that a multi-tenant control plane is on the table ([0010](0010-gui.md) §15).

**First, what must be true whatever the storage is.** A co-signer signs only a root they recomputed from a
model revision (§4). So a **model revision must be a canonical, content-addressed snapshot that any client can
fetch and compile**, and the header's `model` hash must mean the same bytes to everyone. That fixes an
interchange form: a tree of text files with one canonical serialisation, hashed with SHA-256 over that
serialisation (not a version-control system's own commit id, so the form is tied to no tool). Every option
below must be able to produce and accept that tree. The question is only which of them is the **source of
truth** between releases.

| | **A. Text files in version control** | **B. A database in the control plane** | **C. Files, plus a service that indexes them** | **D. An event log** |
|---|---|---|---|---|
| Source of truth | a directory; history in the version-control system | rows | the same files as A, in a repository the service hosts per fleet; the index is derived and disposable | an append-only list of edits; the current model is their sum |
| **Tenants** | a repository per fleet; isolation is the host's | row-level, in one schema; one missed filter leaks across tenants | a repository per fleet per tenant; isolation by construction, plus the index's | a log per fleet per tenant |
| **Scale** (50 000 nodes) | about 50 000 small files, tens of MB: fine to store, slow to scan on every query | fine | fine: files to store, an index to query | fine; needs snapshots so a reader does not replay everything |
| **Concurrent editors** | branches and merges; line-level conflicts that a one-field-per-line format keeps rare; no live co-editing | transactions; the easiest | drafts are branches; the service merges, and shows a conflict as a field to choose | ordered appends; needs a merge rule for every kind of edit |
| **Review** | the best there is: a diff of text, in tools people already use | must be built: change sets, diffs, approvals | the same diff as A, shown in the GUI and available to any outside tool | must be built on top |
| **Audit** | history, with authors; signed commits if wanted | an audit table that must be made tamper-evident | history, as A | the log is the audit, natively |
| **What a co-signer compiles** | a commit's tree, directly | an export that must be proved equal to the rows | a commit's tree, directly | a snapshot at a log position |
| **The GUI's needs** (viewport queries, search, aggregates) | an in-memory index built by the app core at start; good to tens of thousands of nodes | native | the service's index, same code as the app core's | a projection, which is an index by another name |
| **Works with no service** | yes | no | yes: the files are still files | no |
| **Hand edits, scripts, generation from another system** | natural | through an API only | natural: push to the repository | through an API only |
| **Cost to build** | least | the schema, versioning, review, export | A, plus hosting repositories and the merge view | the most: event schemas for ever, snapshots, projections |

How the criteria move the answer:

- **One person, or a team used to reviewing text:** A is complete. Nothing else is needed.
- **More editors at once, and people who never touch a repository:** A's merges become the problem, and B's
  transactions look attractive. C keeps A's files and puts the merge behind the GUI, as drafts.
- **Tenants:** B concentrates every tenant in one schema, where isolation is a filter that must never be
  forgotten. A repository per fleet separates them physically.
- **Scale:** storage is easy for all four. Querying is what needs an index, and every option ends up with one;
  the difference is whether the index or the files are authoritative.
- **Review and audit:** A and C get them from tools that exist. B and D must build them, and what they build
  must then be trusted as much as the signature it leads to.
- **The event log** is the most faithful record of how a model came to be, and the most machinery. A
  version-control history is already a log of changes at the size people review. Live co-editing (two
  operators in one draft) is the one thing a log does better, and a draft can have it without the model's
  storage being a log: presence and unsaved edits are ephemeral state in the service.

**Recommendation: keep text files as the model, and make C the path as a fleet and its team grow.**

- **The files are the source of truth, everywhere.** On one machine: a directory, under version control if
  the operator wants history, indexed in memory by the app core. In a control plane: a repository per fleet
  per tenant, with the same index run as a service, drafts as branches, and a release pinned to a revision.
  Moving from one to the other is pushing a repository.
- **A database holds what is derived or observed, never the model:** the index, status reports, rollout
  state, tenancy, memberships, the workflow of approvals. All of it can be rebuilt or is not part of what
  nodes are told.
- **Not a database as the source of truth**, because it would make review, history, export and the co-signer's
  recompile into things we build and must then trust. **Not an event log**, because it is the largest build
  for a benefit (live co-editing) that drafts can provide on their own.
- **What this asks of D1:** a layout that merges well (one object per file, one field per line, sorted keys),
  the canonical tree hash, and the index as a library both the app core and a service can use.

The risk in this choice is merge friction when many people edit the same objects. It is bounded by editing
relations between groups rather than nodes (§3), and it is visible early: if drafts conflict often in
practice, the answer is a better merge view, and the files stay.

### 13. Membership by certificate: use an existing certificate authority, do not build one

The maintainer agreed that large hubs should accept members by certificate (§9, D7), and asked that we reuse
mature tooling rather than write a CA. What we need from it:

| Need | Why |
|---|---|
| **short-lived certificates** (hours to days) | expiry is the main revocation; a stolen certificate dies on its own (0015 §10) |
| **the node's own key as the subject** | a node already has one key, its SSH host key, which is its id; a second identity would be a second thing to pin |
| **offline issuance** | a fleet in an isolated network, or an admin who keeps the CA key on a hardware token, must be able to issue with no service running |
| **renewal without a person**, at scale | tens of thousands of nodes cannot each wait for an operator |
| **revocation** | for the window before expiry |
| **principals we choose** | `<fleet>/<group path>/<name>`, which hub policy matches on (0015 §14.3) |

The certificate **format is already decided by 0015 §14.3: the OpenSSH certificate.** It certifies exactly the
key a node already signs in with, the SSH library the project vendors already parses and validates it, and it
has a validity window, principals and a key id. An X.509 certificate would bring a second key use, name
constraints and a second validation path, for a property (the identity of a public name) we do not need.

| | **OpenSSH's own tool** (`ssh-keygen -s`) | **A general-purpose online CA with SSH support** (step-ca and its `step` CLI) | **An X.509 toolkit and API server** (cfssl) | **ACME issuance** (RFC 8555) |
|---|---|---|---|---|
| Issues OpenSSH certificates | yes | yes, and X.509 | **no**, X.509 only | **no**, X.509 only |
| Short-lived | yes, by option | yes, by default | yes, by profile | yes |
| Node key as subject | yes: it signs any public key | yes | yes, from a signing request | yes, from a signing request |
| Offline issuance | **yes**: it is a command; CA key in a file, a hardware token or PKCS#11 | yes: the CLI signs offline with the same CA; the service is optional | yes | **no**: it is an online protocol |
| Unattended renewal | no: scripts | **yes**: a node renews with the certificate it holds, before it expires | by an API call with a shared secret | yes, but by proving control of a DNS name or address, which is not what a fleet member is |
| Revocation | key revocation lists | passive (expiry) by default, with active revocation available | CRL and OCSP | by the CA |
| Runs as | nothing | one service, by the fleet's operator | one service | a CA service and a reachable challenge path |
| Maturity | part of every OpenSSH install | widely deployed, actively developed, permissive licence | long-standing, slower-moving | the standard for public web certificates |

- **cfssl does not fit:** no SSH certificates.
- **ACME does not fit membership:** it proves control of a name over a network path, needs the CA online and
  reachable, and issues X.509. It remains the right tool for what it is already used for, a server's public
  TLS certificate, and would be for a control plane's.
- **The first two fit, at different sizes, and issue the same certificates.**

**cert-manager, the Kubernetes certificate controller** (the maintainer's suggestion). It is a different kind
of thing from the four above: not a certificate authority but an **automation layer in front of one**. It runs
inside a Kubernetes cluster, watches requests for certificates, asks a configured issuer to sign them, stores
the result as a cluster secret, and renews it before it expires.

| Question | Answer |
|---|---|
| **Its issuer model** | An *issuer* is a pluggable back end. Built in: **ACME** (a public or private ACME CA), **CA** (it signs with a CA key held in a cluster secret), **Vault** (a secrets manager's certificate engine), a commercial certificate platform, and self-signed. **External issuers** are separate controllers that plug in the same way; one exists for step-ca (step-issuer), and others for cloud providers' private CAs. |
| **Can it issue or drive OpenSSH certificates?** | **No, as far as we know** (unverified: we know of no built-in or external issuer that returns one). Its request and certificate resources are X.509 by definition: a request carries an X.509 signing request and gets an X.509 certificate back. Its Vault issuer uses Vault's X.509 engine, not Vault's separate SSH-signing engine. |
| **The node's own key as subject** | By default it generates the private key itself and keeps it in a cluster secret, which is the opposite of a key that never leaves its node. A lower-level request resource accepts a signing request made elsewhere, so a node's own key can be the subject of an X.509 certificate, if the node can reach the cluster's API. Ed25519 keys are supported (unverified for every issuer). |
| **Short-lived, renewed without a person** | Yes: this is what it is best at. A certificate has a duration and a renew-before time, and it reissues on schedule. |
| **Offline issuance** | No. It is a controller in a running cluster talking to an issuer. |
| **Revocation** | It does not manage revocation itself (unverified in detail): no revocation list or status service of its own. Like step-ca's default, it relies on short lifetimes; anything more is the issuer's. |
| **Where it runs** | Only where there is a Kubernetes cluster. A node that is a pod gets its certificate as a mounted secret. A bare host, a laptop or a phone is not in a cluster and would need credentials for a cluster's API to ask for anything, which is a larger thing to hand out than an enrolment token. |

What that means for membership. Because cert-manager issues X.509 only, using it for membership would mean one
of two things:

- **X.509 membership instead of OpenSSH certificates.** Chisel can already bind an identity to a verified TLS
  client certificate ([0006](0006-client-key-identity.md) §11), so a hub rule over an X.509 name is
  conceivable. But it certifies a TLS key, not the node key that is the node's id, so a node has two
  identities to keep in step; it is checked at the TLS layer, which a TLS-terminating proxy in front of a hub
  removes (0006 §10), while an SSH certificate is checked end to end inside the session; and it would be a
  second membership path to build, test and explain, for the fleets least likely to run a cluster (laptops,
  phones, branch boxes).
- **cert-manager in front, step-ca underneath.** With step-issuer, cert-manager's X.509 certificates come from
  the same step-ca that issues the fleet's SSH certificates directly. cert-manager then does what it is good
  at (the TLS certificates of chisel servers, stores and a control plane running in a cluster, and the client
  certificates of 0006 §11 for in-cluster nodes), one CA is the root of both, and membership stays one
  mechanism for every kind of node.

The second is the better fit, and it is additive: nothing in chisel changes for it.

| Fleet runs on | TLS certificates (servers, stores, a control plane) | Membership certificates (node keys) |
|---|---|---|
| **Kubernetes** | cert-manager, with step-issuer or its own CA or ACME issuer | step-ca, reached inside the cluster; the node's key and its SSH certificate stay in the pod |
| **bare hosts** | ACME, as chisel already supports, or files | step-ca over a chisel mapping, or `ssh-keygen` |
| **laptops and phones** | none needed: they dial | step-ca over the link they already hold; first issue by enrolment token |
| **an isolated network** | files | `ssh-keygen`, or step-ca's CLI offline |

**Issuing SSH certificates automatically in a cluster** (the maintainer's follow-up: is there an equivalent of
cert-manager for SSH certificates?). There is no single controller that plays that part, but two existing tools
cover it with the usual pod patterns, and neither needs anything from chisel:

- **step-ca's SSH provisioners, with an init container and a sidecar.** An init container creates the node key
  in the pod's volume, or finds it there, and asks step-ca for the first host certificate, proving what it is
  with a one-time token or the pod's own service-account identity. A sidecar then renews the certificate before
  it expires, using the certificate it holds. This is the same step-ca as recommended below, so a cluster and
  the hosts outside it share one issuer and one recipe.
- **A secrets manager's SSH signing engine, with its agent injector.** HashiCorp Vault's SSH secrets engine
  signs a public key into an OpenSSH certificate under a role that fixes the principals and the lifetime. Its
  agent injector adds an agent to the pod, which signs in with the pod's service-account identity and can
  request the certificate and request it again before expiry. This suits an organisation that already runs
  Vault; the certificate is the same format, so a node verifies it the same way.

In both, the private key is made in the pod and never leaves it; only the public key travels. Chisel reads the
certificate file and reloads it when it changes, like every other file it holds. **A small chisel-side helper
is a possible later slice:** an init container image, or a controller that watches for chisel pods and keeps
their membership certificates fresh from whichever issuer the fleet uses. It is not needed for D7 and is not
proposed now; the two patterns above are documented as recipes first, and the helper is built only if they
prove awkward in use.

**Recommendation.**

1. **Verification is ours and small; issuance is never ours.** A node verifies an OpenSSH certificate against
   the fleet CA's public key with the SSH library already in the tree: signature, validity window, principal,
   certificate type. Chisel contains no code that holds a CA key or signs a certificate.
2. **Issuance at small scale and offline: `ssh-keygen`.** A documented recipe, with the CA key on a hardware
   token. This is the floor: it needs nothing installed beyond OpenSSH and works in an isolated network.
3. **Issuance at fleet scale: step-ca,** run by the fleet's operator, as the supported online issuer. First
   certificates are issued against an enrolment token (0015 §14.3); after that a node renews by itself with
   the certificate it holds, over a chisel mapping to the CA, so the CA needs no public listener. The same
   CLI issues offline from the same CA when the service is down.
4. **Revocation: expiry first, then a short list carried in the release.** Certificates live for days, so the
   list of revoked-and-not-yet-expired certificates is short. The model names them (by key id), and the
   compiler puts the list in the views of the hubs that accept that group, so revocation is signed, staged and
   audited like every other change and needs no revocation-list parser or online check on the node. Importing
   a key revocation list can be added if someone needs it.
5. **The CA stays apart from release signing** (0015 §14.6): a CA key gives membership in a group, clamped by
   the hub's policy for that group, and never a signature on a release.
6. **cert-manager where the fleet runs on Kubernetes, with step-ca underneath.** It manages the X.509
   certificates of whatever chisel runs in the cluster, through step-issuer, so the cluster and the fleet
   share one CA. It is documented as a deployment recipe, not a dependency, and it is not the membership
   path: membership is an OpenSSH certificate for the node's own key on every platform, and in a cluster it
   is issued by the patterns above. X.509 membership is not built: the maintainer decided against it on
   2026-12-12, until someone asks.

To be confirmed by a spike before D7 is built: that step-ca's SSH templates issue host certificates with our
principal form and an ed25519 node key as subject, and that its renewal flow works through a chisel mapping.
If either fails, item 2 still stands and renewal is scripted around `ssh-keygen`.

**Not verified.** This section is written from what we know of these tools, not from running them. Unverified,
and to be checked in the same spike: step-ca's principal form, key type and renewal path as above; that no
cert-manager issuer, built in or external, returns an OpenSSH certificate; that cert-manager leaves revocation
entirely to the issuer; that Ed25519 keys work with step-issuer; that step-issuer and step-ca's SSH
issuance can share one CA instance as described; which of step-ca's provisioners can issue a host certificate
against a pod's service-account identity (a one-time token is the fallback); and that Vault's agent can
request and renew an SSH certificate from a template without a helper script.

### 14. The static store, in plain words

§5 says a store's directory can be put on any web server. Since that sentence raised the question of what it
means, here it is in full.

**A store is normally a running chisel node** that answers `fleet-fetch@D`: a node connects, proves who it is,
and is handed its part of the newest release. **A static store is the same content with no chisel running:**
a folder of files, copied to any ordinary web server, object-storage bucket or content-delivery network.

- **What is in the folder:** for each release, the signed header (the same small file for everyone) and one
  file per node whose view changed, holding that node's sealed part and proof; plus one tiny file naming the
  newest release, and any halt.
- **How a node uses it:** its `pull` setting names an `https://` address instead of a chisel endpoint. On its
  interval it downloads the newest-release file; if the number is higher than its own it downloads the header
  and its own file, and then checks and applies them exactly as if a chisel store had handed them over.
- **Why that is safe:** every file is covered by the release signature and sealed to one node (§4, §5). The
  web server holds no key, runs none of our code and cannot read or change anything. It can only fail to
  serve, or serve something old, which §6 already bounds.
- **What it gives up:**
  - **no status reports:** a web server only hands files out, so the admin learns of progress and drift some
    other way (a chisel store elsewhere, or `watch`);
  - **no per-node sign-in:** anyone who can reach the address can download any file. They are sealed, but
    their existence, size and timing are visible, so file names are a hash of the node id and a per-fleet
    value, not the id itself;
  - **no nudge:** nodes learn of a release at their next poll, not at once.
- **When it is the right tool:** a very large fleet where one release is fetched by tens of thousands of nodes
  and a content-delivery network is the cheap way to serve it; an isolated network where the folder arrives
  on removable media; or a fleet whose owner wants no always-on service at all.

It costs one more transport in the node's fetch client and nothing on the node's checks. It is not built until
someone needs it (open question 2).

### 15. With a control plane

If the maintainer accepts a control plane ([0010](0010-gui.md) §15), it plays roles this record already
defines and gains no new power:

- it is a **store** (§5): nodes fetch from it and report to it; parts are signed and sealed;
- it **hosts the model** as a repository per fleet per tenant (§12) and runs the index;
- it **collects signatures and never makes one**: each approver's installed client recompiles the revision and
  signs the header with the operator's own key (§4), and the control plane publishes when each node's
  required approvals are present;
- **a tenant's signers are per group** (§4), so one tenant's operators cannot sign for another's nodes even if
  the service confuses them: those nodes do not list the key.

A compromised control plane can therefore read the models it hosts, withhold releases and propose bad ones. It
cannot sign, forge, read a sealed part or rush a wave.

## Threat model

Entered in [threat-model.md](../security/threat-model.md) §4.17. The headline: **distribution adds no party
that must be trusted with content or with authority.** A store, a mirror or a carrier can delay and withhold;
it cannot read, forge, redirect or rush. The new shared risk is the compiler and the release signature, which
now cover the fleet in one act; they are bounded by recompiling co-signers, segments, signed waves and the
ceilings every node already enforces.

## Implementation order (after acceptance)

Child beads of crs-rdqf. Each is its own red, green, refactor cycle, behind `--extended` and the admin
capability, off by default, with live reload of any file it adds.

| Slice | Bead | What | After |
|---|---|---|---|
| **D1** | crs-rdqf.11 | The fleet model and the deterministic compiler: nodes, groups, selectors, relations, overrides; the neighbour rule with its two property tests; golden views. Extends crs-rdqf.5's fleet file | crs-rdqf.3, crs-rdqf.5 |
| **D2** | crs-rdqf.12 | The release format on the node: header, namespace, salted leaves, proofs, the checks of §4, release numbers, `accept`, `max_release_days`, `max_bundle_bytes`; `apply` takes a release part | crs-rdqf.4 |
| **D3** | crs-rdqf.13 | Release tooling on the admin side: compile to release, sign once, co-sign by recompiling, the archive, `--max-changed`, `chisel admin release`, the `Fleet` API additions. Extends crs-rdqf.6 | D1, D2, crs-rdqf.6 |
| **D4** | crs-rdqf.14 | Stores, fetch and mirrors: `--fleet-store`, `--fleet-mirror`, `fleet-fetch@D`, status reports, jitter, `stale_after`. Gives crs-rdqf.9's pull its mechanism | D2, crs-rdqf.9 |
| **D5** | crs-rdqf.15 | Sealed parts: the node's sealing key in `describe` and at join, HPKE sealing in the release tool, the no-plaintext scan | D4 |
| **D6** | crs-rdqf.16 | Signed rollout: the wave and `not_before` in the leaf, halts, the pull-side confirm window, gates in the tool | D3, D4 |
| **D7** | crs-rdqf.17 | Membership by certificate, for large hubs and returning nodes (§13): verify OpenSSH certificates on the node, revocation carried in the release, recipes for `ssh-keygen` and step-ca; a spike on step-ca first (with crs-rdqf.8) | crs-rdqf.8, D1 |

D1 and D2 can run in parallel. The GUI's topology editor (0010 G10) needs D1; its Changes screens (G11) need
D3, and D6 for signed waves.

## Consequences

- The operator manages one model and one release; a node holds only its own view. The default discloses the
  least, and disclosing more is a visible choice in the model.
- One signature, made by a person with a hardware key, can cover the fleet. That keeps the signing key off
  unattended machines, and concentrates risk in the release: one bad release reaches every node whose view it
  changes, in its wave. Co-signers, segments, signed waves, the changed-node guard and node ceilings are what
  stand against that.
- Nodes stay independent (0015 constraint 1): there is still no server a node must reach to run or to decide.
  A store is a mailbox.
- New code: a compiler, a Merkle manifest, a fetch request, sealing, and status reports. The apply path, the
  generation store and the limits of 0015 are reused as they are.
- A hub still knows its spokes. Least knowledge cannot remove what a node needs to do its job; membership by
  certificate (D7) is what shrinks it.

## Open questions and the maintainer's decisions

Provisionally accepted by the maintainer, 2026-12-12. A final review comes later; until then the status stays
proposed.

**Decided** (the maintainer, 2026-12-12), each as recommended:

- **The release is the default form** for a fleet above a few nodes; single bundles stay for one-off changes.
  The GUI always builds releases; the CLI keeps both (was question 1).
- **Every part is sealed to its node, always,** once D5 lands (was 2).
- **Any one valid signer may halt a release,** for both `stop` and `revert`; a node's owner may set a floor
  for `revert` (was 4).
- **A stale node keeps running and reports** (was 5).
- **`max_release_days` defaults to 7** (was 6).
- **A node does not learn its group path or labels** (was 7).
- **Membership by certificate: yes** (was 8), with existing tooling; which tooling is question 3 below.
- **No X.509 membership** (was the new question 7 of the cert-manager review): membership stays an OpenSSH
  certificate on every platform, a Kubernetes-only fleet included, until someone asks for another form. The
  reasons are in §13: it would certify a TLS key rather than the node key, is lost behind a TLS-terminating
  proxy, and would be a second path beside the one every other node uses.

**Open, with a recommendation each:**

1. **Where the model is kept** (§12; was 3). Recommended: text files are the source of truth everywhere; a
   directory on one machine, and in a control plane a repository per fleet per tenant with an indexing
   service; a database only for derived and observed data; no event log.
2. **The static store** (§14; was 9). Recommended: allow it by design, build it when someone needs it.
3. **Certificate tooling for membership** (§13). Recommended: the OpenSSH certificate as the format; no CA
   code in chisel; `ssh-keygen` for small and offline issuance and step-ca as the supported online issuer;
   revocation by expiry and a short list carried in the release; cert-manager, as the maintainer suggested,
   where the fleet runs on Kubernetes, for X.509 certificates, with step-ca underneath.
4. **New: is running a third-party CA service acceptable as the supported path at scale?** Recommended: yes.
   It is the operator's service, not a dependency of the `chisel` binary, and the offline recipe needs
   nothing but OpenSSH. A control plane could later front it, so that an operator approves an enrolment in
   one place.
5. **New: a chisel-side helper for SSH certificates in a cluster** (§13): an init container image or a small
   controller. Recommended: not now; document the step-ca and Vault recipes first, and build a helper only if
   they prove awkward.
6. **New: the model's file format** (JSON, as every other chisel file, or a format kinder to hand editing and
   merging). Recommended: decide in D1, with JSON as the default, one object per file, one field per line.
7. **New: live co-editing of one draft** by two operators. Recommended: not in the first version; drafts are
   per operator and merge. §12 says how it could be added without changing where the model is kept.

## Decision log

- **2026-12-13, D1 (crs-rdqf.11) settles the model's form (open question 6):** JSON, one object per file,
  one field per line, sorted keys. The layout is `fleet.json`, `nodes/<name>.json`, `groups/<path>.json`,
  `networks/<name>.json`, `relations/<name>.json` and `rollout.json`; selectors are `node:`, `group:` (the
  subtree) and `label:A+B` (all of them). The canonical tree hash is SHA-256 over the canonical JSON of
  `{"format": 1, "tree": {<path>: <value>}}` in the model's normal form, where a fleet file's inline nodes
  are files of their own, so a fleet file and the same nodes as a directory are one revision; the lists that are sets (labels, selectors, remotes, networks) are sorted without repeats and an empty group file is none, so a co-signer compares meaning rather than formatting, while policy lists keep their order because a refusal names its rule by position. Names that differ only in case are refused rather than lower-cased, which keeps every fleet file of 0015 valid. Relations
  compile to what a node can take today: a `link` to identity entries with `remotes` on the accepting side,
  a `reach` to `vpn.allow` on the network's owner. The dialling side's view gains its hubs when
  `forwards` becomes pushable (0015 §6 lists it as later); until then, a view's identities are always on
  the accepting side.
- **2026-12-13, the security review of D2 (crs-rdqf.12):** §4 step 3 bounds `issued` by the node's clock plus
  five minutes of skew and `not_after` by the node's clock plus `max_release_days`, beside `issued` plus the
  same; a header from further ahead, or a part before its `not_before`, is refused with its own code,
  `NotYet`. Step 2's equal release is a no-op only while its view is in force: after a confirm window closes,
  a rollback or a crash before the swap, the whole part applies again.
