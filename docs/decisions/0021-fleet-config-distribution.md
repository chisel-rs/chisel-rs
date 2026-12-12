# 0021: Fleet config distribution at scale, one model, a private view per node (v0.6)

Status: proposed (bead crs-rdqf.10, under the fleet epic crs-rdqf). Design only: no code until the maintainer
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

The model holds no secret and no private key (0015 §6 is unchanged: keys stay on their nodes).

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
  2. `fleet`, and `release` greater than the last release it accepted (equal is a no-op; lower is `Stale`);
  3. `not_after`, against its own clock, and no later than `issued` plus its local `max_release_days`;
  4. the proof: its leaf, computed from what it was handed, hashes up to `root`;
  5. the view's `target` is its own id;
  6. its rollout entry's `not_before` has passed.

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
  any static file server and fetched over HTTPS; such a store takes no status reports.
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
  (open question 4).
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
  It keeps running its last config (open question 5).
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
It inherits the fleet CA's risk (T-FLEET-12), so it stays optional and is designed with crs-rdqf.8.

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
| **D7** | crs-rdqf.17 | Membership by certificate, for large hubs and returning nodes (optional, with crs-rdqf.8) | crs-rdqf.8, D1 |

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

## Open questions for review, with a recommendation each

1. **Is the release the default form for a fleet above a few nodes, with single bundles for one-off changes?**
   Recommended: yes, and the GUI always builds releases; the CLI keeps both.
2. **Sealing parts to each node: always, or only for stores and mirrors the admin does not run?** Recommended:
   always once D5 lands. One code path, and a store's disk never holds a readable view.
3. **Where the model lives.** Recommended: a directory of text files the operator keeps in version control,
   with the GUI as one editor of it. Not a database, and not on any node.
4. **Who may halt a release.** Recommended: any one valid signer for both `stop` and `revert`, because both
   only move a node to a config it already accepted; a node whose owner disagrees sets a floor for `revert`.
5. **A stale node** (it has seen no valid header for `stale_after`): keep running and report, or restrict
   itself? Recommended: keep running and report. Restricting by default turns a store outage into a fleet
   outage; a per-node `on_stale` setting can come later if someone needs it.
6. **`max_release_days` default.** Recommended: 7, matching `join_max_days`.
7. **Does a node learn its group path and labels?** Recommended: no. They are the admin's way of organising,
   and a view needs none of them. A node shows its own name only.
8. **Membership by certificate (D7): how soon?** Recommended: design it with crs-rdqf.8 as soon as the fleet
   CA exists; it is what makes hubs with tens of thousands of spokes comfortable, and what lets a long-absent
   node renew itself.
9. **A static HTTPS store** (a copied directory, no reports). Recommended: allow it, since it needs no code
   beyond the fetch client's second transport; file it only when asked for.
