# 0023: The control plane, a self-hostable multi-tenant service for fleets and teams (v0.8)

Status: proposed, with the maintainer's answers of 2026-12-12 (bead crs-jnep.12, epic crs-jnep; decision log at
the end): all ten questions are answered. Design only: no code until the maintainer accepts it and
the beads of "Implementation order" are taken. It is the service that [0010](0010-gui.md) §15 recommends and
that the maintainer made the GUI's MVP on 2026-12-12: a separate, self-hostable, multi-tenant service that
operators sign in to, that hosts the fleet model's revisions and the team's workflow, acts as a store and
later a carrier, and **never holds a signing key**.

Builds on [0006](0006-client-key-identity.md) (key identities), [0010](0010-gui.md) (the GUI: §4 the control
API, §9 plan, risk, sign and roll out, §15 the control plane in outline), [0015](0015-fleet-admin.md) (fleet
admin: grants, signers, approvals, §8 apply, §14 enrolment, §16 invite and join) and
[0017](0017-role-symmetry.md) (every process is a node). Two records are proposed beside this one and are
named by number only until they merge: decision 0020 (admin through the session a node already holds: the
carrier) and decision 0021 (fleet config distribution at scale: the model, the compiler, releases, stores,
sealing, signed waves, and membership by OpenSSH certificate).

**The maintainer's decisions this record starts from** (2026-12-12): 0010 is accepted with Tauri 2 and
Svelte 5; the MVP is this self-hosted web control plane, built first, with the desktop, node-served and phone
shells after it; there is no v1.0, and the target is everything done by the end of December 2026, so the MVP
is kept tight; in the MVP approvers review in the browser and sign with the `chisel` CLI; the service never
holds a signing key and a browser alone never signs; membership is OpenSSH certificates everywhere, with no
X.509.

## Context

0010 §15 settled what the control plane is in the terms the design already has: a store (0021 §5), a carrier
(0020), a host for the model and the workflow (0021 §3, §12), optionally a reader, and never a signer. It left
the service itself undesigned: who signs in and how, what exactly is stored, how a release travels from a
proposal to a node, where the code lives, and what a breach of the service is worth. This record answers
those, and cuts the work into slices that six workers can finish by the end of December.

What exists today, and what the MVP therefore depends on:

| Piece | State on `dev` | Bead |
|---|---|---|
| read-only node admin API (`describe`, `config.get`, `audit.get`, `watch`) | built | crs-rdqf.1 |
| bundle format and SSH signing (canonical JSON, SSHSIG, hardware keys) | built | crs-rdqf.2 |
| invite and join (a box enrols its key with a one-time token) | built, v0.4.1 | 0015 §16 |
| plan, node limits; apply, confirm, rollback | open | crs-rdqf.3, crs-rdqf.4 |
| the fleet model and deterministic compiler (D1) | open | crs-rdqf.11 |
| the release format on the node (D2) | open | crs-rdqf.12 |
| release tooling: compile, sign once, co-sign by recompiling (D3) | open | crs-rdqf.13 |
| stores, `fleet-fetch@D`, status reports (D4) | open | crs-rdqf.14 |
| sealed parts (D5) | open | crs-rdqf.15 |
| signed waves and halts (D6) | open | crs-rdqf.16 |
| the design system and frontend shell (G1) | open | crs-jnep.3 |
| the carrier (0020) | proposed | crs-nnhn |

The control plane is the thin layer on top of these. **It adds no node-side protocol of its own**: every
byte a node sees from it is a 0021 store answer, and every check is the node's. Its own work is sign-in,
tenancy, roles, storage, the review workflow and the browser screens.

## Decision

### 1. Summary

**A single Rust service, run by an organisation for itself, multi-tenant from the first version.** Operators
sign in from a browser and from the `chisel` CLI. It serves the GUI's frontend and a control API, keeps
immutable revisions of each fleet's model, compiles them to show reviews and to build release parts, collects
signatures that operators make in their own CLI, publishes releases to its built-in store when each node's
approvals are present, takes the nodes' status reports, and shows the rollout in the browser. It embeds a
chisel node (through `chisel_rs`) to talk to nodes, so the store, and later the carrier, are chisel's own
code, not a second implementation.

| Property | How (section) |
|---|---|
| no signing key, ever | operators sign in the CLI; the service only collects public signatures (§6) |
| a browser never signs | signing needs code the service does not ship (§6.3) |
| one code path for one tenant and many | every record carries its tenant; one scoped data layer (§3) |
| no passwords | sign-in by SSH key or OpenSSH certificate through the CLI; OIDC and passkeys later (§4) |
| nodes trust nothing the service says | a node's trusted signers come from its owner or an operator-signed enrolment, never from the service (§7.2) |
| fleets keep running without it | nodes run their last release; the service is a mailbox (§8) |
| isolated networks | one binary and one database file; no external service needed (§8.3) |
| small to build | the MVP is five slices plus one hook slice, about two weeks of worker time (§12) |

### 2. The options, compared

Each question below had real alternatives. The recommendation is in bold, and §13 lists what is still the
maintainer's to decide.

#### 2.1 What the service is built from

| | **A. A Rust service that embeds `chisel_rs`** | B. A Rust service that only speaks HTTP to stores run beside it | C. Another language and framework |
|---|---|---|---|
| Talks to nodes | as a chisel node: nodes dial it, it answers `fleet-fetch@D` (0021 §5) and later carries relays (0020) | through separate `--fleet-store` nodes it controls over the admin or control socket | as B |
| Store and carrier code | chisel's own, one implementation | chisel's own, in another process | chisel's own, in another process |
| Shares the compiler, release checks and types | yes, as library calls | yes | no: a second implementation or a subprocess |
| Deploys as | one process | two or more processes and their wiring | as B, plus another runtime |
| Cost | hooks in `chisel_rs` for a store backed by the service's database (slice CH) | the wiring, and a store with no tenancy of its own | the most |

**A.** The compiler (D1) and the release checks (D2) must be byte-identical to what nodes and operators run,
and the store must be chisel's own; only a Rust service that links them gets both for free.

#### 2.2 Where the code lives (inherits 0010 question 4)

| | A. A separate repository | B. A member of this repository's Cargo workspace | **C. This repository, in its own Cargo workspace** (`apps/control-plane`) |
|---|---|---|---|
| Uses unreleased `chisel_rs` APIs (D1 to D4 land on `dev` in the same weeks) | only after a release, or by a git dependency on `dev` that drifts | yes | yes, by path |
| The tunnel's `Cargo.lock`, `cargo deny` scope and audit scope | untouched | **grows**: a database driver, an HTTP framework, sign-in libraries | untouched: its own lock file and its own deny configuration |
| Beads, review, CI, the risk tier | a second set to build | shared | shared; one path filter and one risk-tier rule to add |
| A cross-cutting change (a hook in `chisel_rs` and its use) | two pull requests, two releases | one pull request | one pull request |
| Splitting out later | already split | a migration | a history-preserving filter of one directory |

0010 §15.7 recommended a separate repository, to keep a database, an HTTP framework and sign-in libraries
out of a tunnel that must stay small. Option C keeps that property, because a nested workspace has its own
lock file and its own dependency checks, and nothing in the root workspace depends on it, while avoiding
the release lag that would stall the MVP: its first slices need APIs that are being written on `dev` this
month. **Recommended: C now, and a separate repository once the control plane's own release rhythm differs
from chisel's** (the trigger is the first time a control-plane release waits on a chisel release, or the
reverse). The layer-2 VPN went to a separate repository ([0014](0014-layer-2-vpn.md)) because it never needs
unreleased core APIs; the control plane needs several in its first month.

Rules for C: the root `Cargo.toml` excludes `apps/control-plane`; `cargo install chisel-rs` and the `chisel`
binary are unchanged; the control plane depends on `chisel_rs` by path and on the frontend package that G1
builds under `apps/gui`; it uses only public `chisel_rs` items (the discipline of 0010 §15.7, checked by a
test that it compiles against the published API surface); CI builds it in its own job, triggered by its own
path and by `crates/`.

#### 2.3 Storage

| | **A. One SQLite file, plus content-addressed blobs** | B. PostgreSQL | C. Model revisions as a repository per fleet (0021 §12 option C) |
|---|---|---|---|
| Self-hosting | one file next to the binary; backup is a copy | a second service to run | a repository host inside the service |
| Tenancy | rows carry the tenant; one scoped layer (§3) | the same, or row-level policies | physical, per repository |
| Scale | one writer; fine for tens of tenants and tens of thousands of nodes' status reports at pull intervals | horizontal | as A for everything that is not the model |
| MVP cost | least | a little more, and a heavier test set-up | a merge view and repository hosting: not two weeks |

**A for the MVP, behind a storage trait, so B is a later slice for a hosted or replicated install.** Model
revisions are stored as immutable, content-addressed snapshots in the canonical tree form of 0021 §12 (the
form a co-signer compiles), so moving to C later is pushing those trees into repositories. Consistent with
0021 §12, **the database holds no source of truth for the model**: in the MVP the model's source of truth
stays the proposer's workspace (a directory, usually under version control), and the service keeps the
revisions it was given. Drafts and editing in the browser come with C (slice C8).

**SQLite is the service's own index and state, not a new format for anything chisel already defines.** It
holds tenants, operators, roles, sign-in sessions, proposals and approvals, rollout state, status reports and
the audit. The fleet model, bundles and signed releases keep their JSON and on-disk forms byte for byte
(0015 §5, 0021 §3, §4, §12) and are stored as blobs, so a revision or a release taken out of the service is
the same file an operator's CLI made. **The storage engine changes no wire format**: nodes, CLIs and stores
see exactly the bytes they would see with no control plane.

#### 2.4 Sign-in

| | **A. SSH key or OpenSSH certificate, through the `chisel` CLI** | B. OIDC with the tenant's identity provider | C. Passkeys | D. Passwords |
|---|---|---|---|---|
| Needs | the CLI, which an approver needs anyway (§6) | an identity provider reachable from the service and the browser | a browser with a platform authenticator | nothing |
| Isolated networks | works | only with an identity provider inside | works | works |
| Same key as signing | can be (a login key and a signing key may also differ, 0015 §10) | no | no | no |
| Membership | an OpenSSH certificate from the tenant's operator CA, principal = the operator (consistent with "OpenSSH certificates everywhere", 0021 §13) | the provider's groups | per credential | per account |
| Build | a challenge signed with SSHSIG, verified by code already in the tree (crs-rdqf.2) | a standard library and per-tenant configuration | a standard library | stored hashes, resets, lockouts |
| Viewers and auditors | need the CLI | browser only | browser only | browser only |

**A in the MVP; B and C as one later slice (C7); D never** (0010 §15.4). A needs nothing the MVP does not
already have, works in an isolated network, and makes an operator's identity the same kind of thing as every
other identity in chisel: a key, optionally certified by a CA the tenant runs (0021 §13: `ssh-keygen` or
step-ca, never chisel). Its cost is that a viewer needs the CLI too; B and C remove that for browser-only
people, and are the first thing to add after the MVP.

#### 2.5 Releases: who builds what

| | A. The proposer's CLI builds everything and uploads the parts | **B. The proposer uploads a model revision and the candidate; the service builds the parts** | C. The service builds the candidate from a draft |
|---|---|---|---|
| Upload size | every changed node's part (megabytes at scale) | a model revision and a header: small | none |
| Who must be trusted for the parts | the proposer's machine | nobody: every part is covered by the root that every signer recomputed, so a wrong part is refused by its node (0021 §4) | as B |
| Who chooses the salts and waves | the proposer | the proposer (they are in the candidate, which signers recompute) | the service |
| MVP fit | works | works, and uses the compiler the service needs anyway for the review | needs browser editing (C8) |

**B.** The service runs the same deterministic compiler (D1) as everyone else, so it can build the per-node
parts from the revision and the candidate's salts and rollout. It cannot make a part that a node accepts
unless it equals the leaf under the signed root.

### 3. Tenants, operators, roles and isolation

The terms, roles and isolation rules of 0010 §15.4 are adopted as they are. What this record adds is how they
are built, and what is in the MVP.

| Term | Is | MVP |
|---|---|---|
| **Tenant** | an organisation; the unit of isolation and sign-in policy | yes; a self-hosted install starts with one, created at set-up |
| **Fleet** | a model, its nodes, its releases and its store namespace; a tenant has one or more | yes |
| **Operator** | a person; signs in by key (§4) | yes |
| **Membership** | an operator's role in a tenant | yes, tenant-wide; narrowing to fleets or groups later (C9) |
| **Signer** | a public signing key an operator registered; shown against the groups whose signers name it (0021 §4) | yes |
| **Service account** | a token for automation: read and propose, never approve | later (C9) |

Roles, unchanged from 0010 §15.4: **viewer**, **editor** (proposes releases), **approver** (attaches a
signature from a registered signer), **fleet admin** (fleet settings, enrolment, waves, pause and resume),
**tenant owner** (members, roles, sign-in policy, fleets), **auditor** (reads everything, changes nothing). A
role is a permission in the workflow. **Authority on a node is still only a key in that node's own grant**
(0015 §2): an approver whose key no node lists can attach a signature that no node will count, and the
service says so before they sign.

**Isolation, as built:**

- **One scoped data layer.** Every table but the list of tenants has a non-null tenant column. All queries go
  through one module whose functions take a `TenantScope`, a value only the request's authenticated session
  can produce; nothing else in the service may issue SQL. A lint test fails the build on a query outside that
  module.
- **A hostile second tenant in every test of that layer**, and an end-to-end suite that signs in as tenant B
  and tries every read and write of tenant A's resources by id, by name and by guessed id, expecting "not
  found" (never "forbidden", which would confirm the id exists).
- **Ids are random** (128 bits), never sequential, so one tenant cannot count another's objects.
- **Nodes belong to one fleet of one tenant**, by their node key (§7.2). A fetch for another tenant's release,
  or a relay request naming another tenant's node (later, C6), is refused and audited in both tenants.
- **Per-tenant limits**: request rates, revision and blob sizes, nodes per fleet, status report rates.
- **The service's own audit is per tenant** (§9), readable by that tenant's auditors and owners.
- **Export and deletion.** A tenant owner can export everything the tenant has (revisions, releases,
  signatures, audit, status history) and delete the tenant. Export is MVP (it is a backup of one tenant);
  deletion is later (C9).
- **Encryption at rest with a key per tenant** is for the hosted variant (§10, C10). A self-hosted install
  relies on the disk's encryption, stated in the deployment guide.

**Bootstrap.** At first start the service prints a one-time set-up URL with a 256-bit token (the pattern of
`chisel ui`'s token, 0010 §5). Whoever opens it names the first tenant and registers the first owner's SSH
key or CA. The token is then consumed. There is no default account.

### 4. Sign-in

**MVP: by SSH key or OpenSSH certificate, through the CLI.**

1. **The CLI signs in to the API.** `chisel control login https://control.example` asks the service for a challenge (a
   random nonce, the service's name and the time), signs it with SSHSIG in a new namespace
   `chisel-control-login@D` (so it can never be replayed as a bundle, a release or anything else), and gets a
   session token (256 bits, stored by the service only as a hash, valid for 12 hours, revocable). The key is
   the operator's: in an agent, a hardware token or a file, behind the same `Signer` seam as signing (0015
   §12). The CLI keeps the token in the OS keychain, or in memory where there is none (0010 §12).
2. **The CLI signs a browser in.** The browser's sign-in page shows a short code and a QR code. `chisel control
   login --approve <code>` (or the CLI's prompt when it is already signed in) shows which browser asked
   (its address and user agent, as the service saw them) and, on the operator's yes, binds that browser's
   pending session to the operator. This is a device-authorisation flow with the roles reversed: the device
   that has the key approves the one that does not. The browser never sees a key.
3. **What counts as an operator's key.** Either a public key registered to the operator in the tenant, or an
   **OpenSSH user certificate** signed by a CA the tenant owner registered, valid now, with a principal that
   names the operator (`<tenant>/<operator>`). The certificate form is how a tenant that already runs a CA
   (0021 §13) adds and removes people without touching the service: expiry is the main revocation, and the
   tenant can list revoked key ids. No X.509 anywhere.
4. **Browser sessions.** A cookie that is `HttpOnly`, `Secure`, `SameSite=Strict` and host-only; 12 hours
   idle, 7 days at most; `Origin` and `Host` checked on every state-changing request; a strict Content
   Security Policy with no inline script and no remote origin; no third-party assets, fonts or telemetry
   (0010 §5's guards, carried over). Sign-out and "sign out everywhere" revoke server-side.
5. **Step-up.** Changing members, roles, sign-in policy, enrolment or a fleet's signers needs a session less
   than 15 minutes old, refreshed by a CLI approval.

**Later (C7):** OIDC per tenant (authorisation code with PKCE; the tenant's issuer, client and allowed
groups; mapping a group to a role) and passkeys. A tenant owner chooses which methods a tenant allows. The
key method stays available, because it is the one that works with no identity provider.

### 5. What the service stores, and what it sees

This is the complete list. Anything not here is a bug in the service.

| Data | Stored | Readable by the service | Notes |
|---|---|---|---|
| tenants, fleets, settings | yes | yes | |
| operators: display name, public keys, CA keys, contact address (optional) | yes | yes | no password, no private key |
| memberships and roles | yes | yes | |
| session tokens | as SHA-256 hashes | no | |
| enrolment tokens | as SHA-256 hashes, with the fleet and node name they are for | no | §7.2 |
| **model revisions** | yes, content-addressed | **yes, in the clear** | the fleet's structure: nodes, groups, relations, networks, policy. Holds no secret and no key (0021 §3). Inherits 0010 question 7 (§13) |
| release candidates: header, salts, rollout entries, proposer, note | yes | yes | salts guard one node against another, not against the service, which has the model |
| signatures on headers, with the signer's public key | yes | yes | public by nature; the service can verify them, not make them |
| published release parts | yes | **in the clear until D5**, sealed to each node after it | before D5 the service could compute every view from the model anyway; sealing protects parts on mirrors and static stores, and from anyone who reads the store's files without the model |
| halt statements | yes | yes | signed by an operator |
| node records: node key fingerprint, name, fleet, sealing public key (after D5), first and last seen | yes | yes | |
| **status reports**: release and leaf a node runs, generation, drift, last apply result, stale flag | latest per node, plus history for a retention period (default 30 days) | yes | metadata only, never config (0021 §5) |
| the service's audit (§9) | yes, append-only | yes | |
| the address and timing of each node's and browser's connection | in logs, for a retention period | yes | the service sees who is online, from where and when |
| later, as a carrier (C6): who relayed to which node, when, how many bytes | in the audit | yes | **never** the nested session's content (0020 §4) |

**Where each kind of data lives** (decided 2026-12-12, §2.3): the service's own records above (tenants,
operators, memberships, sessions, tokens, proposals, signatures collected, approvals, node records, rollout
state, status reports, the audit) are rows in SQLite. Model revisions, release candidates, release parts and
halts are blobs in the blob directory, in their unchanged JSON and on-disk forms, addressed by hash. No wire
format depends on the storage engine.

**Never stored or seen:** any private key (operators', nodes', a CA's, sealing keys); any node secret (0015
§6: nothing secret is pushable, so no release contains one); a node's local-only config; the content of an
admin session relayed through it; a password of any kind.

**What a reader grant would add** (0010 §15.2, optional): live `watch` and merged audit. It is **off by
default and not in the MVP**: status reports cover the rollout view.

### 6. Releases: proposed in the service, recompiled and signed in operators' CLIs

#### 6.1 The flow

```text
 editor's workspace (files, VCS)        control plane                         approvers' CLIs              nodes
 ──────────────────────────────   ───────────────────────────────────   ─────────────────────────   ──────────────
 chisel control propose  ──────▸  revision (content-addressed tree)
   (compiles locally, makes       candidate: header without signatures,
    salts and rollout, D3)        salts, rollout; the proposer's root
                                  │ compile (D1), same bytes as everyone
                                  ▼
                                  review in the browser: diff, risk,  ──▸ chisel control sign <candidate>
                                  approvals needed per group               fetch revision + candidate
                                                                           recompile, compare root
                                  signatures  ◂──────────────────────────  show own diff; sign header
                                  │ approvals met for every changed node?  (hardware key touch)
                                  ▼
                                  build parts, publish to the store ─────────────────────────────▸ fetch, verify,
                                  status reports ◂──────────────────────────────────────────────── wave, apply,
                                  rollout view, gates, pause                                        confirm, report
```

1. **Propose.** An editor runs `chisel control propose <fleet> [--note …]` in their workspace. It runs D3's release
   tool locally (compile, salts, rollout entries, root, `--max-changed`), uploads the model revision as a
   canonical tree and the unsigned header with salts and rollout, and prints the candidate's URL. The service
   recompiles and refuses a candidate whose root it cannot reproduce, so a candidate in the service always
   recompiles to its own header.
2. **Review.** In the browser, anyone with viewer or above sees the candidate: what changes, by group and by
   node; the risk panel of 0010 §9 (in the MVP: nodes changed, nodes unreachable or stale now, access widened,
   lock-out risk, the changed-node count against `--max-changed`); the approvals each changed group needs, and
   which registered signers can give them. **The browser labels this diff as the service's compile.** The
   authoritative diff is the one each approver's CLI shows from its own compile.
3. **Sign.** An approver runs `chisel control sign <candidate>`. The CLI fetches the revision and the candidate,
   **recompiles, checks that its root equals the header's, and shows its own diff and the same risk summary in
   the terminal**, then signs the header through the `Signer` (a hardware key asks for its touch) and uploads
   the signature. A CLI that computes another root refuses to sign and says why. This is 0021 §4's
   co-signing, with the service as the place the candidate and the signatures meet.
4. **Publish.** The service checks each signature against the header and the signer's registered key, and
   publishes the release to its store once, for every node the release changes, the model's signers and
   approvals for that node's group are met (the prediction of what each node will check; the node checks for
   itself). Nodes whose view did not change get the new header and proof only (0021 §4).
5. **Roll out.** Nodes fetch on their pull interval (or at once, on a nudge over their session), verify, wait
   for their wave's `not_before` (D6), apply, confirm and report (0021 §5, §6). The browser shows it (§6.4).

#### 6.2 Why the CLI in the MVP

0010 §15.3 requires that signing happen in a client whose code the service does not supply. Of the installed
clients, the CLI exists now; the desktop app (G14, crs-jnep.13) and the phone app come later and will use the
same three steps (fetch, recompile and compare, sign). The CLI's commands are thin: D3's release tool plus an
HTTP client for the control API.

#### 6.3 What a browser can and cannot do

A browser session can view, review, comment, see approvals, **pause and resume** a rollout (§6.4),
**request** a halt, and manage members and fleets by role. In the MVP it does not propose, because a proposal
carries a compiled candidate and comes from a CLI; proposing from the browser comes with editing there (C8).
It cannot sign anything: not a release, not a halt, not an enrolment. Signing from a
browser's hardware-key interface is not proposed (0010 question 8, §13).

#### 6.4 The rollout in the browser, pause and halt

- **Waves are in the signed leaf** (D6): the service cannot rush a node past its wave, and nor can anyone who
  steals it.
- **Gates.** The service evaluates each wave's gate from status reports (confirmed by every node, or a share,
  after a soak time). When a gate fails it **pauses** the release and alerts the approvers.
- **Pause** (fleet admin, from the browser, or automatic): the store stops handing out the release to nodes
  that have not fetched it. It needs no signature, because withholding is already within a store's power
  (0021 §6), and it is undone by resume. It does not stop a node that already holds the release.
- **Halt** (`stop` or `revert`): a signed statement (0021 §6). The browser's "halt" button creates a halt
  request with the release and the action, and notifies approvers; any one valid signer completes it with
  `chisel control halt <release> --stop|--revert`, and the service serves it ahead of everything else. An operator
  can also sign and publish a halt with no request.
- **What the view shows**: per wave, nodes pending, fetched, applied, confirmed, refused (with the node's
  reason code), rolled back, stale, and unreachable; each exception singly; drift as in 0010 §9; offline
  nodes as *pending* with the release's `not_after` date.

**If D6 is late**, the MVP can stage by publication: the store hands a release only to the nodes of the waves
that the service has opened. That is weaker (a stolen service could open every wave at once), it is visible
as such in the browser ("waves enforced by the service, not by nodes"), and it is replaced by D6 as soon as
D6 lands.

### 7. The store, the mirror and the carrier

#### 7.1 The store (MVP)

The service embeds a chisel node that accepts node sessions and answers `fleet-fetch@D` exactly as a
`--fleet-store` node does (0021 §5), with two differences that are internal to the service:

- **identities from the database**: a node signs in by its node key, which the service looks up in the node
  records of a fleet, instead of in an identities file;
- **storage in the database and blob store**, per tenant and fleet, instead of a directory.

Both need hooks in `chisel_rs` (slice CH): an identity source for the server's key sign-in, and a store
backend and status sink for D4's store. They are additive, generic (a test implements each in memory) and
useful beyond the control plane.

The node's side is unchanged: it is a node with `pull` pointing at the control plane's chisel endpoint, a
peers entry pinning the control plane's host key, and its own grant's `signers` and `approvals`. **A node
needs no new flag to use a control plane**, only the 0021 settings it would need for any store.

**Listeners.** The service has two: HTTPS for the browser and the control API, and the chisel endpoint for
nodes (WebSocket, behind TLS like any chisel server). One port for both is a later option.

#### 7.2 Enrolling a node without trusting the service

A node must learn two things when it joins a fleet managed through a control plane: which control plane to
pin, and which keys may sign its releases. **The second must never come from the service**, or a stolen
service could add its own key and sign. So:

- An **enrolment token** is minted by a fleet admin's CLI, not by the service: `chisel control enrol <fleet>
  <node-name>` builds a token that carries the control plane's URL and host key fingerprint, the fleet's
  trust anchor (signer fingerprints and `approvals`, from the model's root group) and a one-time secret, and
  **signs the token with the fleet admin's key**. The service stores only the secret's hash, bound to the
  fleet and the node name.
- On the node, `chisel join <token>` (0015 §16's command, extended) checks the token's signature against the
  anchor the node's owner gives on the command line or already trusts (0015 §14.3's trust anchor), pins the
  control plane's key, writes the peers entry and a clamped admin grant whose `signers` are the anchor's, and
  signs in to the control plane with its node key to consume the secret. The service records the node.
- A token is single use, expires in 15 minutes by default and 24 hours at most, and can be revoked, as every
  enrolment token in chisel is (0015 §14.3).

So the service learns of a node, and can serve it, but every key the node trusts came from its owner or from
an operator's signature. This reuses 0015 §14 and §16 rather than adding a third enrolment path; the
extension (a signed token that names a store) is part of slice C2.

#### 7.3 The mirror (not in the service)

A mirror (0021 §5) is a node with `--fleet-mirror` and the control plane as its upstream. Nothing in the
service changes for it: the mirror fetches like a node, and serves the nodes it already holds sessions with.
It is how a site behind NAT, or one with a slow link, uses a control plane without each node dialling out.

#### 7.4 The carrier (later, C6)

When decision 0020 is built, the service's embedded node becomes a carrier: an operator's CLI or desktop app
reaches a node through the session the node holds with the service, by a nested session the node
authenticates by the operator's own key. The service splices ciphertext. It needs the node's `carry` for its
peers entry and the operator's `relay.admin` at the service (0020 §5), which the service keeps per operator
and **resolves only among the signed-in operator's tenant's nodes**. It is not in the MVP because the MVP's
rollout is pull-only and 0020 is not built; push of a canary wave and live `plan` arrive with it.

### 8. Availability and offline fleets

#### 8.1 When the service is down

- **Every node keeps running** its last applied release. After its `stale_after` it reports itself stale
  locally and tries its other endpoints (0021 §6). Nothing on a node depends on the service to run or to
  decide.
- **Rollouts pause**: no new fetches, no status, no gates. Waves already fetched continue on their own
  schedule, because `not_before` is in the leaf.
- **Halting without the service.** Every signed release and halt is also kept by the CLI that signed it, in
  the operator's local release archive (0021 §8). An operator can publish a halt to any other store the nodes
  know (a second control plane, a `--fleet-store` node, a static store), or push it directly to nodes once a
  route exists (0015 routes; the carrier when C6 is built). A fleet that wants this must list a second
  endpoint in its nodes' `pull`; the deployment guide says so.
- **Operators can still sign**: signing needs only the CLI, the revision and the candidate, which the CLI
  keeps locally after `propose` or `sign`.

#### 8.2 Backups, upgrades, more than one instance

- **Backup** is the database file and the blob directory, copied consistently (an online backup command is
  provided). Restoring an old backup is safe for nodes: release numbers are monotonic on each node, so a
  restored service cannot roll a node back by re-serving an old release (`Stale`, 0021 §4); its operators
  publish a new release instead.
- **Upgrades** are a binary swap with schema migrations at start; a failed migration leaves the old schema
  untouched.
- **High availability** is not in the MVP. A second instance (PostgreSQL, C10) is the path; until then the
  answer to "the service is down" is §8.1, which is why the service must never be on a node's critical path.

#### 8.3 Isolated networks

The service is one binary, one database file and a blob directory. It calls no external service: no
identity provider is required (§4), no content-delivery network, no font or script from elsewhere, no
telemetry, no update check. It runs inside an isolated network as it does anywhere. TLS certificates come
from files or, where the network allows, from ACME.

### 9. The service's audit

Every state change is written to an append-only, per-tenant audit table: who (operator and the key or
certificate that signed them in, or the node key), what (the action and the object ids), from where (address
and client), when, and the result. Proposals, signatures, publications, pauses, halt requests, halts,
enrolments, membership and role changes, sign-ins and refusals, cross-tenant refusals. Each row carries the
SHA-256 of the previous row of its tenant, so a gap or an edit is visible to an auditor who exports the
chain. **It is not evidence of what happened on a node**: each node's own audit is (0015 §9). It is the
evidence of who did what in the workflow.

### 10. The hosted variant

A hosted control plane is the same service run by someone else for many organisations (0010 §15.5 item 3).
Nothing in §1 to §9 assumes one tenant or a trusted operator of the service, so hosting changes no protocol
and no trust rule. It does need what a self-hosted install can skip, collected in slice C10 and **not part of
the MVP**:

- encryption at rest with a key per tenant, held apart from the database;
- PostgreSQL and more than one instance;
- self-service sign-up, off by default and per install;
- quotas, abuse handling and per-tenant rate limits tuned for strangers;
- tenant deletion with a stated retention, and export on request;
- a public statement of what the provider can see (§5, in plain words) and of what a breach of the provider
  gives (§11): the structure of every tenant's fleets, and no ability to sign.

Whether anyone runs one is the maintainer's question about operations and cost (inherited 0010 question 3,
§13). A tenant that will not show its structure to a provider runs its own instance.

### 11. Threat model

Entered in [threat-model.md](../security/threat-model.md) §4.19. The headline: **a stolen control plane
reads the structure of the fleets it hosts, can withhold, delay and mislead, and cannot sign, forge, read a
sealed part, rush a signed wave, or add a key that any node trusts.** A hostile tenant gets nothing from
another tenant, by one scoped data layer tested with a hostile tenant, and gains no authority on any node by
being in the same service, because nodes count signatures from their own grants.

#### 11.1 A compromised service (or a hostile provider)

| Threat | What the attacker gets | What stops more |
|---|---|---|
| reads the database | every tenant's model revisions (structure, names, policy), status history, operators' names and public keys, the audit | there is no secret and no private key in it (§5); after D5 the parts are sealed |
| signs a release | **nothing**: it has no signing key | §6; nodes check signatures against their own grants (0021 §4) |
| adds its own key to nodes' signers | **nothing** | a node's signers come from its owner or an operator-signed enrolment token (§7.2) |
| alters a part, or serves another node's | refused by the node: the leaf does not match the signed root; `target` is checked | 0021 §4 |
| serves an old release | refused: `Stale` | monotonic release numbers on each node |
| rushes a wave | refused by the node: `not_before` is in the leaf | D6; the MVP fallback without D6 is weaker and says so in the browser (§6.4) |
| withholds or delays releases or halts | denial of service | nodes report stale after `stale_after`; halts can go to another store or by push (§8.1) |
| shows approvers a misleading diff in the browser | an approver who reads only the browser is misled | the CLI recompiles and shows its own diff, and refuses a root it cannot reproduce (§6.1, step 3) |
| puts a malicious proposal in front of approvers | approvers review a bad change | the CLI's own diff and risk summary; approvals of two or more on sensitive groups (0015 §10) |
| ships malicious JavaScript to browsers | everything a browser session can do: read, pause, request halts, change members | no browser signs (§6.3); step-up for membership and signer changes needs the CLI (§4) |
| fakes status reports in the browser | operators believe a rollout is healthy, or not | each node's own audit and `watch` remain the truth; a CLI check against a sample of nodes over a direct route or the carrier (C6) is the cross-check. Accepted for the MVP: the rollout view is the service's word |
| as a carrier (C6): reads or alters admin sessions | **nothing**: ciphertext only | 0020 §4 |
| learns who is online, from where | node and operator addresses and timing | accepted: inherent to a service nodes dial; a mirror reduces what it sees per node |

#### 11.2 A hostile tenant

| Threat | What stops it |
|---|---|
| reads or changes another tenant's objects through the API | one scoped data layer; random ids; "not found" for every cross-tenant id; the hostile-tenant suite (§3) |
| a node of tenant B fetches tenant A's release, or claims A's node name | a node key belongs to one fleet of one tenant; the fetch is refused and audited in both (§3) |
| an approver of tenant B signs for tenant A's nodes | those nodes do not list the key (0021 §15); the service also refuses the upload |
| exhausts the service (huge revisions, compile bombs, report floods) | per-tenant size, rate and node limits; the compiler runs with a time and memory budget per revision |
| injects markup through names, labels, notes or model text into another operator's browser | all model and node text is untrusted: escaped, length-capped, never rendered as markup (0010 §5 item 8); the CSP forbids inline script |
| uses the carrier (C6) to reach another tenant's node | names resolve only within the operator's tenant (0020 §10) and the node checks the operator's key itself |
| learns of another tenant's existence | tenant names are not enumerable; sign-in errors do not say whether a tenant exists |

#### 11.3 Other threats

| Threat | Mitigation |
|---|---|
| a stolen browser session cookie | `HttpOnly`, `Secure`, `SameSite=Strict`; 12-hour idle limit; server-side revocation; step-up for sensitive changes |
| a stolen CLI session token | 12 hours; hash-only storage; revocable; the token signs nothing: releases need the signing key |
| a stolen operator signing key | 0015 §10's layers: approvals of two or more, grant expiry, segments, waves, `--max-changed`, node ceilings; the service adds nothing and removes nothing |
| a replayed login signature | the namespace `chisel-control-login@D`, a nonce used once, a 60-second window |
| CSRF and DNS rebinding | `SameSite=Strict`, `Origin` and `Host` checks on every state-changing request |
| a stolen enrolment token | single use, short life, bound to a node name, revocable; signed by a fleet admin, so the service cannot mint one (§7.2) |

### 12. Implementation order (after acceptance)

Child beads of crs-jnep, under `release:v0.8`. Each is its own red, green, refactor cycle. Days are worker
days, as an estimate.

| Slice | What | MVP | After | Days |
|---|---|---|---|---|
| **C1** | The service skeleton in `apps/control-plane` (its own workspace, CI job, deny configuration); the scoped data layer on SQLite with the hostile-tenant suite; tenants, operators, memberships and the six roles; bootstrap; sign-in by SSH key or OpenSSH certificate (CLI login, browser approval, sessions and their guards, step-up); serving the frontend build and the control API skeleton; the per-tenant audit; `chisel control login` | yes | G1 for the real frontend (C1 serves a placeholder until then) | 4 |
| **CH** | Hooks in `chisel_rs` for a hosted store: an identity source for key sign-in, a store backend and a status sink for D4's store; each with an in-memory implementation in tests | yes | D4 (crs-rdqf.14) | 2 |
| **C2** | The store and status reports: the embedded node, `fleet-fetch@D` from the database, node records, operator-signed enrolment tokens and `chisel join` for them (§7.2), status reports stored with history, the nodes table and node detail in the API and browser | yes | C1, CH | 3 |
| **C3** | Releases through the service: `chisel control propose`, the service's recompile, the candidate review (diff, MVP risk panel, approvals per group), `chisel control sign` (fetch, recompile, compare, sign, upload), publication when approvals are met, `chisel control halt` and halt requests | yes | C2, D1 (crs-rdqf.11), D3 (crs-rdqf.13) | 4 |
| **C4** | The rollout in the browser: waves, counts, exceptions, drift, stale and pending; gates and automatic pause; pause and resume; the MVP fallback of staging by publication if D6 is late | yes | C3, G1; D6 (crs-rdqf.16) for signed waves | 3 |
| **C5** | Packaging and the MVP end to end: one binary and a container image, the deployment guide (TLS, backup and restore, a second pull endpoint), and a Playwright test of the MVP's end point (§12.1) with axe-core on every screen | yes | C4 | 2 |
| C6 | The carrier: the embedded node as a 0020 carrier, `relay.admin` per operator, tenant-scoped name resolution; push of a canary wave and live `plan` from the CLI through it | later | C2, the 0020 slices | |
| C7 | OIDC per tenant and passkeys, with the tenant's choice of methods | later | C1 | |
| C8 | Model hosting: a repository per fleet, drafts as branches, editing in the browser (the topology editor, 0010 G10, served by the control plane) | later | C3, G10 | |
| C9 | Narrowed memberships (to fleets and groups), service accounts, tenant deletion, a reader grant (optional live `watch`) | later | C1 | |
| C10 | The hosted variant: PostgreSQL behind the storage trait, more than one instance, encryption at rest per tenant, sign-up, quotas (§10) | later | C1, C2 | |

**The MVP is C1 to C5 and CH: about 18 worker days**, which six workers finish inside two weeks only if the
fleet slices it stands on land in time. Its critical path is:

```text
crs-rdqf.3 ─▸ crs-rdqf.4 ─▸ D2 ─┬─▸ D4 ─▸ CH ─▸ C2 ─┐
                                │                   ├─▸ C3 ─▸ C4 ─▸ C5
D1 ─────────────────────────────┴─▸ D3 ─────────────┘     ▲
                                                 D6 ──────┘ (or the fallback, §6.4)
C1 (now) ──▸ C2;   G1 (now) ──▸ C4
```

C1 and G1 start at once and in parallel with the fleet slices. **The schedule risk is the fleet chain**
(apply, D1 to D4, D6), not the control plane: five of the six workers belong on it in the first week. If it
slips, the MVP's end point moves, not its design; the fallback of §6.4 removes D6 from the critical path, at
the cost stated there.

#### 12.1 The MVP's end point

**A signed, staged rollout watched from a browser:**

1. a tenant owner sets up the service, signs in with an SSH key through the CLI, and adds two approvers;
2. a fleet admin enrols a few nodes with operator-signed tokens; they appear in the nodes table, reporting;
3. an editor proposes a release from their workspace with the CLI;
4. both approvers review it in the browser, and each recompiles and signs it in their CLI with their own key;
5. the service publishes it; nodes fetch it and apply it in two waves (a canary, then the rest);
6. the browser shows each wave's progress, a refused node as an exception, and a node that is offline as
   pending with a date;
7. one approver halts the release with the CLI, and the browser shows the halt take effect.

Out of the MVP, explicitly: editing in the browser, the topology map (the nodes table stands in for it), the
carrier and push, OIDC and passkeys, the hosted variant, narrowed memberships, service accounts, and the
desktop and phone apps.

### 13. Open questions, with a recommendation each

The maintainer answered all ten on 2026-12-12 (decision log at the end). Numbers are this section's; the pull
request's list ordered the same ten questions differently, and the log gives both.

Inherited from 0010 (its revision 2 numbers them 3, 4, 6, 7 and 8; its list ends at 8):

1. **A hosted control plane** (0010 question 3). **Decided, as recommended:** designed for (§10) and not built
   in the MVP; whether anyone runs one is an operations and cost decision, taken after the MVP.
2. **Where the code lives** (0010 question 4). **Decided, as recommended:** this repository, in its own Cargo
   workspace at `apps/control-plane`, with its own lock file and dependency checks; split into a separate
   repository when its release rhythm parts from chisel's (§2.2). This refines 0010 §15.7's recommendation
   of a separate repository.
3. **May a tenant let the control plane sign for it** (0010 question 6)? **Decided, as recommended:** no, the
   control plane never signs.
4. **Does the control plane hold the model in the clear** (0010 question 7)? **Decided, as recommended:** yes,
   self-hosted and hosted alike, stated plainly (§5, §10); it is what makes review in the browser possible,
   and the model holds no secret and no key. In plain words: whoever runs the service, or breaks into it, can
   read each fleet's structure (which nodes exist, how they are grouped and linked, and who may reach what),
   but no key, no password and nothing that lets them change a node. The alternative, encrypting the model so
   that only operators' CLIs can read it, would leave the browser nothing to show but node status.
5. **Signing from a browser** (0010 question 8). **Decided, as recommended:** not now (§6.3).

New in this record:

6. **Sign-in for the MVP** (§2.4). **Decided, as recommended:** SSH key or OpenSSH certificate through the
   CLI only; OIDC and passkeys in C7, straight after the MVP.
7. **Storage** (§2.3). **Decided, as recommended:** SQLite and a blob directory behind a storage trait;
   PostgreSQL in C10. SQLite holds only the service's own index and state; the model, bundles and releases
   keep their JSON and on-disk forms as blobs, and no wire format changes (§2.3, §5).
8. **Staging without D6** (§6.4). **Decided, as recommended:** staging by publication is allowed, marked in
   the browser as weaker, only until D6 lands.
9. **The CLI's command group.** **Decided (not as first recommended):** `chisel control …` (`login`,
   `propose`, `sign`, `halt`, `enrol`), beside `chisel admin …`. The first recommendation was `chisel cp`;
   the maintainer chose the spelled-out name.
10. **Status report retention.** **Decided, as recommended:** 30 days of history by default, configurable
    per tenant.

## Consequences

- The GUI's MVP is a service a team can run in an afternoon, that holds no key and no secret, and that a
  fleet can lose without losing a node.
- Every node-facing byte is 0021's store protocol and every check is the node's, so the control plane adds a
  trust boundary for people (sign-in, tenancy, roles) and none for nodes.
- Operators need the CLI to sign in and to sign in the MVP. That is a real cost for browser-only viewers,
  paid down by C7.
- The service holds every tenant's fleet structure in the clear. Self-hosting removes the provider from that;
  a hosted variant must say so plainly.
- The MVP's date depends on the fleet slices (apply, D1 to D4, D6) more than on the control plane's own.
- New code: a Rust service with a database, an HTTP framework and sign-in, kept out of the tunnel's
  workspace; one hook slice in `chisel_rs`; a few `chisel control` commands; an extension to `chisel join`.

## Decision log

**2026-12-12, the maintainer's answers.** Numbered as in the pull request, beside this record's §13 number:

| PR | §13 | Question | Answer |
|---|---|---|---|
| 1 | 2 | where the code lives | as recommended: this repository, its own Cargo workspace at `apps/control-plane` |
| 2 | 6 | sign-in for the MVP | as recommended: SSH key or OpenSSH certificate through the CLI only |
| 3 | 7 | storage | as recommended: SQLite plus a blob directory behind a storage trait; SQLite is only the service's index and state, the model, bundles and releases stay JSON and on-disk forms as blobs, no wire format changes (§2.3, §5 clarified) |
| 4 | 8 | staging without D6 | as recommended: staging by publication until D6, marked weaker in the browser |
| 5 | 1 | a hosted control plane | as recommended: designed for, not built |
| 6 | 3 | may the control plane sign | as recommended: never |
| 7 | 4 | the model held in the clear | **open** at first (the maintainer asked what it means; §13 item 4 says it in plain words); then as recommended: held readable on the server |
| 8 | 5 | signing from a browser | as recommended: not now |
| 9 | 9 | the CLI's command group | **open** at first (the maintainer asked what `cp` stands for); then `chisel control`, the spelled-out alternative, not `chisel cp` |
| 10 | 10 | status report retention | as recommended: 30 days |

**2026-12-12, the two questions carried from 0010** (its revision 2's 9 and 10), both as recommended:

- **The MVP's exact scope:** slices C1 to C5 (§12), ending at a signed, staged rollout watched from a
  browser, with signing in the CLI. C6 (the carrier) to C10 (the hosted variant) come after it.
- **Where the candidate is compiled in the MVP:** by the service, for the preview and the checks (§2.5,
  option B). Nothing trusts that compile: every approver's CLI compiles again, and refuses a root it cannot
  reproduce, before it signs (§6.1).
