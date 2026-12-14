# 0015: Fleet admin, one identity administering many chisel nodes

Status: accepted (bead crs-rdqf, epic; it blocks crs-10g.8, the GUI). Design only: no code until
the child beads of "Implementation order" are cut. The maintainer answered all ten open questions
("Open questions and the maintainer's decisions"); the answers added §14 (auto-join), the per-node
overrides of §5, the node-side pull of §11, the consensus note of §10, the pushable listen
addresses of §6 and the "Names" table of §15.

Builds on [0005](0005-extension-mode.md) (`--extended`, capabilities, `name@domain` wire names),
[0006](0006-client-key-identity.md) (key identities, the per-identity ACL model),
[0011](0011-dynamic-mappings.md) (the allowlist, the client control surface, rate limits),
[0013](0013-reverse-vpn.md) (offers, reach rules, the policy file) and
[0014](0014-layer-2-vpn.md) (policy grammar for L2); the GUI of [0010](0010-gui.md) is its first
consumer. Go source references are relative to `upstream/chisel/`. Wire names are written
`<name>@D`, with the domain still the runtime one of 0005 §4.

## Context

A maintainer runs several chisel nodes: independent servers (some also clients of each other), on
separate hosts and networks, joined by a shared tunnel (chains, reverse VPN offers). Today each node
is configured on its own host: its own identities file, mapping allowlists, VPN allow and deny, offers
and reach rules. The maintainer wants:

- **one identity approved as admin on several nodes**, reaching each over chisel itself;
- **a GUI that maps the networks and nodes** and shows each node's running configuration;
- **one place to say what each node should run**, and a push of the dynamically settable parts to
  all of them.

Constraints that shape everything below:

1. **Nodes stay independent.** There is no central server and no cluster state. Every node decides
   for itself, with local files and flags, whether it has an admin and what the admin may do. A
   node with no admin configured behaves exactly as today (0005 §5: no flag, no change).
2. **Admin is an extension, never the default,** and never reachable from Go chisel peers.
3. **A stolen admin key controls the fleet.** That is the central risk; §10 and the threat model
   (4.9) treat it first, not last.
4. **Reuse, don't reinvent.** The thing an admin pushes is what a local operator already edits: the
   identities file (0006), whose fields 0011 and 0013 defined, and the policy file (0013 §3). The
   admin API is the control socket of 0011 §8, made remote and made signable.

## Decision

### 1. Principles

1. **Per node, opt in, twice.** A node needs a flag *and* an identity grant (§2). Either alone
   changes nothing.
2. **Desired state, not commands.** The admin pushes a complete, signed **bundle** (§5) of what a
   node's dynamic config should be; the node computes the difference. Pushing the same bundle twice
   is a no-op.
3. **The node's own ceiling wins.** Whatever a bundle says, the node's local, un-pushable
   **limits** (§6, §7) bound it. An admin cannot raise its own power, add admins or touch secrets.
4. **Every apply is atomic, reversible and audited on the node.** The admin's own log is not the
   evidence; the node's is.
5. **Read is cheaper than write.** Seeing a node's config (the GUI's map) needs a weaker grant than
   changing it.
6. **No new trust on the wire.** The admin channel is an ordinary SSH channel inside an ordinary
   authenticated session; bundle signatures add a second, independent proof, not a replacement.

### 2. How a node opts in

Two switches, both local to the node:

**The flag.** `--extended --admin`, on `chisel server` and on `chisel client` alike (open question 1;
role symmetry, [0017](0017-role-symmetry.md) §3.8): an accepting client takes `--accept` and `--admin` like a
server. `--admin-listen <addr>` **stays** beside it: an opt-in admin listener of the node's own, on a node of
either preset, for when no server or direct path is available (the third of the three remote routes of 0017
§3.7; the route through the session a node already holds is [0020](0020-admin-through-the-held-session.md), which adds
the `routes` field to the grant below). It implies `--admin`, and its
acceptor is the shared one of 0017 B5. Without either flag the node never offers the `admin`
capability, the identities file's `admin` field is **refused at load** ("admin is not enabled",
an error, not a silent ignore: 0006 §8), and the `admin@D` channel type is rejected. Env:
`CHISEL_ADMIN`.

**The grant.** A new field on the identity object (0006 §8's rule: one field per feature, deny by
default, unknown fields fail the load):

```json
{
  "ops-laptop": {
    "keys": ["ssh-ed25519 AAAA…"],
    "admin": {
      "role": "operator",
      "scopes": ["read", "plan", "apply"],
      "not_after": "2026-12-14T00:00:00Z",
      "signers": ["SHA256:…"],
      "approvals": 1
    }
  }
}
```

- `role`: `reader` (describe, config, audit, watch), `operator` (adds plan and apply within the
  limits of §6), or `owner` (adds changing the node's `admin-limits`, which is still a local-file
  operation in v1: open question 5). **Absent role = no admin.**
- `scopes`: which parts of the config the identity may touch (§6); absent means none.
- `not_after`: the grant expires by itself (§10). **Required for every role above `reader`**;
  a load without it fails. The maximum is bounded by the node's `--admin-max-grant` (default 30 days).
- `signers`: fingerprints of the keys whose signatures on a bundle this node accepts for this
  grant. They may differ from the login key (§10: a hardware key that touches only to sign).
- `approvals`: the number of **distinct** signers a bundle needs on this node (default 1;
  two-person approval is `2`).

Only **key identities** can be admins; password users never (0006 §8). An admin identity gets no
`remotes` implicitly: administering a node and tunnelling through it are separate grants.

The node logs at start, once per admin identity: its name, fingerprint, role, scopes, expiry. A
node with an admin that has no `not_after` or has expired logs a warning every hour.

### 3. Discovery and the topology model

**What the admin knows.** The admin keeps a **fleet file** on its own machine (never pushed; JSON,
like the identities file):

```json
{
  "fleet": "home",
  "nodes": {
    "gw-a": { "url": "https://gw-a.example:443", "fingerprint": "SHA256:…", "via": null },
    "lab-b": { "url": "http://10.9.0.2:8080", "fingerprint": "SHA256:…", "via": "gw-a" }
  }
}
```

A node is found only if it is in the file, with its pinned host-key fingerprint. **No auto-join:**
discovery fills in the map, it does not add trust. `via` names the node whose tunnel reaches this one
(a chain hop of 0012, or a reverse offer of 0013); the admin's client dials through it.

**What a node reports.** `describe` (§4) returns the node's **self-description**, from a new
`NodeInfo` the node can always build from its running state:

```json
{
  "node": "SHA256:…",           // host-key fingerprint: the stable node id
  "name": "gw-a",               // --admin-name, a label only
  "version": "0.4.0",
  "extensions": ["identity","mappings","vpn","vpn-offer"],
  "listen": ["0.0.0.0:443"],
  "networks": [
    { "kind": "vpn-pool", "cidr": "10.99.0.0/24", "clients": 3 },
    { "kind": "offer", "cidr": "192.168.1.0/24", "by": "lab-b-client" }
  ],
  "links": [
    { "to": "SHA256:…", "kind": "chain", "state": "up" },
    { "to": "SHA256:…", "kind": "reverse-offer", "state": "up" }
  ],
  "config": { "seq": 41, "hash": "sha256:…", "applied": "2026-12-07T10:01:00Z" },
  "limits": { "scopes": ["identities.vpn", "mappings"], "approvals": 1 }
}
```

**The model.** The admin builds a graph and hands it to the GUI as JSON: **Nodes** (id, name,
version, state), **Networks** (a CIDR with its owner node and kind), **Links** (node to node: chain,
reverse offer, shared VPN pool) and **Clients** (identity names seen on each node, never keys). A
node reporting a neighbour that is not in the fleet file produces a **hint** ("`lab-b` reports a
chain to an unknown node `SHA256:…`; add it?"), displayed in the GUI, never dialled.

**Overlaps.** Two networks with the same CIDR on different nodes are shown as a conflict (0013 §7's
overlap refusal is per node; the fleet view is where the cross-node overlap is visible).

### 4. The admin protocol

**Capability.** `"admin":[1]` in `ChiselRsExtensions.Offer` (0005 §2). The server puts it in `Accept`
only when:

- the node has `--admin` (§2);
- the session was authenticated by key (0006 §4);
- the identity has an `admin` grant that is not expired;
- (if the node was started with `--require-pq`, see §10) the key exchange was post-quantum hybrid.

Otherwise it leaves `admin` out, and the client's admin calls fail locally with
`Error::Admin(NotNegotiated(reason))`, with the reasons phrased like 0011 §2's. The `Accept` data
carries the identity's role and scopes so the GUI can grey out what it may not do before trying.

**Channel.** One extension channel type, `admin@D`, opened by the client; length-prefixed JSON frames
in both directions (the framing of 0011 §4: 4-byte length, one JSON object, 1 MiB cap, one request
in flight per channel, an `id` echoed in the answer). Operations:

| Op | Grant | Does |
|---|---|---|
| `describe` | reader | the `NodeInfo` of §3 |
| `config.get` | reader | the node's current **pushable config** (§6) as a bundle body, with `seq`, `hash` and generation list; secrets are never in it |
| `audit.get` | reader | the node's admin audit entries after a cursor (§9) |
| `watch` | reader | a stream of events: session up/down, config applied or rolled back, limit hits. Replaces polling |
| `plan` | operator | a signed bundle in, a **diff** and a verdict out. **Changes nothing**; counts toward the rate limit |
| `apply` | operator | a signed bundle in, with an optional `confirm_secs`; runs §8 |
| `confirm` | operator | within the window of an `apply`, keeps the new generation |
| `rollback` | operator | applies the previous generation (itself an audited apply) |

Refusals use 0011's error shape (`Denied`, `Invalid`, `Limit`, `RateLimited`, `Stale`,
`NeedApprovals`, `NotInScope`, `Conflict`), each with a stable code and a one-line reason that never
quotes a secret or another identity's key.

**Limits.** An admin session is rate-limited (token bucket, default 10 ops per minute for
`plan` and `apply`, reads unlimited but capped at one `watch` per session). One `apply` at a time per
node; a second is `Conflict`. A bundle is capped at 1 MiB. Admin sessions are logged on open and
close (§9).

**Reaching a node through others.** Nothing special: the admin's client dials `lab-b` through `gw-a`
as any chain (0012), so every hop authenticates and pins independently. The admin does **not**
relay: a bundle for `lab-b` is verified by `lab-b` itself, so `gw-a` cannot alter it (§5 signatures)
and, being a plain tunnel hop, cannot read it either.

### 5. Signed, versioned bundles, plan and diff

A **bundle** is one JSON document, signed:

```json
{
  "format": 1,
  "fleet": "home",
  "target": "SHA256:…",            // the node id this bundle is for (or "*": see below)
  "seq": 42,
  "prev": "sha256:…",              // hash of the bundle this one replaces
  "issued": "2026-12-07T10:00:00Z",
  "not_after": "2026-12-07T10:15:00Z",
  "config": { …the pushable config of §6… },
  "signatures": [ { "key": "SHA256:…", "sig": "…" } ]
}
```

- **Signature.** Each signature is an SSH signature (`SSHSIG`, ed25519 or, with hardware keys,
  ed25519-sk) over the canonical JSON of everything but `signatures`, in the namespace
  `chisel-fleet-bundle@D`, so the signature cannot be replayed as anything else. The node checks
  that each signer is in the grant's `signers` and that the count of **distinct** valid signers is
  at least `approvals` (§10 two-person).
- **Targeted.** `target` is the node's own id: a bundle signed for `gw-a` is refused by `lab-b`
  (`Invalid`). `"*"` is allowed only as a *template* the admin tool expands into one signed bundle
  per node; a node never accepts `"*"`. (Per-node bundles also mean a per-node difference is just a
  different `config`.)
- **One bundle with per-node overrides (decision, question 10).** Both forms are supported. A bundle may
  carry a shared `config` and an `overrides` object keyed by node id:
  `"overrides": {"SHA256:…": {…the pushable config of §6, as a patch…}}`. The signature covers the
  whole document, including every override, so no node can be given a different override from the
  one the signers saw. A node accepts it only if `target` is `"fleet"` (or its own id), reads its
  own entry, ignores the others, and applies `config` merged with that entry; **the merged result**
  goes through every check of §8 and the node's ceilings, and the plan the node returns shows the
  merged diff. The cost is that each node sees the other nodes' ids and overrides (no secrets: §6
  keeps those out of bundles, but the topology is visible), so the per-node form above stays the
  choice where nodes must not learn of each other. The admin tool can always expand an overrides
  bundle into per-node ones. As built (crs-rdqf.9.3): every key is a node id as OpenSSH prints it
  and every entry a patch object, at most 1024 of them, or the bundle is refused whole; a node takes
  the entry whose key is byte for byte its own id.
- **At scale (proposed).** For fleets too large to sign and push node by node, [0021](0021-fleet-config-distribution.md)
  proposes a third form, the **release**: one signature over a Merkle root of per-node views, with stores for the pull of §11.
- **Signed bytes.** What is signed is the canonical JSON above, whatever encoding a later version
  carries it in (question 7).
- **Versioned.** `seq` is monotonic per node and `prev` chains to what the node last applied, so a
  replayed old bundle is `Stale` and a bundle built on a different base is `Conflict` ("the node
  moved since you planned: re-plan"). `not_after` (default 15 minutes) stops a bundle queued while a
  node was unreachable (§11) from landing a week later.
- **Dry-run and diff.** `plan` runs the whole of §8's validation (signature, scope, ceiling,
  strict-grammar load into a *throwaway* index) and returns:

```json
{ "ok": true,
  "diff": [
    { "path": "identities.ops-laptop.mappings.max", "from": 10, "to": 5 },
    { "path": "vpn.allow", "add": ["10.99.0.0/24"] }
  ],
  "refused": [ { "path": "identities.new.vpn.allow", "reason": "outside node ceiling" } ],
  "needs": { "approvals": 2, "have": 1 },
  "effects": [ "closes 1 session: identity 'old' removed" ] }
```

The diff is computed **by the node** from its own state, so the GUI shows what will happen there,
not what the admin tool thinks. `effects` names consequences a person should see before pushing:
sessions that will close, mappings torn down, an offer that will be withdrawn.

### 6. What is pushable, and what stays local

**Pushable** (the node's *dynamic config*; each item has a scope, which an admin grant and the
node's limits both name):

| Scope | Content | Defined in |
|---|---|---|
| `identities` | the policy fields of identities that already exist on the node, by name (below); **never their keys** | 0006 |
| `identities.remotes` | the Go-compatible `remotes` allowlist per identity | 0006, Go |
| `identities.mappings` | the `mappings` allowlist, `max`, `rate` | 0011 §3 |
| `identities.vpn` | `vpn.allow`, `vpn.offer`, `reach`, `deny` | 0007, 0013 §3, §10 |
| `vpn` | the node-wide VPN allow and deny, pool-independent options | 0007, 0013 §10 |
| `policy` | the contents of the policy file (0013 §3) | 0013 |
| `extensions` | which extensions the node offers (a subset of what it was started with) | 0005 |
| `listen` | where the node listens: its own `--host` and `--port`, the SOCKS5 and offer-proxy binds (`--socks5`, `--vpn-offer-socks`, `--vpn-offer-http`), within `ceiling.listen_within` (§7) | 0011 §3, 0013 §5 |
| `forwards` | where things go: the node's fixed remotes and reverse binds, mapping destinations and the upstream it dials, within the ceiling | 0011 §3 |
| `limits.session` | per-session limits that exist as run-time knobs (`--mappings-max`, the token bucket) | 0011 §7 |

**Local only** (a bundle containing any of these is `Invalid`, not silently trimmed: a pushed secret
is a bug in the admin's tool):

- **Keys and secrets, all of them** (question 5: remote admins never change keys): the node's host
  key, **every identity's keys** (an identity's login and signing keys are set locally; a bundle
  can neither add nor change one, so a new user is a local edit), the **fleet trust anchor**
  (`--fleet-trust`) and signing keys (the grants' `signers`), TLS keys and certificates, `--auth`
  and authfile **passwords**, chain-file credentials, the admin's own key. A node's own secrets never leave it,
  and the admin never holds them.
- **Files, devices and TLS material**: `--tls-*` (key, certificate, CA paths), paths, the TUN device
  and helper settings, the L2 bridge (0014 §3). (Where a node *listens* and where things *go* are
  pushable now: the scopes `listen` and `forwards` above, decision of question 5.)
- **The admin set itself**: `--admin`, every identity's `admin` field and the node's `admin-limits`
  (§7, the ceiling included). An admin cannot add, remove or promote admins, itself included, and
  cannot lift a ceiling: **local-only in v1** (question 5; the maintainer may correct this reading).
  An identity's policy fields are pushable; the `admin` field of that identity is **not**.
- **Extension feature flags that grant a privilege class**: `--vpn` and `--vpn-l2` as such. The
  admin may *narrow* what the node offers, but starting a privileged feature is local.

The rule of thumb, which the loader enforces: **a bundle can only produce a configuration the node's
local ceiling would have accepted from its own files, and can never produce one the node could not
reload from disk.** To make this true by construction, the apply writes the new config as the same
files the node loads today (§8) and runs the same strict loader.

**Listen addresses and the confirm window.** A push may change a listen address the admin session
itself rides on (the node's `--host` or `--port`), which is how a node gets lost. So an apply whose
diff touches the `listen` scope, or removes or narrows the identity the session logged in as, **must**
carry a confirm window (§8): `confirm_secs` is then at least 60 whatever the request says, the node
keeps the previous generation, and it rolls back unless a `confirm` arrives **on a session over
the new address**. The confirm is thus the proof that the admin can still reach the node where it
now listens. The node also checks that a pushed address lies within `ceiling.listen_within` (§7),
and a refused bind (in use, privileged without the ceiling's say) fails the apply with nothing changed.

**Merging with local config.** The node's pushable config is split from local config by file: the
pushed material lives in a node-managed `fleet.d/` (`identities.fleet.json`, `policy.fleet`). Local
edits in the node's own identities file and policy file keep working. Because keys are local, an
entry in `identities.fleet.json` is a **policy overlay for an identity that exists locally**, by name;
a name with no local entry is refused (`Conflict`, naming it), and where a policy field is in both,
the **local** one wins. So a node can always hold back an identity's policy from the fleet by
writing it locally.

### 7. Per-node consent and limits

The grant (§2) says who; the **node limits** say how far, and live only on the node, in a file the
admin cannot push (`--admin-limits <file>`, same loader and `0600` rule as the identities file):

```json
{
  "scopes": ["identities.vpn", "identities.mappings", "policy"],
  "ceiling": {
    "vpn_allow_within": ["10.0.0.0/8", "192.168.0.0/16"],
    "listen_within": ["10.0.0.0/8", "127.0.0.0/8"],
    "listen_ports": "1024-65535",
    "mappings_max": 20,
    "never_internal": true
  },
  "approvals": 1,
  "apply": "auto",
  "max_grant_days": 7
}
```

- **`scopes`**: the most the node will let any admin change. An admin grant's scopes are
  intersected with this. Default when the file is absent but `--admin` is set: `["identities.vpn",
  "identities.mappings", "policy"]`, *not* `identities.remotes`, `listen` or `forwards` (an admin
  gets those only by the node's explicit `scopes`).
- **`ceiling`**: bounds on what the pushed policy may grant: which CIDRs a pushed `vpn.allow` must
  lie within, a cap on `mappings.max`, which addresses and ports a pushed `listen` may bind (`listen_within`, `listen_ports`), whether the internal-address refusal of 0011 can be lifted.
  Checked on the **result** of the merge, not the diff, so two small pushes cannot add up past it.
- **`approvals`**: a floor for the number of distinct signers, raising whatever the grant asked.
- **`apply`**: `"auto"` (apply when verified) or `"local-approval"`: the node **holds** a verified
  bundle as *pending* and applies it only when its local operator runs `chisel admin accept`
  (or a second admin signs, §10). This is the per-node consent for nodes whose owner does not want
  remote writes without a human on the host. `watch` shows `pending`.
- **`max_grant_days`**: the longest `not_after` the node accepts on any admin grant.
- **Local kill switch.** `chisel admin freeze` (and `SIGUSR1`, `--admin-freeze-file`) makes the node
  refuse every `apply` at once, leaving reads on, and `chisel admin revoke <identity>` removes a
  grant by editing the file the node loads. Both are local acts and need no admin.

### 8. Atomic apply, confirm and rollback

`apply` runs these steps; any failure aborts with nothing changed:

1. **Verify.** Signature(s), `target`, `seq` and `prev`, `not_after`, signer count against
   `approvals` (grant and limits), the grant's expiry and scopes, the node's `freeze`.
2. **Authorise the diff.** Every changed path is inside the admin's scope ∩ the node's scopes.
3. **Build** the candidate config into a *new generation directory* (`fleet.d/gen-<seq>/`), run it
   through the **same strict loader** as a start or a `SIGHUP` (0006 §5), and check the node's
   ceilings on the merged result.
4. **Swap.** Atomically repoint `fleet.d/current` (a rename of a symlink, or the generation
   number in one small file replaced with `rename(2)`) and swap the in-memory index in one step
   (an `Arc` replacement, the mechanism of a reload). Sessions of removed or narrowed identities
   are closed by the reload, as for a revoked key (0006 §5); mappings and offers outside the new
   policy are torn down with 0011 §5's order.
5. **Confirm window.** If the request carried `confirm_secs` (default 60 when the bundle changes
   any `identities.*` that could cut the admin off; 0 otherwise), the node keeps the **previous**
   generation, and rolls back to it unless a `confirm` arrives on a session of the same identity
   before the window closes. A bundle that locks the admin out cannot be confirmed, so it undoes
   itself: the same idea as `commit confirmed` on a router.
6. **Record** the result in the audit (§9) and emit a `watch` event.

**Rollback.** The node keeps the last `K` generations (default 5), each with its bundle and
signatures. `rollback` re-applies the previous one as a new `seq`, signed by the requester, so the
trail never loses a step (it is not a file restore that hides itself). A failed *step 4*
(a half-applied reload is a bug, not a state) restores the previous generation and logs the cause;
the loader's check in step 3 makes that path a safety net, not a normal one.

**Consistency across a restart.** A node that dies between steps 3 and 4 starts on the old
generation (`current` was not yet repointed); between 4 and 5, on the new one with an unconfirmed
flag, which is treated as a window that has expired: it rolls back at start. This is tested by
killing the node at each step (§13).

### 9. Audit on every node

The node writes **admin audit** entries to its own log, always, and also appends them to a local
file (`--admin-audit <file>`, append-only, `0600`; default beside the identities file):

- session open and close: identity, key fingerprint, role, remote address, whether PQ was used;
- every op and its result, including refusals and rate-limit hits: op, identity, fingerprint;
- every `plan` and `apply`: bundle `seq`, `hash`, signer fingerprints, the diff paths (not values
  of secrets, which cannot occur), the verdict, the generation produced;
- confirm, rollback and auto-rollback, freeze and revoke (local acts too).

This extends 0006 §8 ("every grant and refusal of an extension feature is logged") and the audit
writer of 0011. `audit.get` returns the entries after a cursor, readable by `reader`. The audit
file is **not** pushable and not editable through the API; an admin cannot clear its own trail. A
node may forward its audit to syslog by a local flag, so a stolen key that also owns the host
cannot rewrite history already shipped (out of scope otherwise: a compromised host owns its logs).

### 10. The threat model: a stolen admin key controls the fleet

An admin key that can push to every node is the highest-value credential in the system. The design
does not rely on it being safe; it bounds what its theft is worth and makes it expire. The layers,
from cheapest to strongest, with what each costs:

1. **Short-lived grants (v1, required).** Every grant above `reader` has `not_after`; the node's
   `max_grant_days` caps it. An operator re-issues grants by editing each node's identities file,
   or, better, uses **SSH certificates** (open question 3, v2): one fleet signing key signs a login
   certificate valid for hours, and nodes trust the CA key plus the principal name instead of a
   list of long-lived keys. A stolen certificate dies on its own.
2. **A separate signing key (v1).** Login proves *who is connected*; the bundle signature proves
   *who approved this exact change*. `signers` lets them be different keys: the login key sits on
   the laptop, the signing key on a **hardware token** (FIDO2 `ed25519-sk`, touch to sign). Malware
   with the login key and no token can read, plan and not apply.
3. **Hardware keys (v1 for signing; v2 for login).** `ed25519-sk` signatures are accepted for
   bundles when the SSH library (the patched russh of `vendor/russh`) verifies the format; if it
   does not at v1, the first child bead adds the verify path for `sk-ssh-ed25519@openssh.com`
   signatures (a pure verify, no device access on the node: the *admin* touches, the node only
   checks).
4. **Two-person approval (v1 format, v1 default 1).** `approvals: N` needs N distinct valid signers
   on one bundle. The admin tool collects signatures offline (a bundle file passed around, or the
   GUI's "co-sign" view); the node verifies them all. A node whose owner wants it can set the floor
   to 2 in `admin-limits`, so even a stolen key alone changes nothing there. Costs: a push takes two
   people.
5. **`--require-pq` (crs-nuc5).** A node started with `--require-pq` (the post-quantum hybrid key
   exchange requirement of crs-nuc5) refuses the `admin` capability on a session that did not
   negotiate it, so a recorded admin session cannot be decrypted later and an admin key cannot be
   recovered from captured traffic by a quantum attacker. Admin is the right first feature to make
   it mandatory for: few sessions, high value. (This record depends on crs-nuc5's final name and
   semantics; the admin check is a one-line condition on the session's key-exchange result.)
6. **Blast-radius limits (v1, required).** Node ceilings (§7), the default scopes without
   `identities` and `identities.remotes`, per-op rate limits, one apply at a time, and **waves** in
   the admin tool (§11): a push to many nodes goes to one canary first and stops on failure.
7. **Local last word (v1).** `apply: "local-approval"`, `freeze` and `revoke` (§7) work with no
   cooperation from the admin and cannot be undone by it.
8. **Detection (v1).** Audit on every node (§9), the `watch` stream, and a log line at warning
   level for any admin session from an address not seen before.

9. **M-of-N signing, not consensus.** A stolen key is a *valid* signer, so making a group of
   replicas agree does not help: with Raft (or Paxos) a client that presents the stolen key gets its
   command committed and every replica applies it, because consensus protects against **failed or
   partitioned replicas**, not against a **properly authorised but malicious writer**. It would also
   add a quorum of admin servers to run, a new availability dependency and a second place where
   policy lives, none of which the nodes' own ceilings need. What does help is requiring
   **independent** keys: `approvals: N` (layer 4) needs N distinct signers on one bundle, so one stolen
   key changes nothing on a node whose floor is 2. The signers should be on separate devices and,
   where the owner wants it, held by separate people. It is a signature threshold each node checks
   itself, with no coordination between nodes.

**What a stolen key still does** (accepted; see threat-model T-FLEET-1): with a valid login *and*
signing key, inside its scopes and each node's ceiling, until `not_after` or a local revoke, it can
change policy on every node it has a grant on. It **cannot**: read a secret, change a key (host, identity, trust anchor), bind a listener
outside the node's `listen_within`, add or promote an admin, lift a node's ceiling, edit the audit, or act on a node it has no grant
on. A stolen **enrolment token** or **fleet CA key** (§14) adds two doors, bounded the same way;
§14.6 lists what each is worth. The single most important mitigation is therefore that
**different nodes carry different grants and ceilings**: a fleet-wide admin is a choice, not the default, and the GUI shows
"this key is admin on N nodes" as a risk figure (open question 2).

### 11. Unreachable nodes, and pushing to many

- **Per-node, independent.** A push is N independent `plan`/`apply` conversations. There is no
  distributed transaction: partial success is a normal state, shown as such (`applied`, `pending`,
  `unreachable`, `refused`, `rolled-back`).
- **Queue with expiry.** The admin tool keeps an unsent bundle for an unreachable node and retries
  with back-off, but a bundle's `not_after` (§5) bounds how long it may sit; after it the tool
  asks for a re-plan against the node's *current* state rather than applying something stale.
- **Waves.** `push --waves 1,3,rest --stop-on-failure`: one canary, then three, then the rest;
  each wave waits for its nodes to `confirm`. A failure or a rollback stops the later waves.
- **Reach-through-self.** If node B is reachable only through node A and the push to A would cut
  that path, the tool orders the push (B first, A last) and uses the confirm window on A; the
  topology of §3 is what makes the order computable.
- **Drift.** The fleet view shows each node's `config.hash` against the bundle the admin last
  pushed. A node whose config was changed locally shows **drifted**; the admin chooses to re-push
  or to adopt the node's config as the new base (`config.get` becomes the next `plan`'s `prev`).
  The admin never silently overwrites local changes: the `prev` check of §5 says so.
- **Node-side pull, a per-node setting (decision, question 6).** Push stays the default. A node
  whose operator wants it may *also* fetch its bundle: `pull` in `admin-limits` (local, never
  pushable) names the admin `endpoint` (the address of an accepting node), its pinned host key
  `fingerprint`, the interval `every` (default 5 minutes, from 30 seconds to 24 hours), the `fleet`
  id and the `identity`: the local admin identity whose live operator or owner grant the pull applies
  under, read again before every fetch and again before the apply. The node dials out over the generic
  dial path (`--dial` on a server, 0017 B5; there is no second one for admin), authenticates with its own node key, and asks the admin side for the newest
  bundle for its id, saying what it has in force so the admin side can answer "nothing new". It
  treats the result **like a pushed one**: the same signatures, `target`, `seq`, `prev`,
  `not_after`, scopes, ceilings, freeze and `local-approval` of §8, and a release must be for the
  pull's fleet. The fetch writes into a sink the node bounds, so an endpoint cannot make it hold more
  than the largest document it reads. **One deviation, the confirm window:** a pull has no session to
  confirm from, so a change that would need a confirm (§8: one that may cut the admin off) is refused,
  and a pulled bundle held for local approval keeps that rule at its accept. The pull-side confirm
  window is decision 0021 §6's (D6). The channel proves nothing about the content: a hostile or
  stolen admin endpoint can withhold a bundle or serve an old one (`Stale`), never a forged one. A
  pulling node needs no inbound path, which is its use (nodes behind NAT); a node without `pull`
  never contacts an admin. The audit records `via: pull` with the identity, endpoint and
  fingerprint, and a refusal that repeats unchanged once.

### 12. What the GUI needs from the API

The GUI (0010, crs-10g.8) drives the **admin API through the embedding API**, like the rest of the
app (0010 §4), not through a new server. The additions to `chisel_rs`:

```rust
pub struct Fleet { /* fleet file, pinned nodes, per-node client handles */ }

impl Fleet {
    pub fn load(path: &Path) -> Result<Fleet, Error>;
    pub async fn topology(&self) -> Topology;                  // §3: nodes, networks, links, hints
    pub async fn describe(&self, node: &NodeId) -> Result<NodeInfo, Error>;
    pub async fn config(&self, node: &NodeId) -> Result<NodeConfig, Error>;
    pub async fn plan(&self, node: &NodeId, desired: &NodeConfig) -> Result<Plan, Error>;
    pub async fn push(&self, desired: &BTreeMap<NodeId, NodeConfig>, opts: PushOptions)
        -> impl Stream<Item = PushEvent>;                      // waves, progress, per-node results
    pub fn watch(&self) -> impl Stream<Item = FleetEvent>;
    pub async fn rollback(&self, node: &NodeId) -> Result<PushEvent, Error>;
}
```

All types `#[non_exhaustive]`, serialisable, additive under 0004's semver rules. The same operations
are served on the control socket (0011 §8) as newline-delimited JSON so the CLI (`chisel admin
describe|plan|push|rollback|watch`) and the GUI's local control protocol share one implementation.

The GUI's **views**, each served by the above:

1. **Map**: the graph (nodes, networks, links, hints, overlap conflicts), live state from `watch`.
2. **Node**: `describe` and `config.get` rendered read-only, with the audit tail and generations.
3. **Edit and push**: the desired config per node (or a shared template with per-node overrides),
   a **plan view** that shows the node's own diff and `effects`, co-signing, waves, and per-node
   progress with a visible confirm countdown and a rollback button.
4. **Risk**: grants (which identity is admin where, expiry, approvals), drift, unreachable nodes.

The GUI never holds private keys: signing is a call to the platform key store, an SSH agent or a
hardware token behind a small `Signer` trait (the same seam 0010 §5 uses for the client key).

### 13. Test plan

Every row is a test in the bead that builds it; a test that needs a real network stays a unit or
loopback test.

| Area | Tests |
|---|---|
| Opt-in | no `--admin` → `admin` not offered, field refused at load; password user never; expired grant not offered; `reader` cannot `plan` |
| Bundle | canonical JSON is byte-stable (golden fixtures in `fixtures/`); signature round-trips across the Rust verify and `ssh-keygen -Y verify` (the interoperability check); wrong `target`, replayed `seq`, expired `not_after`, duplicate signer counted once, a signer not in the grant refused |
| Scope and ceiling | an out-of-scope path, a pushed secret, an `admin` field, a result outside `vpn_allow_within`, a name clash with a local identity: each refused with its code; two small pushes cannot exceed a ceiling |
| Diff | `plan` changes nothing (index and files byte-identical before and after); the diff equals the changes `apply` makes |
| Apply | the new generation is exactly what a restart would load; sessions of a removed identity close; a mapping outside the new policy is torn down |
| Atomicity | kill the node at each step of §8: it restarts on a valid generation, the unconfirmed one rolls back |
| Confirm | a bundle that removes the admin's own access rolls back by itself; a late `confirm` is `Stale` |
| Limits | rate limit, one apply at a time, 1 MiB cap, `freeze`, `revoke`, `local-approval` pending then `accept` |
| Audit | every op and refusal has an entry with identity and fingerprint, none with a secret (a log-hygiene test as for crs-wwxa.12) |
| Fleet | an unreachable node queues and expires; waves stop at a failed canary; the push order through `via` is computed; drift is detected |
| Per-node overrides | a bundle with `overrides` applies only the node's own entry, the signature covers the others, the merged result meets the ceilings, and a tampered override fails the signature |
| Pull | a pulling node applies a fetched bundle only under the same checks as a push; a hostile endpoint serving an old or forged bundle is `Stale` or `Invalid`; a node without `pull` never dials out |
| Auto-join | no `--fleet-join` or admin-side `--fleet-accept-auto-join` off: refused; a token works once, expires, is bound to its node name and is revocable; a CA certificate is checked for principal, validity and KRL; the grant is clamped by `join_role`, `join_max_days` and the ceilings and never `owner`; both audits record the join and the refusals; no secret in a log |
| Go parity | a Go chisel client or server is unaffected; no `admin` offer in a non-`--extended` session (0005 §5) |
| Conformance | rows for the rust-rust combo only, added to the expectations file in sorted order |

### 14. Auto-join: a node enrols itself in a fleet (decision, question 2)

Per-node grants (§2) stay the rule, and **nothing makes a fleet-wide grant the default**. Auto-join
removes the manual step of editing each node's identities file: the node's operator opts in
locally, and the admin side, if it has chosen to, enrols the node. It is two opt-ins, one on each
side, plus a credential.

An enrolment is an ordinary session that the node dials: on a server preset it uses the same generic dial path
as the pull of §11 (0017 §3.8).

**14.1 The node's opt-in (local).** The node's operator starts it with
`--fleet-join <fleet-id>` and a **trust anchor**, `--fleet-trust <file>`: the fleet admin's
public key, or a **fleet CA** public key (an SSH CA, as in question 3's v2). Env:
`CHISEL_FLEET_JOIN` and `CHISEL_FLEET_TRUST`. `--fleet-join` is the node's local consent, like `--admin` (§2), and implies
it; without it a node never joins, whatever a credential says. Further local settings, in the same
file as `admin-limits` and never pushable:

- `join_role`: the most the node grants a joined admin: `reader` (default) or `operator`. Never
  `owner`, in any version, however question 5 is answered.
- `join_max_days`: the longest grant a join may create; the smaller of this and `max_grant_days`
  applies (default 7).
- `join_scopes`: intersected with `scopes` of §7; by default the §7 defaults.

**14.2 The admin side's opt-in (off by default).** The process that serves the fleet (the admin
tool in service mode) takes `--fleet-accept-auto-join`, beside the node's `--fleet-join` and
`--fleet-trust`; the fleet file keeps it as `accept_auto_join` (default `false`). Without it, a join
attempt is refused and logged. With it, the admin side listens for enrolments, which are ordinary
authenticated sessions of a new kind (`fleet-join@D`), and enrols a node that presents valid join
credentials. It can be limited: `--fleet-max-nodes N`, `--fleet-join-from <cidr>` (a source
address range), `--fleet-join-credentials token,cert` (the credential types accepted), and
`--fleet-join-confirm` (hold each new node as *pending* until a person accepts it in the CLI or
GUI). The fleet file keys are `max_nodes`, `join_from`, `join_credentials` and `join_confirm`.

**14.3 Join credentials: one of two.**

1. **A one-time enrolment token.** The admin mints it (`chisel admin token create --fleet
   home --node-name gw-b --ttl 15m`): 256 random bits, shown once. The admin side stores only its
   hash, its expiry, the optional node name it is bound to and its state. It is **single use**: the
   first valid presentation consumes it atomically, and a second is refused and audited. Its
   lifetime defaults to 15 minutes, with a maximum of 24 hours (a longer `--ttl` is refused; the subcommand's options are not prefixed, like `chisel mapping add --replace`). It
   travels only inside the authenticated, encrypted session, is read by the node from a file or
   standard input (never argv, never logged), and can be revoked early (`token revoke`).
2. **A node key signed by the fleet CA.** The node has a host key; the CA signs an SSH certificate
   for it with the principal `<fleet-id>/<node-name>` and a validity of days at most. The node
   presents the certificate and proves the key, so the admin side keeps **no per-node state** and
   needs no token. Revocation is by expiry or by the CA's revocation list (a KRL file the admin side
   loads); there is no OCSP (the argument of 0006 §11.3 applies).

The node authenticates the admin by the trust anchor: the admin's key signs the enrolment answer
(or presents a certificate from the CA). A node never joins an admin it cannot verify.

**14.4 What a join gives.** On success the node writes a grant for the **fleet admin identity** (the
anchor's key, or the CA principal) into a **local** file it owns (`joined.fleet.json`, mode `0600`,
loaded like the identities file, marked `source: join`). Its role is `join_role`, its scopes are
`join_scopes` ∩ §7, its `not_after` is now + `join_max_days` (never later than `max_grant_days`), its
`signers` the anchor's key, and `approvals` the floor of §7. **A join never raises a limit, adds a
second admin, changes `admin-limits`, or grants more than the node's own settings allow**: the
ceilings of §7, the local-only list of §6 and question 5's answer, whatever it is, are untouched by
it. The grant expires by itself; the admin renews it by enrolling again (a new token or certificate).

**14.5 Revocation.** On the node: `chisel admin revoke <identity>` (a joined grant is an identity
like any other), `freeze`, removing `--fleet-join` (the joined grants are dropped at the next start
or reload), or expiry. On the admin side: `chisel admin remove <node>`, `chisel admin token revoke`, a KRL entry or
retiring the CA. Revoking the admin on a node is local and immediate, whoever joined it.

**14.6 What a theft is worth.**

| Stolen | What an attacker gets | Bounded by |
|---|---|---|
| An unused enrolment token | enrols a node of its own, if the admin side accepts auto-join: the fleet sees a fake node, and the bundles for it (its own config, no secrets) go to the attacker | single use, a 15-minute default life, the bound node name, `--fleet-max-nodes`, `--fleet-join-from`, `confirm` for a human check, and the admin tool pinning the node's key after the join (T-FLEET-2) |
| A used or expired token | nothing | consumed or expired; replays are refused and audited |
| The **fleet CA key** | login certificates for the fleet admin principal on every node that anchors that CA, and node certificates for fake nodes | the node's `join_role` and `join_max_days`, §7 ceilings and default scopes, `approvals` (a certificate gives a login, not a bundle signature: signers stay separate keys), a short certificate validity, an offline or hardware-held CA, a KRL, local `freeze` and `revoke` |
| The admin's anchor key (no CA) | what a stolen admin key is worth (§10) | the layers of §10 |

That is why the CA is **never** the key that signs bundles.

**14.7 Audit, both sides.** The admin side logs each enrolment (credential type and id, never the
secret; the token's hash prefix; the node id and address; the result) and each refusal in its own
append-only audit. The node logs, in the audit of §9, `join` (fleet id, anchor fingerprint,
credential type, role, scopes, `not_after`), each refusal with its reason, and the later admin
sessions as for any admin, with `source: join`. A joined grant shows in the node's startup lines
like any other admin grant, so a person reading the log sees who may administer it and until when.

**14.8 With the node's local ceilings (question 5).** Auto-join creates a grant and nothing else.
The ceilings, limits, `local-approval`, `freeze` and `revoke` of §7 are local files a join cannot
write, so a node that joined is as protected as one with a hand-written grant: an admin can push only
what the node's ceiling accepts, and the owner's last word stays local. If the maintainer later
lets an owner change limits remotely (question 5), the join grant still cannot be `owner`, and the
change still needs two-person approval and the node's own floor.

**14.9 As built (crs-rdqf.9.1, token credential).** Where the first build differs from the above:

- **The accepting side is a `chisel server`** with `--fleet-tokens <file>` (the token store) and
  `--fleet-accept-auto-join`, since there is no admin service process yet. The settings of §14.2 are
  its flags only: the fleet-file keys (`accept_auto_join`, `max_nodes`, `join_from`,
  `join_credentials`, `join_confirm`) are not read yet. Its audit is `<tokens>.admin-audit.jsonl`. It needs
  no `--admin`: it grants nothing on itself. `chisel admin token create` needs the admin's private
  key on the host that holds the store.
- **The token is signed by the anchor key** (SSHSIG, namespace `chisel-fleet-join@<domain>`) over its
  claims: the accepting node's URL and host-key pin, the domain, fleet, node name, role and expiry. The
  node verifies it against `--fleet-trust` before it sends anything, then pins the accepting node's
  host key from the token; this replaces the admin signing the enrolment answer, so the accepting node
  never holds the admin's key, only token hashes (accepted in the review of PR 464). The token is
  `chisel-fleet-1:` and base64url JSON.
- **The token is bound to a role** as well, `reader` by default and `operator` at most; the node grants
  the lower of it and `join_role`, and re-bounds the grant by its current limits at every use.
- **`chisel admin token create`** takes `--node-name`, `--role`, `--ttl`, `--tokens`, `--url`,
  `--fingerprint` and `--out` (a private file: the token is never printed), with the fleet from the
  global `--fleet` file and the signing key from `--key`. `token list` and `token accept <node>` (for
  `--fleet-join-confirm`) are added; `token revoke` takes a node name or a token id.
- **The node enrols at start** from `--fleet-join-token <file|->`, never argv. A node that already
  holds a valid joined grant keeps it without reading the token, and a refused enrolment is logged
  and audited without stopping the start. The grant is loaded as the identity `fleet-<fleet>`; a
  local identity of that name refuses the join, naming it.
- **`fleet-join@D` is shared with §16's invites**: one request name, and the server routes a
  `chisel-join` sign-in by which store knows the secret.
- **Each source address** may try 10 enrolments a minute.

Not built yet: pinning a joined node into the admin's fleet file, `chisel admin remove`, and a client
node joining (0017 §3.8). The CA credential is §14.10.

**14.10 As built (crs-rdqf.9.2, CA certificate credential).** Credential 2 reuses all of §14.9: the
accepting server, the store, the rate limit, the audit, the joined grant and its re-bounding. Where it
differs:

- **The certificates are OpenSSH certificates.** A node holds a **host** certificate for its own host
  key with the principal `<fleet>/<node>`; the accepting server holds a host certificate with the
  principal `<fleet>`; an admin logs in to a CA-joined node with a **user** certificate for an Ed25519
  key with the principal `<fleet>`. A certificate is checked for the exact CA, the type, the principal
  (exactly, one per fleet), no critical option, a non-zero serial (a KRL revokes nothing by serial 0,
  which `ssh-keygen -s` issues by default), and its window: at most 31 days long, with 60 s of skew for
  one not yet valid. Over SSH, russh checks the window itself without skew, so certificates are issued
  with a backdated start (`-V -5m:+Nd`) rather than a skew patch (the review of PR 467).
- **The accepting server** takes certificates under `--fleet-join-credentials cert`, with
  `--fleet-join-ca` (the CA's public key) and `--fleet-join-host-cert` (its own certificate, sent in the
  answer as `cert`), and optionally `--fleet-krl`. The node signs in as `chisel-join` by its host
  certificate, checked at sign-in. The admin side keeps no per-node credential, but it records each
  certificate node in the token store's node list (no token), so that `max_nodes`, the key pin
  (T-FLEET-2), `join_confirm` and a rejoin's slot work as they do for a token.
- **The node** marks its `--fleet-trust` anchor as a CA with a `cert-authority <key>` line and enrols
  from `--fleet-join-cert` and `--fleet-join-url`; a token and a certificate together are refused. It
  pins no fingerprint: it trusts the answer only when it carries a host certificate from the CA for
  `<fleet>` that certifies the host key the handshake reached. This replaces §14.4's signed answer, as
  the token's pin did.
- **A CA grant has no bundle signer** (`joined.fleet.json` `ca: true`): §14.6's "a certificate gives a
  login, never a bundle signature" is enforced by the node. A CA-joined node learns no bundle signer at
  join, so it cannot apply a bundle until one is configured (follow-on). The raw CA key cannot sign in.
- **Revocation** is by expiry or a KRL (`ssh-keygen -k`, format version 1, at most 1 MiB). A signed KRL
  is refused, as is anything malformed; the file is read at every check, and an unreadable one refuses
  every certificate. `--fleet-krl` serves both sides: on the accepting server it refuses node
  certificates, and on a joined node (with `--fleet-join`) it refuses admin login certificates, each
  refusal audited, so a leaked admin certificate is revoked on the node rather than by dropping the
  grant (§14.6, §17).
- **A certificate admin session ends with its certificate**: its live grant ends no later than the
  certificate's `valid_before`, so an open admin channel closes then and no new one is admitted.
- **The CA is an Ed25519 key** (or `sk-ssh-ed25519`).
- **Server-role nodes only**, as in §14.9: client admin hosting is crs-099z.

Not built yet: `chisel admin` logging in by certificate (it signs in by key), the fleet-file keys for
the CA settings, KRL signatures, and how a CA-joined node learns its bundle signers.

### 15. Names

Every new flag and key follows what exists: **flags** are kebab-case long options grouped by a
prefix (`--vpn-offer-consumers`, `--extension-domain`, `--require-pq`), here `--admin-*` and
`--fleet-*`; **environment variables** are `CHISEL_` plus the flag in capitals; **JSON keys** are
lowercase words, with `snake_case` for more than one (`skip_verify`, `auth_env`, as in the chain
file), and the key of a flag's setting in a file is the flag without its prefix, with
underscores; **files** a node manages are `<what>.fleet.<ext>` in `fleet.d/` (as `identities.fleet.json`
and `policy.fleet`); **wire names** are `name@D` (0005 §4).

| Name | Kind | Where | Meaning |
|---|---|---|---|
| `--admin` | flag | node | the node's opt-in (§2), on a server or a client; env `CHISEL_ADMIN` |
| `--admin-listen <addr>` | flag | node | an opt-in admin listener of the node's own (§2, 0017 §3.7); implies `--admin` |
| `--admin-limits <file>` | flag | node | the local limits file (§7) |
| `--admin-max-grant <days>` | flag | node | longest `not_after` accepted (default 30); file key `max_grant_days` |
| `--admin-freeze-file <path>` | flag | node | a file whose presence freezes every apply (§7) |
| `--admin-audit <file>` | flag | node | the admin audit file (§9) |
| `--admin-name <label>` | flag | node | a display label in `describe` (§3) |
| `--fleet-join <fleet-id>` | flag | node | the node's opt-in to auto-join (§14.1); env `CHISEL_FLEET_JOIN` |
| `--fleet-trust <file>` | flag | node | the trust anchor: the admin's public key or a fleet CA; env `CHISEL_FLEET_TRUST` |
| `--fleet-accept-auto-join` | flag | admin side | accept enrolments (§14.2), off by default; file key `accept_auto_join` |
| `--fleet-max-nodes <n>` | flag | admin side | at most n joined nodes; file key `max_nodes` |
| `--fleet-join-from <cidr>` | flag | admin side | accept enrolments only from these addresses; file key `join_from` |
| `--fleet-join-credentials <list>` | flag | admin side | `token`, `cert` or both; file key `join_credentials` |
| `--fleet-join-confirm` | flag | admin side | hold each new node as pending; file key `join_confirm` |
| `--fleet-tokens <file>` | flag | admin side | the enrolment token store (§14.9) |
| `--fleet-join-token <file\|->` | flag | node | enrol at start with this token (§14.9) |
| `chisel-fleet-join@D` | namespace | SSHSIG | the enrolment token signature namespace (§14.9) |
| `chisel admin <sub>` | subcommands | any | `plan`, `apply`, `accept`, `freeze`, `revoke`, `remove`, `token create`, `token revoke`, `rollback`; their options are unprefixed, like `chisel mapping add --replace` |
| identity `admin` | key | identities file | `role`, `scopes`, `not_after`, `signers`, `approvals` (§2) |
| limits file | keys | `admin-limits` | `scopes`, `ceiling` (`vpn_allow_within`, `listen_within`, `listen_ports`, `mappings_max`, `never_internal`), `approvals`, `apply`, `max_grant_days`, `pull` (`endpoint`, `fingerprint`, `every`, `fleet`, `identity`), `join_role`, `join_max_days`, `join_scopes` (§7, §11, §14) |
| bundle | keys | signed JSON | `format`, `fleet`, `target`, `seq`, `prev`, `issued`, `not_after`, `config`, `overrides`, `signatures` (`key`, `sig`) (§5) |
| scopes | strings | grants, limits | `identities`, `identities.remotes`, `identities.mappings`, `identities.vpn`, `vpn`, `policy`, `extensions`, `listen`, `forwards`, `limits.session` (§6) |
| `fleet.d/` | directory | node | `identities.fleet.json`, `policy.fleet`, `joined.fleet.json`, `gen-<seq>/`, `current` (§6, §8, §14) |
| `admin@D`, `fleet-join@D` | wire names | SSH | the admin channel and the enrolment session |
| `chisel-fleet-bundle@D` | namespace | SSHSIG | the bundle signature namespace (§5) |

### 16. Invite and join: a new box enrols its key (crs-daw6, v0.4.1)

§14 enrols a node so that a fleet admin may manage it. The same token also solves the first,
smaller problem: **a new box needs an identity on a server**, today a copied public key and a
hand-written `identities.json`. This is built first, in v0.4.1, and it is the enrolment-token
design of §14.3, not a second one.

**Two opt-ins, off by default.** The server runs with `--invites <file>` (needs `--extended`,
`--extension-domain` and `--identities`). Without it nothing changes. The operator then runs
`chisel invite <name>`, which prints one line, `chisel join <token>`.

**The token** is `chisel-join-1:` and the base64url of `{"url","fingerprint","domain","secret"}`:
the server's public URL, its host key fingerprint (so the node pins before it sends anything), the
extension domain and a 256-bit secret. **It carries no grant.** As in §14.3, the server stores only
the secret's SHA-256, its expiry and the name it is bound to; it is single use; it lives 15 minutes
by default and at most 24 hours (`--ttl`); `chisel invite --revoke <name>` removes it early.

**One difference from §14.3, stated.** There the token is never in argv. Here the point is one line
to paste, so `chisel join <token>` accepts it there; `chisel join -` reads it from standard input
and `$CHISEL_JOIN_TOKEN` is read when no token is given. A leaked token is bounded by single use
and its short life.

**The exchange.** The node makes its ed25519 key if it has none, connects with the fingerprint
pinned and signs in to SSH with the password method as the reserved user `chisel-join`, with the
secret. Such a session may send one request, `fleet-join@D` (§15), with `{"key":"ssh-ed25519 …"}`;
it opens no channel and no listener, and `config` is refused. The server consumes the invite,
writes the identity (the key and the invite's grants) into the identities file, checks that the
result still loads, reloads it and answers `{"name","offer","reach","allow","remotes"}`.
**Only the public key crosses the wire.** The node does not prove possession of the private key:
whoever holds the token decides which key is enrolled either way. The throttle of 0006 applies to a
wrong secret, and the join, each refusal and the key's fingerprint are logged, never the secret.
With `--invites` the reserved user is the invite check's alone, never the authfile's.

**Grants** are named when inviting, and default to nothing: `--remote REGEX` (`remotes`),
`--offer NET` (`vpn.offer`), `--reach NAME:NET` (`vpn.reach`), `--allow NET` (`vpn.allow`). A name
that already has an identity is refused. **The node consents separately**: it offers a network only
with its own `--offer`, whatever the server permits.

**The node's settings** are written to a config file (§17). `chisel key send <token> --identity
<file>` is the same exchange for a key that already exists, and writes no config.

**Role symmetry (0017).** A join enrols a *dialling* key on a listening server, the only
direction that exists today; when 0017's listen-and-dial roles land, the same token and request
enrol either end.

### 17. The config file (crs-daw6)

`chisel client` and `chisel server` read a JSON file, so that a set-up box needs no flags:

```json
{"public_url": "https://chisel.example.com",
 "server": {"extended": true, "keyfile": "/home/u/.config/chisel/server.key"},
 "client": {"server": "https://chisel.example.com", "remotes": ["3000"], "extended": true}}
```

The keys of `server` and `client` are that command's long flags, with `_` or `-`; a switch is
`true`, a repeatable flag a list. `client` also holds the positionals, `server` and `remotes`.
`public_url` is for `chisel invite`. An unknown setting is an error.

The file is `--config <file>`, else `$CHISEL_CONFIG`, else `~/.config/chisel/config.json`
(`$XDG_CONFIG_HOME`). **A flag wins over the file, and an environment variable the flag already
reads wins over the file too.** The default file is used by `chisel server` when it has a `server`
section, and by `chisel client` when it has a `client` section and the command line names no server:
a command that names its server means exactly what it says. When the file changes, the process
restarts its server or client with the new settings; a file that does not load is logged and the
running settings stay.

`chisel setup` asks the questions (role, what to offer, with the local subnets suggested, what to
reach, the server URL), takes each as a flag too, and writes this file.

## Consequences

- **One more way in.** Admin is a new privileged surface on every node that turns it on. The design
  keeps it off by default, bounded by local files the admin cannot edit, and audited on the node.
  The risk it adds is real and stated (T-FLEET-1); it is the price of managing a fleet from one
  place.
- **No change for anyone not using it.** No flag, no change (0005 §5). Go chisel peers never see an
  `admin` offer. The semver surface of `chisel_rs` grows additively; the identities schema gains
  one optional field.
- **Reuses what exists.** The strict loader, reload and revoke of 0006 §5, the rate limits and
  rule objects of 0011, the policy grammar of 0013 and 0014; the new code is the channel, the
  bundle verify, the generation store and the fleet client.
- **The GUI gets a typed, streaming API,** not a screen-scrape of a node's files.
- **Cost.** A bundle signature path (including `sk-ssh-ed25519`), a generation store with
  crash-safe swap, and a fleet client with waves are real work, in the order below.

## Open questions and the maintainer's decisions

All ten are decided (crs-rdqf-decisions).

1. **Which nodes can be admin targets: servers only, or clients too?** **Decided: servers and
   clients.** `--admin` on `chisel server`, and `--admin-listen` on a client (a node that is mainly a
   client), so a client-only node is administered directly as well as through its control socket
   (0011 §8). *Since 0017:* both take `--admin`, and `--admin-listen` is a node's own opt-in listener (§2). The same grant, limits and audit apply to both; a client node has fewer pushable
   scopes (§6), since it has no identities or VPN policy of its own to change.
2. **Fleet-wide admin as the default, or per-node grants?** **Decided: per-node grants, never
   fleet-wide by default, plus auto-join** (§14): a node enrols itself when its own operator passed
   `--fleet-join` and the admin side runs with `--fleet-accept-auto-join`. The GUI still shows "admin on N
   nodes" as a risk figure.
3. **Short-lived grants: `not_after` (v1), or an SSH certificate authority (v2)?** **Decided: phased.**
   `not_after` in v1; certificates signed by a fleet CA in v2 (they also serve auto-join's second
   credential, §14.3). The CA is never the bundle-signing key.
4. **Is `ed25519-sk` bundle signing in v1?** **Decided: yes, verify-only, optional to use.** The
   admin tool signs through an SSH agent or token, so the node needs no device support. Verify-only
   support is cheap, and a node accepts `sk` signatures but never requires them unless its own limits
   say so. If the vendored russh cannot verify `sk` signatures, the first child bead adds it.
5. **May an `owner` admin change a node's limits, listeners or keys remotely?** **Decided (the
   orchestrator's reading of the maintainer's answer; the maintainer may correct it):** a remote admin
   **may change listen addresses and redirects**, that is where the node's remotes, mappings and
   forwards listen and go, within the node's own ceiling (§6: the `listen` and `forwards` scopes,
   `ceiling.listen_within`); it **never changes keys**: the node's host key, the identities' keys,
   the fleet trust anchor and the signing keys, which are one class and stay local. The node's
   `admin-limits` ceiling and its **admin set stay local-only in v1**. An apply that changes the
   listen address the admin session itself depends on must use the confirm window (§6, §8), so a
   bad push rolls back. A joined grant (§14) can never be `owner`.
6. **Node-side pull as well as push?** **Decided: yes, as a per-node setting** (§11): `pull` in the
   node's local `admin-limits`. A pulled bundle gets every check a pushed one does.
7. **Bundle encoding.** **Decided: canonical JSON for now** (sorted keys, no whitespace, UTF-8,
   integers only, golden fixtures). **Protobuf is a possible later encoding**; the signed bytes stay
   the canonical JSON, so a binary carrier could be added without changing any signature (§5).
8. **`confirm_secs` default.** **Decided: 60 seconds** when the bundle can cut the admin off,
   otherwise none; settable by the admin up to 10 minutes.
9. **`--require-pq` (crs-nuc5) mandatory for admin?** **Decided: offered, not mandatory.** A node
   opts in with `--require-pq`; the default stays compatible, and the §9 audit records whether each
   admin session was PQ.
10. **One bundle per node, or one with per-node overrides?** **Decided: both** (§5): one signed
    bundle per node, **and** one signed bundle with per-node overrides.

## Implementation order (after acceptance)

Child beads of crs-rdqf, proposed, to be cut by the orchestrator; each is its own red, green,
refactor cycle, and the GUI bead is crs-10g.8's:

1. **Node admin API** (`crs-rdqf.1`). The `admin` capability, the `--admin` flag, the identity
   `admin` field and its loader, `NodeInfo` and node id, the `admin@D` channel with `describe`,
   `config.get`, `audit.get`, `watch`. Read-only, so it ships and is useful before any write.
2. **Bundle format and signing** (`crs-rdqf.2`). Canonical JSON, golden fixtures, SSHSIG sign and
   verify including `sk-ssh-ed25519`, interop with `ssh-keygen -Y`. Pure library, no node changes.
3. **Plan and node limits** (`crs-rdqf.3`). The pushable config schema, scopes, `admin-limits`,
   ceilings, the diff and `effects`, the `plan` op. Changes nothing yet.
4. **Apply, confirm, rollback and audit** (`crs-rdqf.4`). The generation store, the atomic swap,
   confirm windows, `rollback`, `freeze` and `revoke`, `local-approval`, the audit file; the
   crash-at-each-step tests.
5. **Discovery and the topology model** (`crs-rdqf.5`). The fleet file, `Fleet::topology`, hints,
   overlap detection; can start after 1.
6. **Config push** (`crs-rdqf.6`). `Fleet::plan` and `push`, waves, the queue, drift, the CLI
   (`chisel admin …`) and the control-socket mirror; after 4 and 5.
7. **GUI views** (`crs-rdqf.7`, under crs-10g.8). Map, node config, edit and push, risk; after 6.
8. **Short-lived certificates and remote limits** (`crs-rdqf.8`, optional, v2). SSH certificate
   logins for admin and, if wanted, remote admin management with mandatory two-person approval.
9. **Auto-join, node-side pull and client targets** (`crs-rdqf.9`, after 4 and 6). `--fleet-join`
   and `--fleet-trust`, `joined.fleet.json`, enrolment tokens and CA certificates, `--fleet-accept-auto-join`, the node's `pull`, `--admin-listen`, and the overrides form of
   a bundle; the audit on both sides and the theft tests of §14.6.

Items 2 and 3 can run in parallel with 1. Documentation (`docs/fleet.md`) and the conformance rows
ride with the bead that makes them true.
