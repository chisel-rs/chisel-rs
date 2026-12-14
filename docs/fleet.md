# Fleet admin

Administering several chisel-rs nodes from one identity, as [decision 0015](decisions/0015-fleet-admin.md)
designs it. It is a chisel-rs extension: Go chisel peers and sessions without `--extended` never see it.

**What exists today:** a node can describe itself, show its pushable config and its admin audit, and
stream events; it bounds every admin by its own limits file; it can **plan** a signed bundle (verify it
and answer the diff it would make, which changes nothing) and **apply** it as a new generation, with a
confirm window, rollback, a local freeze and local approval. It also takes a **release part**
([decision 0021](decisions/0021-fleet-config-distribution.md) §4): one signed header over the whole fleet,
and only this node's view of it (below). On the admin's side, a **fleet file** pins the nodes and a
**topology** maps them from what each describes, and **`chisel admin`** plans, pushes (in waves, guarded
by drift), rolls back, adopts and watches, from the CLI or a local control socket (below). A new node can
**auto-join** with a one-time enrolment token the admin signs (below). The release tooling, stores and
the GUI follow.

## Turning it on

Admin needs two things on the node, and either alone does nothing.

**The flag.** `--admin` (or `CHISEL_ADMIN`), with `--extended`, `--extension-domain` and
`--identities`:

```bash
chisel server --extended --extension-domain fleet.example --identities identities.json --admin --admin-name gw-a --keyfile host.key
```

| Flag | Meaning |
|---|---|
| `--admin-name <label>` | a display label in `describe` |
| `--admin-max-grant <days>` | the longest `not_after` a grant may have (default 30) |
| `--admin-audit <file>` | the audit file (default `<identities>.admin-audit.jsonl`) |
| `--admin-limits <file>` | the node's limits (below); without it, the defaults |
| `--admin-store <dir>` | the generation store of applied bundles (default `<identities>.fleet.d`) |
| `--admin-freeze-file <file>` | while this file exists, every apply and rollback is refused |
| `--admin-listen [ip:]port` | a listener of the node's own that serves the admin API only (below); implies `--admin` |

**The grant.** An `admin` object on a key identity in the identities file:

```json
{
  "ops-laptop": {
    "keys": ["ssh-ed25519 AAAA… ops"],
    "admin": { "role": "reader", "scopes": ["policy"] }
  }
}
```

| Field | Meaning |
|---|---|
| `role` | `reader`, `operator` or `owner`; without a role the identity is no admin |
| `scopes` | which parts of the config the identity may touch (0015 §6); none by default |
| `not_after` | when the grant ends (RFC 3339); required above `reader` |
| `signers` | `SHA256:` fingerprints of the keys whose bundle signatures count |
| `approvals` | distinct signers a bundle needs (default 1) |

The identities file reloads while the server runs, so granting and revoking need no restart. A
reload that removes a grant closes that identity's admin channels, and so does the grant's expiry.
A file with an `admin` field on a node without `--admin` is refused, never ignored. So are a grant
longer than `--admin-max-grant`, an unknown field or scope, and an identity with certificates but no
key. An admin identity gets no `remotes` from its grant: tunnelling is a separate permission.

## The channel

The admin's client offers `"admin": [1]`, signs in by key and opens `admin@<extension-domain>` on
that session. No new port or listener exists. When the server agrees, the answer's `Data.admin`
holds the `role` and `scopes`. When it does not, the server logs why.

Each frame is a 4-byte big-endian length and one JSON object, at most 1 MiB, one request at a time:

```json
{"id": 1, "op": "describe"}
{"id": 1, "ok": {}}
{"id": 2, "error": {"Code": "invalid", "Text": "unknown operation"}}
```

Codes: `denied`, `invalid`, `limit`, `conflict`, `not-in-scope`, `need-approvals`, `stale`,
`rate-limited`, `not-yet` (a release part ahead of the node's clock). A session may hold four admin channels and one `watch`.

| Op | Answer |
|---|---|
| `describe` | `node` (the host key's `SHA256:` fingerprint), `name`, `version`, `extensions`, `listen`, `networks`, `links` (empty until discovery), `config` (`seq`, `hash`, `applied`), `limits` |
| `config.get` | `seq`, `hash`, `generations` and `config`: each identity's `remotes`, `mappings` and `vpn`, and the global policy. Never a key, a password, an `admin` grant or an extension's section |
| `audit.get` | with `after` (a cursor) and `limit` (default 100, at most 1000): `entries`, `next` and `more` |
| `watch` | `{}`, then `{"id": …, "event": {"kind": …}}` frames: `session-up`, `session-down`, `config` (a reload changed the pushable config), `limit`, `lagged` |
| `plan` | with `bundle` (the bundle document as a string, so its signed bytes arrive as signed): `ok`, `seq`, `hash`, `diff`, `refused`, `needs`, `effects` and `confirm_secs`. Needs the `operator` role. Changes nothing |

`seq` is 0 and `generations` is empty until `apply` exists.

## Limits

The node's own file, `--admin-limits`, bounds every admin whatever its grant says. A bundle cannot
change it. It is read at start (a file that does not load stops the start) and again whenever it
changes; a change that does not load is logged and the previous limits stay.

```json
{
  "scopes": ["identities.vpn", "identities.mappings", "policy", "listen"],
  "ceiling": {
    "vpn_allow_within": ["10.0.0.0/8"],
    "listen_within": ["10.0.0.0/8", "127.0.0.0/8"],
    "listen_ports": "1024-65535",
    "mappings_max": 20,
    "never_internal": true
  },
  "approvals": 2,
  "apply": "auto",
  "max_grant_days": 7
}
```

| Key | Meaning | Default |
|---|---|---|
| `scopes` | the most any admin may change here; a grant's scopes are intersected with it (`identities` covers `identities.vpn`) | `identities.vpn`, `identities.mappings`, `policy` |
| `ceiling.vpn_allow_within` | every pushed `vpn.allow` network lies within one of these | unbounded |
| `ceiling.listen_within`, `listen_ports` | the addresses and ports a pushed `listen` may bind | no address; `1024-65535` |
| `ceiling.mappings_max` | a cap on a pushed `mappings.max` | none |
| `ceiling.never_internal` | a pushed mapping may not forward to an internal address block | `true` |
| `approvals` | a floor for distinct signers, raising the grant's | 1 |
| `apply` | `auto` or `local-approval` (read now, acted on by `apply`) | `auto` |
| `max_grant_days` | a grant ending later, or never, is not agreed | the `--admin-max-grant` bound only |
| `accept` | the forms of push the node takes: `bundle`, `release` or both; `["release"]` keeps every change inside the release history | both |
| `max_release_days` | a release living longer, from `issued` to `not_after`, is refused (`limit`) | 7 |
| `max_bundle_bytes` | the largest release part the node reads, 4096 to 67108864 | 1048576 |
| `pull` | the node-side pull: `endpoint`, `fingerprint`, `every`, `fleet`, `identity` (see [Pull](#pull)) | none: the node never fetches |
| `join_role` | the most a join grants here: `reader` or `operator`, never `owner` (see [Auto-join](#auto-join)) | `reader` |
| `join_max_days` | the longest a joined grant lasts, from the join; at least 1 | 7 |
| `join_scopes` | the scopes a join grants, within `scopes` | the `scopes` defaults |

Unknown keys fail the load, as in the identities file.

## Plan

`plan` takes a signed bundle and checks it as an apply will: the signatures (each by a key in the
grant's `signers`, enough distinct ones for the higher of the grant's and the node's `approvals`), the
`target` (this node's id), the time, and the per-node override, merged into the shared config. A bundle
short of signers still gets its diff, with `ok: false` and `needs: {"approvals": 2, "have": 1}`.

**What a bundle may carry.** `identities` (each identity's `remotes`, `mappings` and `vpn`, by name),
`policy` (the global policy file's `allow` and `deny`) and `listen` (`host` and `port`). A bundle with a
key, a certificate, an `admin` grant or an unknown field is refused whole (`invalid`), never trimmed;
`vpn`, `extensions`, `forwards` and `limits` are refused as "not pushable yet".

**The node's files win.** A pushed field is an overlay on the node's own: a field the node's identities
or policy file sets is not pushable, so a pushed value that differs from it is refused (`conflict`).
Planning back what `config.get` showed changes nothing. A bundle can name only identities the node
has: identities and their keys are created locally.

**Each path is decided on its own**: refused if it is outside the admin's scopes on this node
(`not-in-scope`), set locally (`conflict`), does not parse (`invalid`) or is past a ceiling (`limit`);
otherwise it is in `diff` as `{"path", "from", "to"}`. Then the node's files with every accepted field in
place go through the same strict loader as a start; a result that does not load refuses the bundle.

```json
{"ok": true, "seq": 1, "hash": "sha256:…",
 "diff": [{"path": "identities.bob.mappings", "from": null, "to": {"max": 2}}],
 "refused": [],
 "needs": {"approvals": 1, "have": 1},
 "effects": ["re-checks the live sessions of identity bob against its new policy"],
 "confirm_secs": 0}
```

`confirm_secs` is 60 when the push may cut the admin off: it moves the listener, or changes the policy
of the identity the session signed in as. `plan` and `apply` share a token bucket of 10 a minute per
session (`rate-limited`).

## Apply, confirm and rollback

`apply` takes a bundle as `plan` does, with an optional `confirm_secs`, and puts it in force on the node
at once, as a new **generation**. It needs everything a plan reports as missing: every approval, a
`seq` newer than every generation the node has had, and a `prev` naming the bundle in force (`hash` in
`config.get` as `applied`; no `prev` for the node's first). A bundle the plan would refuse anywhere is
refused whole, with the first refused path's code. Moving the listener is planned but not applied yet
(`invalid`).

```json
{"id": 2, "op": "apply", "bundle": "{…}", "confirm_secs": 120}
{"id": 2, "ok": {"seq": 4, "hash": "sha256:…", "generation": 4, "diff": […], "effects": […],
                 "confirm_secs": 120}}
```

**The generation store.** The node writes each generation as a directory of its own in
`--admin-store` (`gen-<seq>/generation.json`: the pushed config, the signed bundle, its signers, who
applied it and when), under a temporary name renamed in when complete. The file `current` names the
generation in force and is replaced by one rename at every step, so a node killed at any point
restarts on a whole generation: what a cut-short step left is removed at start. The node's own
identities and policy files are never written; the pushed fields are an overlay on them, loaded by the
same loader as a start or a `SIGHUP`, so a restart loads exactly what the apply put in force. The last
five generations are kept. The store is private to its owner (`0700`, `0600`), and the node refuses
to start on a store directory its group or others can write, or that it does not own: whoever can
write the store can put config in force. A stored generation is read for its pushable fields only,
and one that `current` names but the store has lost stops the start.

**The confirm window.** With `confirm_secs` (at most 3600), the new generation is in force but not yet
kept: `confirm`, from a session of the identity that applied it, keeps it (`{"generation": 4}`), and
when the window closes without one the node rolls back to the previous generation by itself. A push
that may cut the admin off (a change to the policy of the identity the session signed in as) always
gets at least 60 seconds, whatever the request asked. A confirm after the window is `stale`. A node
that restarts while a generation waits for its confirm comes back on the previous one: an unconfirmed
generation never survives a restart.

**`rollback`** re-applies the previous generation's pushed config as a new generation (`{"generation":
5, "to": 3, …}`), planned like an apply, so the trail never loses a step. The next bundle builds on it
(`prev` is the rollback's `applied` hash from `config.get`). A generation the store no longer has
cannot be rolled back to (`invalid`). Under `local-approval` a rollback applies at once, without the
operator's accept: it only returns to a config that was applied, and so approved, before.

**One at a time.** A second apply, rollback or accept while one runs, or while a generation waits for
its confirm, is `conflict`. `rollback` shares the token bucket of `plan` and `apply`.

`config.get` reports `seq` (the generation in force; 0 for none), `applied`, `generations` (those
kept), `fleet` (the pushed config in force) and `pending`; `describe`'s `config` gives `seq` and when
it was `applied`. `watch` streams `applied`, `confirmed`, `rolled-back` and `pending` events.

## Releases

A **release** is one version of the whole fleet's desired state, signed once ([decision
0021](decisions/0021-fleet-config-distribution.md) §4). The node is sent only its **part**: the signed
header, its own view, its salt, its rollout entry and its inclusion proof. `apply` takes a part in
`bundle` exactly as it takes a single bundle; the node tells them apart by `format` (1 or 2).

```json
{ "format": 2, "kind": "release-part",
  "header": { "format": 2, "kind": "release", "fleet": "home", "release": 128,
              "model": "sha256:…", "root": "sha256:…",
              "issued": "2026-12-12T10:00:00Z", "not_after": "2026-12-19T10:00:00Z",
              "signatures": [ { "key": "SHA256:…", "sig": "-----BEGIN SSH SIGNATURE-----…" } ] },
  "view": { "format": 2, "fleet": "home", "target": "SHA256:<this node>", "config": { … } },
  "salt": "<64 hex digits>",
  "rollout": { "wave": 0, "not_before": "2026-12-12T10:00:00Z" },
  "proof": [ { "side": "right", "hash": "sha256:…" }, … ] }
```

The header is signed over its canonical JSON without `signatures`, in the namespace
`chisel-fleet-release@<domain>`, so `ssh-keygen -Y sign -n chisel-fleet-release@<domain>` makes a
signature the node takes, and a bundle signature is not one. The node's leaf is
`SHA-256(0x00 ‖ salt ‖ SHA-256(view) ‖ rollout)` and the proof's steps hash it up to `root`
(`SHA-256(0x01 ‖ left ‖ right)`). The salt is what keeps a node from confirming a guess about a
neighbour's view from the hashes in its own proof.

The node checks, in order: the signatures against its own grant's `signers` and `approvals` (as for a
bundle); the fleet and the release number against the release it accepted last (lower is `stale`, equal
is a no-op while the node runs that release's view); that `issued` is at most five minutes ahead of its
clock (`not-yet`); `not_after`, and that the release lives no longer than `max_release_days`, counted
from `issued` and from the node's clock alike; the proof; that the view's `target` is its own id; that
`not_before` has passed (`not-yet`: send it again then). Then the view's `config` is planned
and applied as a bundle's is, as a new generation named by the view's hash:

```json
{"id": 3, "ok": {"release": 128, "hash": "sha256:…", "generation": 5, "diff": […], "effects": […],
                 "confirm_secs": 0}}
```

**Release numbers replace `seq` and `prev`.** Any higher release replaces any lower one, so a node that
was offline may jump from 120 to 128. A release whose confirm window closed, that was rolled back, or
whose node died before the swap is not in force, and its whole part sent again applies again. An equal
release number with a different root is `conflict`.

**An unchanged node** is sent the new header and its proof alone (no `view`, `salt` or `rollout`): it
proves the leaf it already holds against the new root, records the new release, applies nothing and
answers `{"release": 129, "current": true}`. If it no longer runs that view (it rolled back since), it
answers `conflict` and needs its whole part. Under `apply: "local-approval"` the new release is held
for the operator like any other part (`{"pending": true, "release": 129, "hash": …}`, accepted by
writing the view's hash to `accept`). The release accepted last is kept in the store as `release.json`,
with the generation its view was put in force as: it speaks for the node only while that generation is
current.

## Pull

Push stays the default. A node whose operator wants it may also **fetch** its document
([decision 0015](decisions/0015-fleet-admin.md) §11): a node behind NAT needs no inbound path for it.
The setting is `pull` in the node's own limits file, never pushable:

```json
{ "pull": { "endpoint": "admin.example.net:443",
            "fingerprint": "SHA256:…",
            "every": "5m",
            "fleet": "home",
            "identity": "fleet-admin" } }
```

| Key | Meaning |
|---|---|
| `endpoint` | the admin endpoint the node asks |
| `fingerprint` | its pinned host key |
| `every` | how often, `30s` to `24h`; default `5m` |
| `fleet` | the fleet a pulled document must be for |
| `identity` | the identity in the identities file whose `admin` grant a pulled document is checked under: its `signers`, `approvals` and scopes, as if it had pushed it. It needs the operator or owner role |

The node pulls at once and then every `every`, asking for the newest document for its own id and saying
what it has in force, so the endpoint can answer "nothing new". It reads no more than the largest
document it takes (the larger of 1 MiB and `max_bundle_bytes`). What it gets is checked **like a pushed one**, single bundle or release part: signatures, `target`, the
fleet above, `seq`, `prev` and `not_after` (or the release checks), scopes, ceilings, the freeze file,
`local-approval`. The channel proves nothing about the content: a hostile endpoint can withhold a
document or serve an old one (`stale`), never a forged one. A change that needs a confirm window is
refused, since no session can confirm a pull, and a pulled bundle held for `local-approval` keeps that
rule when the operator accepts it (the pull-side confirm window is decision 0021 §6's). The identity's
grant is checked before each fetch and again before the apply. Each document's outcome is audited with
`via: pull`, the `identity`, the `endpoint` and its `fingerprint`, and a refusal that repeats unchanged
only once; nothing new, or an endpoint that cannot be reached, writes no audit entry (it is logged). The
file is live: removing `pull` stops the fetches, and changing `every` re-times the next pull at once.

**Not yet usable.** The fetch itself, the stores, mirrors and the `fleet-fetch@D` request it travels
on, comes with [decision 0021](decisions/0021-fleet-config-distribution.md) §5's fleet stores
(crs-rdqf.14). Until then a node has no way to fetch and refuses `pull`: its start stops, and a reload
that adds it keeps the previous limits. The check and the trigger are in place, so the store only
supplies the fetch.

## Auto-join

A new node can join a fleet with a one-time **enrolment token** instead of hand-editing its identities
file ([decision 0015](decisions/0015-fleet-admin.md) §14). Two settings on the node say it consents, and
one node of the fleet takes the enrolments. All of it is off by default.

**The accepting node** keeps a token store and takes enrolments only when told to:

```bash
chisel server --extended --extension-domain fleet.example \
  --fleet-tokens tokens.json --fleet-accept-auto-join \
  --fleet-max-nodes 50 --fleet-join-from 10.0.0.0/8 --fleet-join-confirm
```

| Flag | Meaning |
|---|---|
| `--fleet-tokens <file>` | the token store (`chisel admin token` writes it); read at every check, so changes are live |
| `--fleet-accept-auto-join` | take enrolments; without it every attempt is refused and audited |
| `--fleet-max-nodes <n>` | the most nodes that may join (`max-nodes` once reached) |
| `--fleet-join-from <cidr>` | the source ranges an enrolment may come from (repeatable); none: any |
| `--fleet-join-credentials token\|cert` | the credential types taken; `token` by default |
| `--fleet-join-confirm` | hold each joined node as pending until `chisel admin token accept <node>` |

Its audit is `<tokens>.admin-audit.jsonl`: the setting itself at every start (`accept-auto-join`, on or
off), and every attempt, joined or refused, with the token's id (`sha256:` and 12 hex digits), the
node's key fingerprint and its address. A source (an IPv4 address, IPv4-mapped or not, or an IPv6 /64) may try 10 times a minute. A node that joins again, rebuilt with a fresh token, replaces its own record and takes no second slot.

**The token.** The admin makes one on the accepting node, for one node name of the fleet file's fleet,
signed by the admin's key:

```bash
chisel admin --extended --extension-domain fleet.example --fleet fleet.json --key ~/.chisel/fleet_ed25519 \
  token create --node-name edge-1 --tokens tokens.json \
  --url https://hub.fleet.example --fingerprint SHA256:… --out edge-1.token
```

A token holds 256 bits from the OS's random source, lives 15 minutes by default and 24 hours at most
(`--ttl`), is bound to the fleet, the node name and a role (`reader` by default, `operator` at most,
never `owner`), and is used once. The store keeps only its hash and compares it in constant time; the
token goes to a private file and is never printed, logged or put on a command line. `token list` shows
the tokens and joined nodes without hashes, `token revoke <node|id>` revokes a pending token, and
`token accept <node>` accepts a held node, both within the `--fleet` file's fleet. `token create`
needs the admin's private key on the host that holds the store.

**The joining node** names the fleet it consents to join and the only key it trusts, and enrols at start
from a file or standard input:

```bash
chisel server --extended --extension-domain fleet.example --identities identities.json \
  --fleet-join home --fleet-trust fleet_ed25519.pub --fleet-join-token edge-1.token
```

| Flag | Meaning |
|---|---|
| `--fleet-join <fleet>` (`CHISEL_FLEET_JOIN`) | consent to join this fleet; implies `--admin` |
| `--fleet-trust <file>` (`CHISEL_FLEET_TRUST`) | the fleet admin's public key: a token signed by any other key is refused before anything is sent |
| `--fleet-join-token <file\|->` | enrol at start with this token |

The node checks the token's signature against `--fleet-trust`, its fleet against `--fleet-join` and its
expiry, then dials the accepting node the token names, pinning its host key, and signs in as
`chisel-join` with the token's secret. It writes the grant to `joined.fleet.json` in its admin store and
loads it as the identity `fleet-<fleet>`: the anchor's key, the role no higher than the token's or
`join_role`, the scopes `join_scopes` allows, and an end no later than `join_max_days` and
`--admin-max-grant`. A node already joined (a grant for this fleet and anchor that its own end and the current
`join_max_days` still allow) keeps its grant at
every restart without reading the token, so a spent or expired token left in its unit does no harm, and
a refused enrolment is logged and audited and the node starts without the grant. A local identity
already named `fleet-<fleet>` refuses the join, naming it. The grant is re-bounded by the current limits at every use, so lowering
`join_role` lowers it at once; a local identity of the same name wins; and removing `--fleet-join`
drops the file. A join never widens what the node trusts or allows: only `--fleet-trust` names a key,
and only the node's own limits bound it. Both sides audit the join (`op: join`, `source: join` on the
node), never with the secret.

### By fleet CA certificate

Instead of a token, a node can join by an OpenSSH **host certificate** from a fleet CA (decision 0015
§14.10). The admin side keeps no per-node credential: whoever holds the CA can certify new nodes, and
revocation is by expiry or a KRL. The CA is an Ed25519 key and is never the bundle-signing key.

```bash
# The CA, then a certificate for each node's host key, and one for the accepting node:
ssh-keygen -t ed25519 -f fleet_ca
ssh-keygen -s fleet_ca -h -I edge-1 -z 1001 -n home/edge-1 -V -5m:+7d edge-1_host_key.pub
ssh-keygen -s fleet_ca -h -I hub -z 1002 -n home -V -5m:+30d hub_host_key.pub
```

A certificate is checked for the exact CA, the type (host), the principal (`<fleet>/<node>` exactly),
no critical options, a serial, and its window: at most 31 days. **Give every certificate its own
serial with `-z`**: `ssh-keygen -s` issues serial 0 unless told otherwise, a KRL cannot revoke a
certificate by serial 0, and so a fleet refuses one ("issue it with -z <serial>"). **Start the window
a few minutes back** (`-V -5m:+7d`): the SSH sign-in checks the window with no clock skew, so a
certificate issued "from now" is refused by a peer whose clock is a little behind.

**The accepting node** adds the CA, its own host certificate and, optionally, a KRL:

```bash
chisel server --extended --extension-domain fleet.example \
  --fleet-tokens tokens.json --fleet-accept-auto-join --fleet-join-credentials cert \
  --fleet-join-ca fleet_ca.pub --fleet-join-host-cert hub-cert.pub --fleet-krl fleet.krl
```

| Flag | Meaning |
|---|---|
| `--fleet-join-ca <file>` | the fleet CA's public key; node certificates from any other CA are refused |
| `--fleet-join-host-cert <file>` | this node's host certificate for `<fleet>`, sent to enrolling nodes so they can verify it |
| `--fleet-krl <file>` | an OpenSSH KRL (`ssh-keygen -k -f fleet.krl -s fleet_ca.pub -z <version> revoked.txt`, unsigned); read at every check; an unreadable one refuses every certificate |

Certificate joins share the token joins' rate limit, source ranges, `--fleet-max-nodes`,
`--fleet-join-confirm` and audit (`credential: cert` and the certificate's serial, key id and CA). The
node is recorded in the token store so these work. A refused node is told only that it was refused.

**The joining node** trusts the CA, marked as one, and enrols by its certificate:

```bash
echo "cert-authority $(cat fleet_ca.pub)" > fleet_ca_anchor.pub
chisel server --extended --extension-domain fleet.example --identities identities.json \
  --fleet-join home --fleet-trust fleet_ca_anchor.pub \
  --fleet-join-cert edge-1-cert.pub --fleet-join-url https://hub.fleet.example
```

| Flag | Meaning |
|---|---|
| `--fleet-join-cert <file>` (`CHISEL_FLEET_JOIN_CERT`) | enrol at start by this host certificate; not with `--fleet-join-token` |
| `--fleet-join-url <url>` (`CHISEL_FLEET_JOIN_URL`) | the accepting node to dial |

The node checks its own certificate first, signs in with its host key, and trusts the answer only when
the accepting node's host certificate is from the same CA and certifies the host key it reached. The
grant is bounded exactly as a token's, by `join_role`, `join_scopes`, `join_max_days` and
`--admin-max-grant`, and restarts the same way. It has **no bundle signer**: the admin logs in with a
user certificate from the CA for the principal `<fleet>` (`ssh-keygen -s fleet_ca -I admin -z 2001
-n home -V -5m:+1d admin_ed25519.pub`), but a bundle signed by the CA is refused. The admin's
session ends when its certificate does: an open admin channel closes at `valid_before`.

**Revoking an admin certificate.** A joined node takes its own `--fleet-krl <file>` (with
`--fleet-join`), read at every certificate login: a leaked admin certificate listed there is refused
at once, and a KRL the node cannot read refuses every certificate login. Each refused login is in the
node's admin audit (`op: login`, `credential: cert`, the certificate's id and the reason). Distribute
the same KRL to the accepting node and to every node.

**Not yet:** pinning a joined node into the admin's fleet file, `chisel admin remove`, `chisel admin`
signing in by certificate, the fleet-file keys for the CA settings, and a client node joining (it does
not serve admin yet).

## The node's last word

These are local acts: they need no admin, and no admin can undo them.

**Freeze.** While the file `--admin-freeze-file` names exists, the node refuses every `apply` and
`rollback` (`denied`, "the node is frozen"); reads and plans go on. It fails closed: a dangling link
there, or a file the node cannot look at, freezes too. Its coming and going is audited
(`freeze`, `thaw`).

```bash
touch /etc/chisel/admin.freeze   # freeze
rm /etc/chisel/admin.freeze      # thaw
```

**Local approval.** With `"apply": "local-approval"` in the limits file, a verified apply is not put in
force: it is held in the store and answered `{"pending": true, "seq": …, "hash": …}`. The node's
operator applies it by writing that hash to the store's `accept` file; the node re-verifies it then
(the grant, the time, the chain, the plan) and applies it in the sender's name, or audits why not.

```bash
echo sha256:… > /etc/chisel/identities.json.fleet.d/accept
```

**Revoke.** Removing an identity's `admin` field from the identities file takes the grant away at the
next reload; the node closes the identity's admin channels and audits a `revoke`.

## Audit

Every admin session (its start and end) and every request, refused or not, is logged and appended to
the audit file, readable by its owner only: `seq`, `time`, `session`, `identity`, `fingerprint`,
`role`, `peer`, `pq` (the key exchange was post-quantum), `op`, `result` and, for a refusal,
`reason`. A plan's entry adds `bundle`: its `seq`, `hash`, `signers`, the diff's `paths` and the
`verdict` (`ok`, `refused` or `need-approvals`). An apply's entry adds the same with the verdict
`applied` (and its `generation`) or `pending`, and its `form`: `bundle`, or `release` with the
`release`, `root` and the node's `leaf` (a part that applies nothing has the verdict `current` or
`unchanged`); confirm and rollback name the generation. The node's own
acts have entries without a session: `auto-rollback` (`from`, `to`), `freeze`, `thaw`, `accept` (in
the sender's name) and `revoke`. No entry holds a bundle's text or signatures. The API cannot edit or
clear it.

With `--require-pq` the server offers only post-quantum key exchange, so every admin session uses
it.

## The fleet file and the map

The admin keeps a **fleet file** on its own machine. It is never pushed, and it is the only list of nodes
the admin trusts ([decision 0015](decisions/0015-fleet-admin.md) §3; [decision 0021](decisions/0021-fleet-config-distribution.md)
§3 grows it into the fleet model):

```json
{
  "fleet": "home",
  "nodes": {
    "gw-a":   { "url": "https://gw-a.example:443", "fingerprint": "SHA256:…" },
    "lab-b":  { "url": "http://10.9.0.2:8080", "fingerprint": "SHA256:…", "via": "gw-a" },
    "laptop": { "fingerprint": "SHA256:…", "via": "gw-a" }
  }
}
```

| Key | Meaning |
|---|---|
| `fleet` | the fleet's name, as bundles and releases carry it |
| `nodes` | the pinned nodes, by your name for each (1 to 64 letters, digits, `.`, `_`, `-`) |
| `fingerprint` | the node's host key, `SHA256:…` as `chisel server` prints it: the node id and the pin |
| `url` | the node's own server, `http`, `https`, `ws` or `wss` |
| `via` | the node whose tunnel reaches this one: a chain hop, a reverse offer, or the server a client node holds its session with |

A node needs a `url`, a `via` or both: a node that is only a client has no address and is reached
through its server. The file is read strictly (an unknown key, a bad fingerprint, a `via` to nowhere or
round a cycle, a name given twice, two names for one key: each refused, with the reason), and reloaded when it changes; a file
that does not load leaves the last one in force.

**The map.** `chisel_core::fleet::topology::Fleet::topology` asks each pinned node to `describe` itself
and builds the **topology** the GUI draws: nodes (up, unreachable, or answering as another node), the
networks they report, the links between them, **hints** and **conflicts**. Discovery fills in the map and
never adds trust:

- a neighbour a node reports that the file does not pin is a **hint** ("`lab-b` reports a chain to an
  unknown node `SHA256:…`; add it to the fleet file?"), never dialled;
- a node that answers as another node id is shown as a mismatch, and nothing it said is used;
- a report is bounded (4096 entries of a kind, short strings), and what is dropped is a hint; the
  conflicts are bounded too (4096, marked truncated past that);
- the same or an overlapping network on two nodes is a **conflict**. A node already refuses an overlap
  of its own; the map is where an overlap across nodes shows.

## chisel admin

The admin's side, from one machine: the fleet file, the admin's key (an unencrypted OpenSSH ed25519 key,
private to its owner; it signs in to the nodes and signs their bundles) and the extension domain. It is a
chisel-rs extension, so it needs `--extended`; without it, `chisel admin` is a usage error.

```bash
chisel admin --extended --extension-domain fleet.example --fleet fleet.json --key ~/.ssh/fleet_ed25519 plan --desired desired.json --waves 1,rest
```

The **desired file** gives each node's config by its name in the fleet file, in a bundle's `config` form
(above): `{"gw-a": {"identities": {"bob": {"mappings": {"max": 2}}}}, "lab-b": {…}}`.

| Command | What it does |
|---|---|
| `describe [node]` | the map (nodes, networks, links, hints, conflicts), or what one node says of itself |
| `plan --desired <file> [--waves 1,3,rest]` | signs each node's bundle on its own chain and has the node plan it: its diff, refusals, approvals and effects, its drift, and the waves a push would take. Changes nothing |
| `push --desired <file>` | pushes in waves: `--waves`, `--stop-on-failure`, `--confirm-secs`, `--valid-for` (default 15m, at most 24h), `--repush a,b` |
| `rollback <node>` | the node re-applies its previous generation as a new one; asked once, never retried; the node is then drifted (below) |
| `adopt <node> --desired <file> [--yes]` | shows the config the node claims against your desired one; with `--yes`, makes what it has in force the base of the next push |
| `watch [--interval 10s]` | each node's state and drift, then each change, until interrupted (1s to 1h) |
| `serve` | serves all of the above on the `--control` socket (below) |

| Flag | Meaning |
|---|---|
| `--fleet <file>`, `--key <file>`, `--extension-domain <domain>` | what every command but `--control` needs; the key is always a file (private to you), never given inline |
| `--no-drift` | do not track drift |
| `--json` | print the control socket's lines instead of text |
| `--timeout <d>` | how long one call to a node may take (default 30s) |
| `--ceiling <limits file>` | the ceiling a node's claimed config must fit to be adopted (default: the node defaults') |
| `--control <path>` | the socket `serve` listens on; any other command is sent to it |

**The waves.** A push takes the nodes deepest `via` first, then by name. `--waves 1,3` makes a wave of one,
then three, then one more wave of every node left, as if `rest` were written; `plan` prints that last wave
as `(the rest)`, so nothing is pushed in a wave you did not see.

**Drift is on by default here** (off in the library): every push that goes in is recorded beside the
fleet file (`<fleet file>.drift`), and `plan` shows each node `in-sync`, `DRIFTED` (its bundle, its own
config, or both, changed behind you) or `unknown`. A push to a node that is not in sync is refused unless
nothing is in force there yet, or you name it with `--repush` (a name that is not in the desired file is an
error); `adopt` is the other way out. `--no-drift`
records and guards nothing. A push that went in and could not be recorded (a drift file that does not
load or cannot be written) is a `WARNING` on stderr, with `--json` too, and the push exits 3.

**Adopt** shows the config the node claims as a diff against yours, path by path (`claimed -> desired`),
and says that it is unverified: it is the node's own word, checked against `--ceiling` and the planner's
grammar, and every node checks each bundle itself anyway. Without `--yes` nothing is recorded (it says
`not adopted`); run it again with `--yes` to make what the node has the base of your next push. A rollback
moves the bundle in force, so the node shows drifted afterwards (the rollback says `now DRIFTED`) until you
adopt it or re-push it.

**What reaches your terminal.** Everything a node writes (refusals, errors, report fields, its plan) is
shown with control characters, invisible format characters and line separators as `?`, and cut to 256
characters, in the text output and in every JSON line.

**Exit codes**

| Code | Meaning |
|---|---|
| 0 | every node did what was asked |
| 1 | a usage error, or the admin's side could not run it: a file, the key, the socket, a name the fleet file does not pin, a bad option. No node was asked |
| 3 | partial: some nodes did and some did not, or a push went in and was not recorded |
| 4 | refused: no node did what was asked (each refused, was unreachable or failed) |

### The control socket

`chisel admin … --control <path> serve` serves the same commands as newline-delimited JSON on a Unix
socket, so the CLI and a GUI share one implementation: `chisel admin --extended --control <path> push
--desired desired.json` sends the request there and prints the answer as the CLI does. The socket is the
mapping socket's ([decision 0011](decisions/0011-dynamic-mappings.md) §8): mode `0600` in a directory the
user owns, and only peers running as its owner are answered. The other way too: `--control` sends nothing
to a socket in a directory another user can write to (everyone, or a group other than your own), or one
served by another user.

```json
{"cmd": "fleet.push", "desired": {"gw-a": {…}}, "waves": "1,rest", "repush": ["gw-a"]}
{"event": {"event": "wave", "index": 0, "nodes": ["gw-a"], "rest": false}}
{"event": {"event": "node", "name": "gw-a", "id": "SHA256:…", "wave": 0, "outcome": {"outcome": "applied", "generation": 4, "confirmed": false}}}
{"ok": true, "cmd": "fleet.push", "status": "ok", "result": {"order": […], "results": […], "stopped": null, "unrecorded": {}}}
```

The commands are `fleet.describe` (`node`), `fleet.plan` (`desired`, `waves`), `fleet.push` (`desired`,
`waves`, `stop_on_failure`, `confirm_secs`, `valid_for`, `repush`), `fleet.rollback` (`node`),
`fleet.adopt` (`node`, `desired`, `confirm`: `true` records it, as `--yes`) and `fleet.watch` (`interval`). A reply's `status` is `ok`, `partial`
or `refused`, as exit codes 0, 3 and 4; a request not run is `{"ok": false, "error": {"code", "text"}}`
with `invalid` (an error of the admin's side), `bad-request`, `busy` or `timeout`. `chisel admin --json`
prints exactly these lines.

Bounds: a request line is at most 1 MiB (a longer one is refused and the connection closed); an unknown
field or command is `bad-request`; at most four operations run at once, and one push, rollback, adopt,
or release build or sign among them; at most eight watches run apart from those; a request past any of these is `busy`. A client
waits at most two minutes for a reply (a push: its validity and an hour of confirm windows past it), then
is answered `timeout`; a push, rollback or adopt goes on regardless and records what it did, whatever
becomes of its client (it hangs up, is interrupted, or stops waiting), and a read-only one is stopped. A
`watch` runs until its connection closes. A connection is closed after five minutes without a request, and
dropped when a line has waited 30 seconds for it to read; at most 16 connections are served at once. Unix
only for now.

**Role symmetry** ([decision 0017](decisions/0017-role-symmetry.md)): the admin is neither role, a
process of its own on the admin's machine, and a node is administered whether it is a server or a client
that accepts sessions, as far as the admin's client reaches it (a node reached only through the session it
holds, decision 0020, is not dialled yet).

## The fleet model

For more than a handful of nodes, the fleet file grows into the **fleet model**
([decision 0021](decisions/0021-fleet-config-distribution.md) §3, §12): a directory of JSON files, meant for
version control, from which `chisel_core::fleet::compile::compile` builds each node's own **view**, the
pushable config that node needs and nothing more. A fleet file alone is still a valid model.

```text
fleet.json                {"fleet": "acme"}                (inline "nodes" still allowed)
nodes/edge-p1.json        {"fingerprint", "url", "via", "group": "emea/paris/edge", "labels": ["edge"], "override"}
groups/emea.json          {"policy": {"deny": ["10.66.0.0/16"]}, "signers": ["SHA256:…"], "approvals": 1}   the group "emea"
groups/emea/paris/edge.json {"share": "members"}
networks/paris-lan.json   {"cidr": "10.10.0.0/16", "owner": "hub-paris"}
relations/paris-edges.json {"kind": "link", "from": ["group:emea/paris/edge"], "to": ["node:hub-paris"], "remotes": ["^R:0.0.0.0:80$"]}
relations/paris-lan.json  {"kind": "reach", "from": ["group:emea/paris/edge"], "networks": ["paris-lan"]}
rollout.json              {"waves": "1,3,rest"}
```

A selector is `node:NAME`, `group:PATH` (the group and every group under it) or `label:A+B` (nodes with
every label named). What a view holds:

- a `link` gives each node of `to` an identity entry for each node of `from`, with the relation's
  `remotes`; a `reach` gives a network's owner an entry for each node of `from`, with the network in
  `vpn.allow`;
- `share: "members"` gives each member of that group every other member's name: the one way to tell
  nodes more, chosen in the model and bounded to the group;
- `policy` comes from the node's nearest group that sets one, and a node's `override` is merged last.

A node never learns the group tree, its own group or labels, or how many nodes there are. A selector
that covers no node is an error. The files are read strictly and boundedly, a symlink or a path out of
the directory is refused, so are FIFOs, hard links and names that differ only in case, `.git` and other hidden entries are skipped, and no file may hold a secret. An `override` may change what a relation gives a peer, never name a node no relation connects.
`Model::files` writes the model one field per line with sorted keys (merges stay small), and
`Model::hash` names a revision by its content, whatever tool keeps the history. `Workspace::watch`
reloads the model when a file changes.

A group's `signers` (key fingerprints, at most 16) and `approvals` (1 to 16) say who signs releases
for its members: a node may be signed for by the signers of every group it sits under, and needs the
most approvals any of them asks for. They are what segments a fleet (0021 §4): a site's operator can
release the site's nodes alone, and the release tool refuses to change a node its planned signers
cannot sign for. The node's own grant still decides; the model only lets the tool refuse early.

Each release records who signs for every node. A release that changes a group's `signers` or
`approvals` changes hands for every node under it, whether or not their views change: it needs the
signers those nodes had in the base release as well as the new ones, so nobody can add their own key
to a group, or lower its approvals, without the signers it had. `plan` and `sign` list those nodes
under `WHO SIGNS CHANGES`. The first release takes who signs from the model.

## Building and signing releases

`chisel admin release` makes [releases](#releases) from the model, offline, on the admin's machine
([decision 0021](decisions/0021-fleet-config-distribution.md) §4, §8). It needs `--extended`, the model
directory and an archive directory, and no fleet file or node:

```bash
A="chisel admin --extended --extension-domain example.com --key admin_key --model fleet --archive releases"
$A release plan                         # what the next release changes; writes nothing
$A release build --max-changed 3        # build it, unsigned, if it changes at most 3 nodes
$A release sign 7 --max-changed 3       # recompile, compare roots, sign with --key
$A release show 7 --node edge-p1        # what edge-p1 was told in release 7
$A release prove 7 --node edge-p1 --out edge-p1.part.json
$A release list
```

- **plan** builds the next release in memory and shows it: its number and base, how many nodes
  changed, were removed or are unchanged, their names, the nodes whose signers change, and which of
  them do not yet have the signatures they need. The base is the latest **complete** release: every
  node it changed, or that changed hands, has all the approvals it needs. A release some node is still
  waiting on is never a base, so what it changed shows as changed again in the next one, and needs its
  approvals there.
- **build** keeps it in the archive, unsigned, but only if it changes no more nodes (removed ones count)
  than `--max-changed` confirms: an unexpectedly wide release, a typo in a group selector, is refused
  (`too_wide`) with the count to confirm. It plans who will sign (`--signer FINGERPRINT`, repeated, or
  `--key`'s key), and refuses a release that changes a node none of them can sign for, or that needs
  more of its signers than are planned, or whose signers change without enough of those it had
  (`unsignable`). Nodes that change hands count towards `--max-changed`. An unchanged node keeps its salt and leaf from
  the base release; a changed one gets a fresh salt. `--valid-for` (default `7d`) sets `not_after`.
- **sign** is the same for the proposer and every co-signer: it **recompiles the signer's own copy of
  the model**, rebuilds every leaf from its own views and the archive's salts, and signs only if its
  root equals the header's exactly, after checking the leaves, which nodes changed, the width against
  `--max-changed` and the planned signers. A different model revision is `model_mismatch`, a different
  root `root_mismatch`; the key is never asked. A key the release did not plan is `not_planned`, a key
  that signed already `already_signed`. One signature covers the whole release, whatever its size: one
  touch of a hardware key.
- **show** answers from the archive alone; with the release's model revision at hand it also names
  the nodes and says who still has to sign. **prove** gives a node's whole part (what the node is sent),
  checked against the signed root; `--out` writes it, and it proves to anyone what that node was told
  without showing any other node's view (`check_proof` in `chisel_core::fleet::releases`, which also
  checks that the view is the named node's).

The **archive** keeps one file per release, `<n>.json`, written private (`0600`, through a new file
renamed over the old): the header and its signatures, the planned signers, the base, and for every node
its salt, rollout entry, leaf, whether its view changed, and who signs for it (and who did, when that
changed). It holds no view and no key; the model in version control is the other half. It is read at
every operation, strictly: leaves that do not hash up to the root, a signature that does not hold, an
unknown field or a file named for another release, and the read fails. A release kept already is only
ever given more signatures, never anything else, and never loses one: a copy read before another signer
wrote is refused, to be read again and signed. `build` and `sign` hold a lock on the archive
(`<archive>/.lock`), so two admins running them at once take turns.

Every `release` operation is also a control-socket request (`release.plan`, `release.build`,
`release.sign`, `release.show`, `release.prove`, `release.list`) when `chisel admin serve` is given
`--model` and `--archive`; `build` and `sign` hold the socket's one-at-a-time lock, as a push does. A
proved part comes back as hex in 256-character chunks. Errors reply with their code and exit 1. The
library is `chisel_core::fleet::releases` (`build`, `verify`, `sign`, `Archive`, `Record::prove`), and
the key is reached only through the `Signer` seam (`Signer::sign_release`). Delivering releases to the
nodes, by push or through stores, comes with D4 and D6.

### Releases at scale

`crates/core/tests/fleet_releases_scale.rs` loads a generated model of 50 001 nodes (a hub, 50 sites,
a link and 50 reaches), builds the release, signs it after a recompile, writes and reads the archive,
and proves one node's part. **The budget, in a debug build of the tests: 60 seconds and 512 MiB of peak
heap.** Measured on the maintainer's laptop: about 11 seconds and 341 MiB (load 0.6 s, compile and build
2.6 s, recompile and sign 3.3 s, archive write 1.4 s, read 0.7 s, prove 1.9 s). A node's proof is 16
hashes.

## Reaching a node behind a firewall

Admin runs on the node's own SSH server, so whatever reaches that server reaches admin. A node that
cannot be dialled publishes its server port through a reverse tunnel to a node that can
(`chisel client … gateway R:127.0.0.1:2222:127.0.0.1:8080`), and the admin's client dials through
it. The two hops authenticate and pin independently, and the gateway only relays.

**The node's own admin listener.** When nothing reaches the node's main listener (it listens only on
a VPN address, say, or behind a load balancer that speaks no WebSocket), `--admin-listen` opens a
port of the node's own for the admin API alone ([decision 0017](decisions/0017-role-symmetry.md) §3.7,
route 3):

```bash
chisel server --extended --extension-domain fleet.example --identities identities.json \
  --admin-listen 9443 --keyfile host.key
```

A port alone binds `127.0.0.1` (reach it through SSH or a tunnel of your own); name an address,
`--admin-listen 10.0.0.5:9443` (an IP literal, IPv6 in brackets; never a name), to expose it, and the
start says which it is (`0.0.0.0` or `[::]` works, with a warning). It implies `--admin`
and takes the same keys, grants, limits, rate limits and audit as the main listener: it is the same
acceptor, with the same host key, so the fleet file pins the node once and names the listener's url,
`http://10.0.0.5:9443`. One login throttle covers both listeners, so a second port never doubles what
one address may try or hold. It serves nothing else: only an identity with a live admin grant signs in (a key with no
grant, a certificate alone and a password are refused at sign-in), and a tunnel, any channel but
`admin@D` and any plain HTTP request (even `/health`) are refused. Its sessions are numbered with the
main listener's, and each audit entry names the `listener` it came in on. If the admin listener
fails, it stops alone and the main listener goes on.

**A node that is only a client** cannot be administered yet, so `chisel client --admin-listen` is refused (crs-099z makes client nodes admin targets, and their listener reuses this one's acceptor). It will serve the same channel, with the
same grant and audit, on a session it accepts or dials: [decision 0017](decisions/0017-role-symmetry.md)
§3.8 and the beads after it. The wire types, the grant, the limits and the planner already live in the
shared core crate (`chisel_core::fleet`, the generation store included), so a client node will bound,
plan and apply exactly as a server does, and check a release part with the same
`chisel_core::fleet::release`. The pull's setting and its `Fetch` are in that crate too
(`chisel_core::fleet::pull`), so a client node will pull as a server does once it serves admin.
