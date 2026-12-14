# The chisel-rs control plane

A self-hostable, multi-tenant service that operators sign in to, that serves the GUI's frontend
and a control API, and that **never holds a signing key**. The design is
[decision 0023](../../docs/decisions/0023-control-plane.md); the threat model is
[§4.19](../../docs/security/threat-model.md).

It is its own Cargo workspace, with its own `Cargo.lock` and `deny.toml`, excluded from the root
workspace, so nothing it depends on reaches the tunnel's lock file (0023 §2.2). Build and check
it from this directory:

```bash
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
```

## What slice C1 holds

| Piece | Where |
|---|---|
| the scoped data layer: the only SQL, every record under its tenant | `src/data/` |
| tenants, operators, memberships and the six roles | `src/roles.rs`, `src/data/` |
| bootstrap by a one-time set-up token | `POST /api/v1/setup` |
| sign-in by SSH key or OpenSSH user certificate (SSHSIG, `chisel-control-login@<domain>`) | `src/login.rs`, `POST /api/v1/login/challenge`, `POST /api/v1/login` |
| a browser signed in by the CLI's approval of its code | `/api/v1/browser/*` |
| cookies, `Host` and `Origin` checks, the Content Security Policy | `src/guards.rs` |
| step-up for members, roles, CAs and revocations | `POST /api/v1/stepup` |
| the per-tenant hash-chained audit | `src/audit.rs`, `GET /api/v1/audit` |
| tenant export, a backup of one tenant for its owner (crs-jnep.27) | `src/export.rs`, `GET /api/v1/export` |
| the frontend (a placeholder until G1) | `src/frontend.rs` |
| the GUI's control API (chisel-rs-app, decision 0010 §4): one request per `POST`, and a WebSocket for requests and the events of watched fleets (crs-jnep.31) | `src/control.rs`, `POST /api/v1/control`, `GET /api/v1/control/events` |

Tenant isolation is tested against a hostile second tenant, in the data layer
(`src/data/sqlite.rs`) and over the API (`tests/hostile_tenant.rs`).

## Running it

```bash
cargo run -- --origin https://control.example --domain example.org --database control.sqlite
```

It serves plain HTTP on `--listen` (default `127.0.0.1:8443`) for a TLS-terminating proxy at
`--origin`; in-binary TLS comes with packaging (C5). At first start, and with `--new-tenant`,
it writes a one-time set-up URL to `<database>.setup-url` (for example `control.sqlite.setup-url`)
and prints only that file's path. The file is created afresh with mode 0600 and never through a
link; the token is never printed, since stdout often ends up in the journal or a container's log.
Open the URL, or post its token to `POST /api/v1/setup`, then delete the file.

### Limits, and the client address behind a proxy

Every limit has a default and a flag (behaviour B-522, threat model T-CP-10 and T-CP-20):
`--limit NAME=BURST/PER_MINUTE` for the buckets `sign-in`, `tenant-sign-in`, `tenant-network`,
`codes`, `tenant-codes`, `events`, `tenant-events`, `tenant-api` and `credentials`;
`--max-body BYTES` (64 KiB); `--pending N` and `--pending-per-address N` (the waiting room, 10 000 and 32);
`--limit-buckets N` (65 536). A refusal is `429 rate-limited` with `Retry-After` (and
`retry_after` in its body). `tenant-api` counts every signed-in request, over REST, the control
POST or the event socket alike.

The sign-ins naming a tenant count twice: against that tenant's share for the client's network
(`tenant-network`, an IPv4 /24 or an IPv6 /48, 30 at once then 20 a minute) and then against the
tenant as a whole (`tenant-sign-in`, 3000 then 1800 a minute). A flood naming your tenant from a
few networks spends only their shares, so operators elsewhere keep signing in; only a flood from
about 90 networks at once empties the tenant-wide backstop (threat model T-CP-20).

Limits count by client address: the TCP peer, IPv4 as itself and IPv6 by its /64. Behind a
TLS-terminating proxy every request comes from the proxy, so name it with `--trusted-proxy
ADDR[/PREFIX]` (repeat it for several). **List only proxies you run**: a trusted proxy's
`X-Forwarded-For` decides the address that the limits count, the audit records and the CLI's
`--approve` prompt shows, so trusting a hop a client controls lets that client choose all three. A
network broader than /8 (IPv4) or /32 (IPv6) is refused. Only from those peers is the header
believed, and the client is its right-most entry that is not itself a trusted proxy; the proxy must
append the address it saw (nginx `proxy_add_x_forwarded_for`, Caddy and HAProxy do by default).
Entries with a port (`192.0.2.1:5000`, `[2001:db8::1]:443`) or an IPv6 zone are read as their
address; an entry that is no address counts as a client of its own. Without `--trusted-proxy` the
header is ignored.

## Exporting a tenant

A tenant owner downloads everything the tenant has with `GET /api/v1/export` (behaviour B-539,
B-540), with a fresh sign-in (step-up): one JSON document, `format` `chisel-control-export`, `version` 1, with the tenant and the
sections `members`, `cas`, `revoked_key_ids`, `fleets` and `audit` (the whole chain with its
head). A reader ignores sections it does not know, so later slices add theirs without a new
version. `chisel_control_plane::export::check` verifies a document offline: its format and
version, every link of the audit chain, and that the chain ends at its head. That catches damage
and a cut-off chain, not a careful rewrite: the hashes are unkeyed and the head is in the same
file. To make the chain tamper-evident, pin a head from `GET /api/v1/audit` at the time and check
later exports against it with `export::check_pinned`. It holds no session,
token or private key, and nothing of another tenant. It is the tenant's records in the clear:
keep it as you keep the database.

Exports are heavy, so they are bounded (flags in brackets): a tenant's own bucket
(`--limit tenant-export=2/1`), a few at once across all tenants (`--exports 2`), a size cap
(`--max-export 67108864`) and a timeout (`--export-timeout 30`). Each one is audited as
`tenant.export` with its size. Importing an export is not built yet.

## The sign-in protocol, for a CLI

`chisel control login` (crs-jnep.25; `chisel help control`) is the CLI's half: it pins the origin
it was given and signs only a challenge that names it (behaviour B-508), and `--approve` shows
which browser asked before it signs it in (B-509). What binds a signature to this service is the
challenge's `service:` line, not the namespace's domain (the extension domain, which need not
match the host): the service checks a signature against the challenge text it stored, which names
its own origin, and any other implementation of it must do the same. The steps, for any other client:

1. `POST /api/v1/login/challenge` `{"tenant","operator"}` → `{"id","challenge","namespace"}`.
2. Sign `challenge` with SSHSIG (SHA-512) in `namespace` (`ssh-keygen -Y sign -n <namespace>`
   gives the same armored signature).
3. `POST /api/v1/login` `{"id","signature"[,"certificate"]}` → `{"token","expires"}`; send the
   token as `Authorization: Bearer <token>`.
4. A browser shows a code: `GET /api/v1/browser/requests/<code>` shows who asked, and
   `POST /api/v1/browser/approve` `{"code"}` signs it in (or refreshes its step-up).

## The control API, for a GUI

The GUI's frontend speaks one typed, versioned API to every endpoint (decision 0010 §4): the
types are `chisel_app::api` in `crates/app`, which this workspace takes by path rather than
mirroring, and `fixtures/control_api.json` holds every message (the tests send them over the
real transport).

- `POST /api/v1/control`, `Content-Type: application/json`: one request `{"v","id","cmd",…}`,
  one response `{"v","id","ok"|"error"}`, with the HTTP status of its outcome.
- `GET /api/v1/control/events`: a WebSocket. Send requests as text messages and read their
  responses; after `{"cmd":"watch","fleets":[…]}` it also sends the events of those fleets.

Both need a signed-in session and keep the routes' guards (the upgrade checks `Origin` itself).
A message is at most 64 KiB, a session holds at most four sockets, and a socket closes when its
session ends. Every socket message counts against the tenant's `tenant-api` rate before it is
read; over it, the socket answers the control API's `rate-limited` refusal with the request's id
and `retry_after` (seconds), and stays open, but a socket refused more than 32 times in a row is
closed with 4029. `hello` says what is served: today `hello`, `watch` and `fleets.list`. The
engine's commands are `not-available`, and so are the node, release and rollout commands until
slices C2 to C4 bring their data.
