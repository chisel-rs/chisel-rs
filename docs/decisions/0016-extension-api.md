# 0016: A public extension API, so out-of-tree crates can add capabilities (v0.5)

Status: accepted (bead crs-3kjg). Every recommendation below was first taken provisionally; the maintainer has
since accepted all ten open questions as written. The implementation beads are Extension API 1/9 to 9/9.

Go source references are relative to `upstream/chisel/`; protocol sections (§) refer to
[protocol.md](../protocol.md). Related: [0004](0004-embedding-api.md) (the embedding API and its semver),
[0005](0005-extension-mode.md) (capabilities, negotiation, wire names), [0006](0006-client-key-identity.md)
(identities and their per-feature grants), [0013](0013-reverse-vpn.md) §10 (the shared allow/deny
evaluator), [0014](0014-layer-2-vpn.md) §12 (layer 2 lives out of tree, on this API),
[0015](0015-fleet-admin.md) (fleet admin) and [0017](0017-role-symmetry.md) (role symmetry).

**Amended for role symmetry (0017 §3.6, bead crs-olrs).** §3 and §6 now describe **one** `Extension` trait for
both roles, a `Principal` that is an identity or a peer, and sections that may sit in the identities file or
the peers file. What steps 1 to 9 decided while building is in
[extension-api-amendments.md](../extension-api-amendments.md).
Steps 1 to 6 built the server side as `ServerExtension` with `global_request` and `channel`;
step 7 renames it to `Extension` with `on_request` and `on_channel`, a breaking change of the experimental
surface (§2), so `API_LEVEL` is bumped there.
Step 8 (the CLI) moved the command line into `chisel_rs::cli`, with `run_with` and `Registry`, and settled the
flags' behaviour without the feature: amendment A9.
Step 9 (the conformance lane) runs the example through `chisel-ext-example` as a third binary: amendment A10.

## Context

Every capability so far (`identity`, `vpn`, `vpn-offer`, `mappings`) is built into the core crates. The
maintainer has decided that layer 2 does **not** join them: bridging code, TAP handling and the `vpn-l2` wire
live in a separate repository, `chisel-rs-l2`, so that the LAN-bridging attack surface and its privileged
setup are absent from every build that did not ask for it (0014 §12). That only works if the core offers a
**supported seam**. Today there is none:

- The negotiation types are `#[doc(hidden)]` in `chisel_core::extensions` (`Capability`, `Offer`, `Answer`);
  the lists of capabilities are built inside the server and client crates.
- Unknown global requests and channel types are dispatched by hand in `crates/server/src/session.rs`
  (`global_request_unknown`, `channel_open_unknown`): mappings, then the VPN names, then refusal.
- The identities loader rejects any field it does not know (`deny_unknown_fields`, 0006 §8), so an out-of-tree
  feature cannot have a grant in the identities file at all.
- The evaluator (`chisel_core::policy`: `Rule`, `Lists`, `Flow`, `evaluate`, `Denial`) and the audit writer
  are internal.
- `chisel_rs` (decision 0004) re-exports only the handles, configs, errors and log sink. It promises
  nothing about the internal crates.

The same seam would serve any later extension, and the maintainer noted the fleet admin (0015) might use it.
This record designs it. Implementation follows once it is accepted.

## Decision

### 1. Principles

1. **A narrow, typed, versioned surface.** An extension sees what it needs and nothing else: the session's
   principal, its own policy sections, the shared evaluator, logging and audit, and its own requests and
   channels. Never keys, never raw SSH, never another extension's data (§4).
2. **Off unless two things say on.** The embedding binary must **register** the extension (compile it in and
   hand it to the library), **and** the server must **enable** it by name. The stock `chisel` binary
   registers none, so it cannot load one. The extension is also off per session unless negotiated (0005 §4)
   and per identity unless that identity has a grant (§6).
3. **Extensions only add** (0005 §4). They cannot change the meaning of `config`, `ping`, the `chisel` channel
   or any built-in capability, and cannot take part in authentication decisions.
4. **No code is loaded at run time.** No `dlopen`, plugin directory, WASM or script host. An extension is a Rust
   crate linked into a binary somebody built (§9).
5. **Same rules as the built-ins.** An extension is negotiated like `vpn`, authorised like `vpn`, reloaded like
   the identities file and audited like mappings. The API exists so those mechanisms are shared, not copied.

### 2. Where it lives, and how it is versioned

**Surface.** A new module tree in the `chisel_rs` facade, behind a cargo feature **`ext`** (off by default; the
stock binary does not enable it):

| Path | Holds |
|---|---|
| `chisel_rs::ext` | the shared types: `Principal`, `SessionFacts`, `Section`, `Reply`, `ExtChannel`, `Error`, `Refusal`, `AuditEvent`, `API_LEVEL` |
| `chisel_rs::ext::policy` | the evaluator: `Rule`, `Lists`, `Flow`, `Consumer`, `Denial`, `evaluate`, `parse_lists` (a stable subset of `chisel_core::policy`) |
| `chisel_rs::ext::Extension` | the one trait an extension implements, for either role (`ext` feature) |

Each item is a deliberate re-export or a new wrapper type, as 0004 §5 requires ("anything an embedder asks for
is a new, reviewed addition to `chisel_rs`"). **No internal crate type appears in a signature**: no `russh`
type, no `chisel_core::vpn` type. That keeps `vendor/russh` and the internal crates free to change.

**The promise.**

- **Same semver as the rest of `chisel_rs`** (0004 §6): `cargo semver-checks` covers the `ext` feature, in the
  existing semver job run with `--all-features`. The traits, the context types and the error enums are
  `#[non_exhaustive]` where they can grow; trait methods added later have default bodies, so an existing
  extension keeps compiling.
- **`ext::API_LEVEL: u32`**, an integer bumped on every breaking change of the API, and an `api_level()`
  declaration on each extension. The library refuses to register an extension that declares a level it does
  not support, with a message naming both. Cargo already stops two incompatible versions resolving, so this is
  for the case that matters in practice: two crates that both depend on `chisel-rs` but disagree about it
  at the binary that links them, and a clear error instead of a trait-mismatch compile error pages long.
- **Experimental in 0.5.** The first release marks the `ext` module **experimental**: a breaking change is
  allowed in a minor release (0.5 to 0.6), with a changelog entry and a bumped `API_LEVEL`. It is promoted to
  the 0.x additive-only promise once **two extensions have been built on it** (`chisel-rs-l2` and the in-tree
  example; the fleet admin counts if it ever uses it, §12). Promising stability before the first real user
  has pushed on it would freeze our mistakes. The out-of-tree repository pins `chisel-rs` exactly until then.
- **The wire is a separate promise.** An extension's capability version (`vpn-l2` 1) is its own, negotiated
  and owned by the extension (0005 §4). `API_LEVEL` and capability versions are independent.
- **MSRV** follows the workspace, as 0004 §6.

### 3. What an extension is

An extension is **one object**, registered the same way on a client or a server (0017: anything one role can
do, the other can do too). Which role the node plays does not change what the extension implements: whoever
receives a request or a channel runs the handler.

```rust
/// Registered with `server::Config::extensions` or `client::Config::extensions`
/// (a `Vec<Arc<dyn Extension>>`).
pub trait Extension: Send + Sync + 'static {
    /// The capability: name, versions implemented, whether it uses wire names (0005 §4).
    fn capability(&self) -> Capability;
    fn api_level(&self) -> u32 { API_LEVEL }
    /// The sections of the identities, peers and policy files that belong to this extension (§6).
    fn sections(&self) -> Vec<SectionSpec> { Vec::new() }
    /// Other capabilities that must also be agreed, for example `identity` (§5).
    fn requires(&self) -> Vec<&'static str> { Vec::new() }

    /// Called once when the node is built, with the extension's settings object (§8).
    fn init(&self, settings: &serde_json::Value, host: &Host) -> Result<(), Error>;

    /// Negotiation, dialer: extra data for the offer of this session.
    fn offer(&self, ctx: &SessionCtx) -> Option<serde_json::Value> { None }
    /// Negotiation, acceptor: accept one of the offered versions (with optional answer `Data`), or
    /// decline with a reason (logged; 0005 §3).
    fn accept<'a>(&'a self, ctx: &'a SessionCtx, offered: &'a [u32]) -> BoxFuture<'a, Decision>;
    /// Negotiation, dialer: called once with the agreed version and the acceptor's answer `Data`.
    fn on_negotiated<'a>(&'a self, ctx: &'a SessionCtx, data: Option<&'a serde_json::Value>)
        -> BoxFuture<'a, ()>;

    /// Either role: a global request named `<local>@<domain>` that the peer sent (only the names
    /// this extension declared).
    fn on_request<'a>(&'a self, ctx: &'a SessionCtx, local: &'a str, payload: &'a [u8])
        -> BoxFuture<'a, Result<Reply, Refusal>>;
    /// Either role: a channel of a declared type that the peer opened. The extension owns it until
    /// it returns.
    fn on_channel<'a>(&'a self, ctx: &'a SessionCtx, local: &'a str, payload: &'a [u8], ch: ExtChannel)
        -> BoxFuture<'a, Result<(), Refusal>>;

    /// The session ended, for any reason. Release everything the session held.
    fn session_closed(&self, ctx: &SessionCtx) {}
}
```

Methods return boxed futures because a trait object must be dyn-compatible; the crate does not need
`async-trait`. The §6 loader methods (`parse_section`, `validate_all`, `policy_changed`) and `on_disable` (§8)
are on the same trait.

**Only negotiation follows the transport role** (0017 §2), because the exchange of 0005 §2 is directional: the
dialer offers (`offer`, `on_negotiated`) and the acceptor answers (`accept`). A node that does both runs each
for the sessions where it is that end; `ctx.role()` says which. Everything after the capability is agreed is
the same on both ends: either may call `ctx.request` and `ctx.open_channel` (§4), and either runs
`on_request` and `on_channel` for what its peer sends. Settings that make sense on one role only (an
acceptor's listener limits) are the extension's own settings, not a second trait.

**What the core does for it:**

- **Negotiation.** The extension's `Capability` joins the lists each node builds (0005 §2). The
  acceptor calls `accept` when the offer names the capability and the principal is known; `Accept` and `Data`
  come from the `Decision`. A declined capability is left out of `Accept` with the reason logged, exactly like
  `identity` for a password session (0006 §6).
- **Wire names.** The extension declares **local** names (`vpn-l2-setup`, `vpn-frames`); the core composes
  `<local>@<session domain>` (0005 §4) and routes. An extension never sees the domain's string and cannot
  send a name it did not declare. No domain means no wire-name extension is agreed (0005 §4, unchanged).
- **Dispatch gate.** A request or channel for an extension is routed only if that extension was agreed **for
  this session**. Otherwise the core refuses it as unknown (channel: `UnknownChannelType`; request: the
  existing failure reply), so an extension never has to defend against an un-negotiated peer (T-EXT-2).
- **Registration checks, at `Server::new` and `Client::new` (the same code):** names are unique; a capability name may not
  equal a built-in (`identity`, `vpn`, `vpn-offer`, `mappings`, `quic`, `masque`, `admin`) or one registered
  earlier; local names may not equal `config`, `ping`, `chisel` or a built-in wire name; each name is a short
  lowercase identifier (0005 §4); `requires` names exist; section specs do not collide (§6). Any failure is a
  config error that names the extension.
- **An extension that is registered but not enabled** costs nothing: it is not offered, not accepted, has no
  sections loaded, and its `init` is not called.

### 4. What an extension sees, and what it never does

`SessionCtx` is a cheap, cloneable handle to one session, on either end. It exposes:

| Item | Detail |
|---|---|
| `id()` | the session number used in log lines (`session#N`) |
| `role()` | `Dialer` or `Acceptor` (0017 §2) |
| `principal()` | `Option<Principal>`: who the **other end** is; see below |
| `facts()` | `SessionFacts`: peer address as this node sees it, whether the key exchange was post-quantum hybrid, whether a verified mTLS client certificate was presented (and its identity string), the agreed version (the domain string is not here: names are composed by the core, §3) |
| `section::<T>()` | the principal's own policy section, already parsed (§6) |
| `policy()` | the shared evaluator with the live global lists (§7) |
| `log()`, `audit()` | the session's logger and audit writer, prefixed and attributed (§7) |
| `generation()`, `cancelled()` | a relaxed-atomic counter of the policy generation, and a future that completes when the session or the extension is being closed (§5, §8) |
| `request(local, payload)`, `open_channel(local, payload)` | send the extension's **own** declared request or channel type to the peer (either side), size-capped (§5) |
| `close_session(reason)` | end the session, for example on revocation |

`Principal` is the other end as **this node authorised it**, one of two kinds: an **identity** (the acceptor's
view of a dialer, from the identities file) or a **peer** (the dialer's view of an acceptor, from the peers
file of 0017 §4). It holds: the **kind**, the **name** in that file, the **public key fingerprint**
(`SHA256:…`; for a peer, the pinned host key), the key algorithm, how
the session authenticated (`Key`, `Password`; as built, also `Certificate`, with the certificate's fingerprint
beside the key's: [amendment A8](../extension-api-amendments.md)), and the built-in grants as booleans (`has_remotes`, `has_vpn`,
`has_mappings`: a coarse view that does not freeze the internal grant structs). The principal is a snapshot of
who authenticated; the *current* permission is always read through `section` and `policy` (0006 §8: live
lookups, never a cached decision). A session to an acceptor that matches no peers entry has **no principal**
(0017 §3.5), so it has no sections and no grants.

**What is exposed:** the facts above, the public key **fingerprint and algorithm** (the full public key only
on request through `principal().public_key()`, because a grant file refers to keys by their text), the
evaluator, and logging and audit.

**What never is:**

- The server's **host key**, the client's **private key**, the `--auth` or authfile **passwords or hashes**, the
  identities file's **other identities**, other extensions' sections, TLS and ACME material, the PEM or
  passphrase of anything.
- Raw `russh` handles, channels, the `Session` object, the SSH `Handle` (so an extension cannot send a
  built-in request or open a `chisel` channel, and cannot read or edit the `config` exchange). Its only
  outbound path is `request` and `open_channel` with names it declared.
- A way to change an authentication result, a built-in grant, the identities index or another capability's
  negotiation. There is no "set principal" and no "add grant".
- Environment, files or sockets of the host: the library hands out none. (The extension is Rust code and may
  open files and sockets itself, §9, but nothing in the API is a back door to ours.)

Logged secrets: the `Debug` and `Display` impls of every context type redact keys and payloads, and
`log().debug()` is the only place an extension can print a payload (as with 0006 §5).

### 5. Threading, async and backpressure

- **Runtime.** Extensions run on the **embedder's tokio runtime**, the one the handles already use (0004 §3).
  The library spawns no thread of its own for them and installs no signal handler. All traits require
  `Send + Sync + 'static`.
- **Global requests are in order, per session.** SSH replies must follow request order, so the core awaits
  each extension request handler before taking the next global request of that session. A handler therefore
  has a **deadline** (default 30 s, `host.request_timeout`): past it the core replies failure, cancels the
  future and logs it. Work that takes longer should be started from the handler (`tokio::spawn`) with the reply
  sent first; the long-lived part belongs in a channel.
- **Channels are independent.** Each channel handler runs in its own task. A slow extension channel never
  delays the session loop, other channels or the built-in tunnels.
- **Backpressure is the channel's.** `ExtChannel` implements `AsyncRead + AsyncWrite + Unpin + Send`, plus
  `split()`. A write completes only when SSH has window for it (the existing flow control), so an extension
  that reads more slowly than the peer sends makes the peer wait instead of growing memory; there is **no
  unbounded queue in the core**. An extension that wants to drop instead of wait (frames; 0014 §2.2) keeps its
  own **bounded** queue with tail drop and counts the drops itself.
- **Limits the core enforces for every extension** (an extension may only lower them, in `Capability`):
  request and channel-open payloads are capped at 64 KiB (the mappings cap is 4 KiB, 0011 §7; an extension
  that needs more says so in its channel); at most 8 concurrent channels per session per extension; at most
  4 outstanding requests it sent and has not had answered; a global limit of extension channels per server
  (`--extension-max-channels`, default 1024). Exceeding one is a refusal with `Limit`.
- **No blocking.** Handlers must not block the runtime. A blocking call (a `ioctl` on a TAP, a DNS lookup) goes
  through `tokio::task::spawn_blocking`; the docs say so, and the example extension shows it. The core does not
  police this: it is in-process code (§9).
- **Cancellation is cooperative and promised.** `ctx.cancelled()` completes when the session ends, the
  identity is revoked, or the extension is disabled (§8). The core also aborts a channel task **after a
  grace period** (default 5 s) if it has not returned, so a stuck handler cannot hold a session or its slot.
- **Panics are contained.** A panic in a handler is caught at the task boundary: that session is closed, the
  panic is logged at warn with the extension's name, and the core keeps running. After **3 panics in 10
  minutes** the extension is disabled for new sessions (§8). This relies on `panic = "unwind"`; an
  embedding binary built with `panic = "abort"` loses it, which the docs state.

### 6. Principals, policy sections and reload

An extension's permissions live in the same files as everyone's, as **opaque sections** that the core stores
and the extension validates. This is the one part that touches the loader.

**Which file.** A section sits in an **identity entry** (what this node grants a dialer, in the identities
file) or in a **peer entry** (what this node grants an acceptor it dialed, in the peers file of 0017 §4),
through the same `SectionSpec`, the same loader and the same all-or-nothing reload. The file follows the
session: `ctx.section` reads the identities file on an acceptor session and the peers file on a dialer session.
The rules below say "identity" for both kinds of entry. The two files have separate names, so a lookup never
crosses from one to the other.

**Where a section may live.** `SectionSpec` names a **path**; two shapes are allowed, so 0014's `vpn.l2` and a
free-standing grant both work:

| Path | Example in an identity | Meaning |
|---|---|---|
| `["vpn", "l2"]` | `"vpn": {"allow": […], "l2": {…}}` | a sub-key of a **built-in object that reserves extension slots**. In v1 only `vpn` reserves them; adding another parent is a reviewed change to the loader |
| `["<name>"]` | `"fleet-x": {…}` next to `remotes` | a new identity-level field. The name must equal the extension's capability name, so it cannot collide with a built-in field |

The **global policy file** gets the matching shape: a top-level `"ext": {"<capability>": {…}}` object (so the
`--vpn-policy` style lists of 0013 §10 can carry an extension's own global section next to `allow` and `deny`).

**How the loader treats it** (0006 §5, §8; the rules do not weaken):

1. The loader first removes every section that a **registered and enabled** extension declared, then applies
   the existing strict typed parse to the rest. An unknown field that nobody registered **still fails the
   load**, so an older server never ignores a newer permission.
2. A section present for an extension that is **not registered, or registered but not enabled**, fails the
   load with `identity "alice": section "vpn.l2" belongs to extension "vpn-l2", which is not enabled`. A grant
   must never be silently ignored (the same rule as `admin` without `--admin`, 0015 §2).
3. The core hands each raw JSON value to the extension's `parse_section(owner, raw) -> Result<T, String>`,
   where `T: Send + Sync + 'static` is the extension's own validated type, with the identity name for its error
   messages. The core stores it as `Arc<dyn Any>` in the same **snapshot** as the built-in index (the
   snapshot of `crates/server/src/identities.rs`), so no reader sees a new section next to old addresses.
4. A section on a **password user** is a load error (a peers file has no password peers, 0017 §4), as for every extension feature (0006 §8): "needs a key
   identity". The core checks this before calling the extension.
5. **All or nothing.** If any identity's section fails `parse_section`, the whole reload fails, the last good
   snapshot stays live, and the error is logged with the extension's name (0006 §5). The extension can also
   run a **cross-section check** after the whole snapshot parsed (`validate_all(&Snapshot)`, for example "no two
   identities share a static address"), failing the reload the same way.
6. **Reload** is the identities file's: file watch with debounce, SIGHUP, and `Server::reload` (0006 §5). The
   extension does not read or watch the file and has no I/O of its own for it. After a successful reload the
   core bumps `generation()` and calls the extension's optional `policy_changed(&PolicyView)`, so an extension
   holding live state (an L2 frame pump) can compare **by generation**, as 0014 §11.2 requires: one relaxed
   atomic load per frame, then a re-read of its section only when the generation moved.
7. **Revocation is the core's.** Removing an identity or one of its keys closes its sessions (0006 §5), and an
   extension sees that as `cancelled()`. A section that *changed* or *vanished* for a live principal is the
   extension's to act on in `policy_changed`; a helper `ctx.close_session(reason)` does it. (Expiry such as
   0014's `not-after` is the extension's own field and its own timer.)

**Reading a section.** `ctx.section::<T>()` returns `Option<Arc<T>>` for **the session's principal**,
from the current snapshot; `None` means no grant (**deny by default**: absent means nothing, 0006 §8). A second
form, `host.section_of::<T>(identity_name)`, is for an extension that needs to look at another identity (for
example to check an address pool); it is restricted to the extension's **own** sections and never exposes
keys.

**A node that dials.** Its sections come from the peers file (0017 §4, bead crs-0cfq), which is the
client-side section file that question 6 asked for: there is no second, extension-only file. Until the peers
file exists a dialer has no principal and no sections, and an extension there is configured by its settings
object (§8) alone. The global `"ext"` object belongs to the policy file of whichever node reads one.

### 7. The evaluator, logging and audit

**Evaluator.** `ctx.policy()` returns a `PolicyView`, a handle to the live global `Lists` and the
principal's section helpers. The extension calls
`policy.evaluate(&grant_rules, &Flow { consumer, dst, proto, host }) -> Result<(), Denial>` (the function of
0013 §10, `chisel_core::policy`, exposed through `chisel_rs::ext::policy`). The order is the shared one:
internal-address rule, global deny, grant deny, grant allow AND global allow, ports and protocol. An extension
can **tighten** by also applying its own rules before or after, but cannot loosen: there is no hook to skip a
step. `Consumer` gains no variants for extensions; an L2 frame filter builds a `Flow` from the frame's L3/L4
fields (0014 §4.1), so one deny model is learned once. The rule grammar (`parse_lists`, the compact string
form) is exported so an extension's section can embed `allow`/`deny` arrays in the same syntax.

**Logging.** `ctx.log()` is the session's `LogSink` handle (0004's per-handle logger): lines carry the
`server:`/`client:` stamp and `session#N:` prefix, and the extension's name as a tag, at `info`, `warn` and
`debug`. It honours `verbose`, and `config.log` takes extension lines like any other. An extension has no way
to write an unprefixed line.

**Audit.** `ctx.audit(AuditEvent { op, outcome, detail, remote })` writes one line in the shape of 0011 §4's
audit: session, **identity and fingerprint filled in by the core, not the extension**, then `ext=<name>`, the
operation and the outcome. `op` is a short lowercase word the extension picks (`attach`, `detach`, `refused`).
The core rate-limits identical events (the "repeat within a minute is counted" rule of 0013 §10), writes to
the same JSON-lines file as the mappings audit when `--audit FILE` is set (open question 3), and logs at info.
Because the core adds attribution, a buggy or hostile extension cannot forge another identity's audit line,
though it can write misleading `detail` text (it is trusted code; §9).

### 8. Registering, enabling, refusing and disabling at run time

**Registering (the embedding binary).**

```rust
let mut config = server::Config::default();
config.extended = true;
config.extension_domain = "example.org".into();
config.extensions = vec![Arc::new(chisel_rs_l2::L2::new())];   // registered; client::Config is the same
config.enabled_extensions = vec!["vpn-l2".into()];                    // enabled, by name
config.extension_settings.insert("vpn-l2".into(), json!({ "tap-pool": ["tap-a", "tap-b"] }));
```

`enabled_extensions` and `extension_settings` are plain config; for a binary built on `chisel_rs::cli`, a
hook `cli::run_with(Registry)` adds the registered extensions and the flags **`--extension NAME`** (repeatable;
enables it) and **`--extension-settings FILE`**, on `server` and `client` alike, (a JSON object keyed by extension name, read with the same
permission checks as the identities file). The extension may add its own flags through the registry, as
`--vpn-l2-taps` is in 0014 §12. All of it requires `--extended`, like every extension setting (0005 §1): using
one without it is a config error that names `extended`.

**Refused at start.** `Server::new` (or `Client::new`) fails, naming the extension, when: it is enabled but not registered ("no
such extension compiled into this binary"); `api_level` is unsupported; `requires` names a capability the
binary does not have; its `init` returns an error (bad settings, a missing TAP pool); a registration check of
§3 fails; or sections it needs cannot load (§6). A **registered but unenabled** extension does nothing and
logs one debug line.

**Refused per session.** `accept` returns `Decision::Decline(reason)`: the capability is not in `Accept`, the
reason is logged with identity and fingerprint on the server and surfaces to the client as "server did not
negotiate X" (0005 §3). Typical reasons: no grant for this identity; a password session; `require-pq` unmet.

**Refused per request.** A handler returns `Refusal`, which carries a stable `code` (`Denied`, `Invalid`,
`Limit`, `Unavailable`, `Internal`; the shape of 0011's errors) and a **peer message** of at most 200 bytes that
the core sends to the peer; a detailed message goes to the log only. Neither may quote a secret or another
identity (the docs and the example say so; the core truncates and strips control characters).

**Disabled at run time.**

- `Server::disable_extension(name)`: stops accepting the capability for new sessions, cancels existing sessions'
  extension state (`cancelled()`; after the grace period the core drops their channels) and calls
  `session_closed` for each. **Whether the SSH session itself closes is the extension's choice at registration**
  (`on_disable: CloseSession | KeepSession`); the safe default for anything with a privileged resource is
  `CloseSession`, and L2 will say so.
- `Server::enable_extension(name)` is deliberately **absent**. Enabling is a start-time decision, so that a
  runtime path cannot be used to switch on a privileged feature. Re-enabling means a restart.
- **The circuit breaker** of §5 calls `disable_extension` itself after repeated panics, with a warn line.
- An **embedder** can wire `disable_extension` to its own control (an admin command, a SIGUSR). The stock CLI
  offers none in v1.
- `Server::extensions() -> Vec<ExtensionInfo>` (name, versions, enabled, disabled-because, sessions using it)
  feeds logs and `describe` (§12).

### 9. The security model: an extension is trusted code

**An extension runs in-process, with the full privileges of the chisel process. There is no sandbox, and this
design does not pretend to build one.** Everything in §4 narrows the *API*, which prevents mistakes and bounds
a *well-behaved* extension; it does not stop a malicious crate, which can read the process's memory, files and
environment, open sockets, and call `unsafe` Rust. The security of loading an extension is therefore the
security of linking a dependency.

**Who decides what may load** (each layer is a separate decision, none implies the next):

1. **The binary's author** decides what is compiled in. Nothing is discovered at run time: no plugin directory,
   no `dlopen`, no URL, no environment variable that names code. The stock `chisel` and `cargo install
   chisel-rs` register none; there is deliberately **no** global `inventory`/`ctor`-style auto-registration, so
   a crate that is merely linked cannot register itself.
2. **The operator** decides what is enabled (`--extension NAME`), on top of `--extended` and a domain if the
   extension needs wire names. An operator who is not the binary's author can only turn on what the author
   shipped.
3. **The identities file** decides which identity may use it (a section per identity, deny by default, key
   identities only).
4. **The peer** must ask for it in the offer (0005 §2).

**What the core still guarantees against a buggy or misguided (not hostile) extension:** no access to keys or
passwords through the API; no way to change authentication or built-in grants; attribution of audit lines done
by the core; size, count and time limits; panic containment; a dispatch gate that refuses un-negotiated peers;
all-or-nothing section reloads; registration checks that stop name collisions with the built-ins and Go's
names. These are *API hygiene*, and the threat model says so (§4.11).

**Supply chain.** An out-of-tree extension is the embedder's dependency, reviewed by whoever builds the binary
(`cargo vet`/`cargo deny` are theirs). The `chisel-rs` repository's own CI never builds third-party
extensions. The docs say that an extension that touches privileged resources (L2: TAP devices and a LAN
bridge) should itself be built unprivileged where it can (0014 §3, §11.1): the process's privilege is the
ceiling for every extension in it.

**Not built, and why.** *Process isolation* (an extension as a child process over a socket) is the real
sandbox, and the shape of the API (serialisable requests, `ExtChannel` as a byte stream, no shared mutable
state) does not preclude adding it later as a second implementation of the same traits. It is a large feature
with its own protocol and is not worth its cost before there is more than one extension. *WASM* is rejected for
the same reason and because L2 needs a TAP, which a guest cannot open. *Signing or allow-listing extension
crates* belongs to the embedder's build, not to a library that does not load code.

### 10. Testing

- **An in-tree example extension**, `crates/ext-example` (publish = false, not in the default build of
  `chisel-rs`), the extension that **exercises the whole API**. It declares capability `example` v1 and v2 with
  wire names, a global request `example-echo`, a channel type `example-stream` that echoes with a bounded
  queue, a section `example` (and a `vpn.example` sub-key) with a small grammar and an `allow`/`deny` list,
  uses the evaluator, writes audit lines, counts drops, and has a settings object. It also has deliberately
  misbehaving modes behind settings: panic in a handler, hang past the deadline, return an oversize reply, and
  ignore `cancelled()`.
- **A test binary** `chisel-ext-example` (server and client sub-commands) builds on `cli::run_with`.
- **Rust tests in each crate** (unit): registration checks (duplicate names, collisions with built-ins and with
  `config`/`ping`/`chisel`, bad `requires`, bad API level); section parsing and the loader rules (unregistered
  section fails, unenabled section fails, password-user section fails, one bad section keeps the last good
  snapshot, `validate_all` failure); the dispatch gate (un-negotiated request refused, un-negotiated channel
  rejected); limits; the panic breaker; redaction of `Debug`; `API_LEVEL` mismatch.
- **Conformance, extension lane** (`conformance/ext/`, 0005 §6): `TestExtApi…`, **rust-rust** only (the example
  extension needs both ends): negotiation picks the highest version; an unenabled extension is not offered;
  a Go peer on either side sees plain chisel (**`TestExtFallbackExample…`, go-rust and rust-go**, as for every
  extension); echo request and channel; a bad section fails the start and a bad reload keeps the old policy; a
  revoked identity closes the channel; a hung handler is cut at the deadline; the breaker disables after three
  panics; the audit line carries identity and fingerprint that the extension did not supply.
- **The compile-time contract.** A test crate implements **every** trait method with the shipped defaults
  removed, so an additive trait change that forgets a default body fails CI, and the `ext` feature stays in the
  `cargo semver-checks --all-features` job.
- **Fuzz** the section parser entry and the payload caps with the existing fuzz targets (crs-wwxa.6).
- **The off path stays proven.** The ratchet and the extended-but-alone lane are unchanged (0005 §5): the
  `ext` feature adds no `config` key, no header and no log line unless an extension is enabled.
- **`chisel-rs-l2`'s own CI** builds against the pinned `chisel-rs`, and a nightly job builds it against
  `chisel-rs` `dev` so API breaks are seen before a release (§12).

### 11. How `chisel-rs-l2` sits on it

| 0014 needs | Served by |
|---|---|
| capability `vpn-l2` v1, agreed only with `--vpn-l2` and an `l2` grant | `capability()`, `accept()` reading `ctx.section::<L2Grant>()`; `requires()` lists `identity` and `vpn` |
| `vpn-l2-setup@D` global request (MTU, MAC, reply with granted MAC and bridge) | `on_request("vpn-l2-setup")` |
| `vpn-frames@D` channel, length-prefixed frames, bounded queue with tail drop | `on_channel("vpn-frames")` and `ExtChannel`; the extension owns the queue (§5) |
| the identity's `vpn.l2` entry (`macs`, `max-pps`, `not-after`, `require-pq`, the frame filter) | section path `["vpn","l2"]`, parsed and validated by L2's `parse_section`; `validate_all` for pool conflicts |
| revocation closes the frame channel **before the next frame** (0014 §11.2) | `ctx.generation()` relaxed load per frame; `cancelled()` for key removal; `policy_changed` |
| `require-pq`, `require-client-cert` | `ctx.facts().pq` and `.client_cert` |
| the optional stateless L3/L4 frame filter using the shared evaluator | `ctx.policy().evaluate(...)` with `Flow` built from the frame |
| `l2 attach`, `l2 detach`, `l2 refused` audit lines, one TAP per session | `ctx.audit(...)`; `session_closed` releases the TAP |
| TAP pool ownership and checks, the bridge, `EBUSY` | L2's own code and privilege (0014 §3, §11.1); **none of it in the core** |
| counters by reason in `stats` | open question 4 |
| password users never get L2 | the loader rule of §6.4, then `accept` |

The layer-2 design (0014) is unchanged by this record except that its "seams" list (0014 §12) becomes this API.
The repository, release process and the `chisel-rs-l2` threat-model rows are crs-ynse's concern; **this API
does not depend on L2 existing**, and the example extension is the in-tree proof that it works.

### 12. How the fleet admin could sit on it

The fleet admin (0015) is **not** built on this API in v1, and the design recommends it stays in tree. It
rewrites the node's own configuration, atomically with rollback, and signs and verifies bundles against core
state: exactly the privileged, internal operations an extension is forbidden to do (§4). What the API gives the
admin instead:

- The admin protocol's **framing and request shape** (0011 §4, 0015 §4) could be implemented as an `ExtChannel`
  consumer, so `admin@D` is a candidate for a *later* port onto the API once there is a second real extension.
  That would let a deployment build a node without admin at all, as it can build one without L2. Not before.
- `describe` (0015 §3) reports `Server::extensions()`: name, versions, enabled state, why disabled, so the
  fleet sees which nodes run which extension.
- **Extension sections are not pushable in v1.** A bundle (0015 §5, §6) changes only the core's own pushable
  config; an extension's section and settings stay a local-file matter. A pushable section would let a stolen
  admin key reconfigure a privileged extension, which 0015 §10 deliberately forecloses for keys and listen
  addresses of the core. If an extension ever opts in, it declares it in its `SectionSpec` (`pushable: true`,
  default false), and the admin's per-node limits and two-person rule apply as for any field. The recommendation
  is to wait for a use.
- The admin's own **grants** stay a built-in identity field (`admin`, 0015 §2); it is not an extension section.

### 13. Alternatives considered

- **Cargo features in the core** (keep L2 in tree, behind `--features l2`). Rejected by the maintainer (0014
  §12): the code and its review burden stay in the repository, and every release is a decision about it.
- **A dynamic plugin system** (`dlopen`, WASM, a subprocess protocol). Rejected for v1 (§9): no stable Rust ABI,
  a plugin directory is a privilege-escalation path, and none of it adds isolation for in-process code.
- **A fork of the server** with hand-written hooks. This is what the design replaces: it forks the security
  fixes along with the code.
- **Exposing `chisel_core` and `russh`** and calling it the extension API. Rejected: it freezes internals and
  gives raw SSH to third-party code (§4).
- **`inventory`-style auto-registration.** Rejected (§9): a crate that is only linked must not be able to
  switch itself on.

## Consequences

- Layer 2 and any future capability can live outside the repository without forking, and the core carries no
  bridging code. The stock binary is unchanged, and stays provably Go chisel without `--extended` (0005 §5).
- The shared mechanisms (negotiation, the dispatch gate, strict identity sections, reload, the evaluator, audit)
  become a reviewed, tested API instead of copies per extension. The built-ins can be moved onto it later, one
  at a time, without a flag day.
- The core takes on an API to keep stable: the experimental period (§2) bounds that cost until two extensions
  have used it.
- **In-process trust is the cost** (§9). An enabled extension has all the process's privileges, so enabling one
  is as sensitive as shipping a dependency, and the documentation says so wherever it describes the API.
- The identities loader gains one controlled exception to "unknown fields fail the load" (registered and enabled
  sections), with an explicit error for the rest, so 0006 §8 still holds.
- Costs: one new feature, one new example crate and conformance lane, a new threat-model section (§4.11), and an
  `API_LEVEL` to maintain.

## Open questions for review, with a recommendation each

1. **Where the opaque policy section lives.** Both shapes in §6 (a sub-key of `vpn`, or an identity-level field
   named after the capability), or only a single `ext` object per identity? *Recommend both*: `vpn.l2` is what
   0014 already specifies and matches how operators think; the identity-level field covers extensions that have
   nothing to do with the VPN. A single `ext` object is simpler for the loader but breaks 0014's examples.
2. **Experimental period.** Mark the `ext` surface experimental in 0.5 (§2) and promote it after two
   implementers? *Recommend yes*; the alternative, stable from the first release, makes the first mistake
   permanent. `chisel-rs-l2` pins exactly meanwhile.
3. **One audit file for everything.** Rename `--mappings-audit` to a general `--audit FILE` that mappings and
   extensions share, keeping the old flag as an alias? *Recommend yes*: one place to read, one rate limiter.
   The alias keeps 0.3 deployments working.
4. **Counters in `stats`.** Should an extension register named counters (drops by reason) that the SIGUSR2 stats
   line and `describe` include? *Recommend yes*, as `ctx.counter("name")` returning a handle with `add(n)`,
   because L2's drop counters are part of its safety story (0014 §7); the stats line prints them under the
   extension's name.
5. **Cargo feature default.** `ext` off by default (the recommendation) or on? *Off*: the stock binary should
   not carry an API nothing in it uses, and embedders opt in knowingly.
6. **A client-side section source.** Allow a client extension a policy file with the same reload (§6, last
   paragraph), or only a settings object? *Recommend the file*, because the reverse VPN's `--vpn-offer-policy`
   already needs it and one mechanism is cheaper than two. **Since 0017 the file is the peers file** (§6).
7. **Runtime enable.** Confirm that there is no `enable_extension` after start (§8)? *Recommend confirm*; a
   runtime switch-on is exactly what a stolen admin key (0015 §10) would want.
8. **Process isolation.** Build the subprocess implementation now? *Recommend no* (§9): wait for a second
   extension and a concrete need; the API shape does not preclude it.
9. **Can the built-ins move onto the API?** Port `mappings` and `vpn` to the same traits, to prove the API and
   delete duplicate dispatch code? *Recommend yes, later*, as its own bead after the example extension passes,
   one capability at a time, with the ratchet unchanged.
10. **Fleet admin on the API.** Keep `admin` in tree (§12)? *Recommend yes for v1*; revisit with the second
    extension.

## Implementation order (after acceptance)

Each step is its own bead and goes through red, green, refactor. The first two change nothing observable.

1. **The `ext` feature and the shared types** (`Principal`, `SessionFacts`, `Error`, `Refusal`, `Reply`,
   `API_LEVEL`) re-exported from `chisel_rs`, with `cargo semver-checks` covering the feature. No behaviour.
2. **Registration** (`Config.extensions`, `enabled_extensions`, `extension_settings`; the §3 checks; the
   start-time refusals of §8). Still no traffic.
3. **Negotiation through the trait**: the extension's `Capability` joins the lists, `accept` and `Data`, the
   dispatch gate for requests and channels, `ExtChannel`, the limits and the request deadline. First tests with
   the example extension: echo request and channel.
4. **Sections and reload**: `SectionSpec`, the loader rules of §6, `parse_section`, `validate_all`,
   `generation()`, `policy_changed`, the password-user check. The identities loader's tests are extended, not
   weakened.
5. **The evaluator and audit**: `chisel_rs::ext::policy`, `PolicyView`, `ctx.audit` with the core attribution
   and rate limit, the shared audit file (question 3), counters (question 4).
6. **Disable and the breaker**: `disable_extension`, panic containment, the grace-period abort,
   `Server::extensions()`.
7. **The client half**: the one role-neutral `Extension` trait (§3), registration and disabling on a client,
   `offer` and `on_negotiated`, and requests and channels in both directions. Sections in peer entries need the
   peers file (0017 B2, crs-0cfq): whichever of the two lands second wires them.
8. **`cli::run_with`**, `--extension` and `--extension-settings`, help text in the `chisel-rs extensions:`
   block.
9. **The conformance lane** (`conformance/ext/`, `TestExtApi…` and the fallback tests) and the threat-model
   rows, behaviour rows for the new observable behaviour (numbers from the orchestrator).
10. **Hand-over to `chisel-rs-l2`** (crs-ynse): the repository is created only with the maintainer's go-ahead,
    pinned to the released API.
