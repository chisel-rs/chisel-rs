# Extension API (0016): amendments the implementation steps took

Amends [0016](decisions/0016-extension-api.md): where an entry and the record differ, the entry is what was built.

Each entry names the step that took it, and is easy to change: it is the maintainer's principle of a
sensible default with an easy override.

## A1. An enabled extension with wire names needs `extension_domain` (crs-6thm, step 3)

**Question** (from step 2): an extension whose `Capability` declares wire names, enabled on a server with an
empty `extension_domain`. A start error, or simply never agreed?

**Decision: a start error.** `Server::new` fails with `extension "<name>": it has wire names, which need
extension_domain`.

- It is what the built-ins do: `vpn` and `mappings` without a domain fail the start with
  `<setting> requires extension_domain` (0005 §4; `require_domain`). One rule for every extension.
- "Simply not agreed" fails silently: the operator enabled the extension on purpose, and every client would
  see plain chisel with nothing in the log of why. A start error costs one line to fix and cannot be missed.
- The override is the domain itself (`extension_domain`); an extension with **no** wire names needs none.
- Unchanged: a registered but **not enabled** extension is never checked against the domain (0016 §3: it costs
  nothing).

The negotiation still leaves a wire-name extension out when a session has no domain (`Answer::select`'s rule),
as a second line of defence; the start error makes that case unreachable for a server.

## A2. `accept` is given the mutually supported versions (crs-6thm, step 3)

`ServerExtension::accept(ctx, offered)` receives the versions that the client offered **and** the extension
implements (never empty: a capability with no common version is not asked), so an extension picks from what can
be agreed. A version it returns that is not among them is treated as a decline and logged. The default `accept`
agrees the highest.

## A3. A channel handler's refusal after the open is a close (crs-6thm, step 3)

The core confirms an extension channel (`channel-open-confirmation`) before it runs the handler, so that the
handler owns a live channel. A `Refusal` the handler returns is logged and the channel closed; it cannot become
an open failure. Refusals the core can decide first (not agreed, payload over the cap, a channel limit reached)
are open failures: `UnknownChannelType` for a name the session did not agree, `ResourceShortage` for a limit.

## A4. Policy sections: what step 4 settled (crs-37p1, step 4)

- **`parse_section` is given the `SectionSpec`, and returns a `Section`.** 0016 §6.3 sketches
  `parse_section(owner, raw) -> Result<T, String>`; the trait is used as `dyn`, so it returns the type-erased
  `Section::new(value)`, and an extension with several sections learns which one it is parsing from the spec.
  `ctx.section::<T>()` hands the value back as `Arc<T>`; a section of another type is `None`.
- **A section path is checked at registration.** `["<capability name>"]` (not `keys`, `remotes`, `mappings` or
  `vpn`) or `["vpn", "<key>"]` (a lowercase identifier that is not one of vpn's own keys); another shape, a path
  declared twice, or one extension taking another's path is a start error, as for every registration check.
- **A `vpn` object that holds only extension sections is no VPN grant.** `"vpn": {"l2": {…}}` loads with
  `vpn: None` for the built-in, so an extension that needs no L3 grant does not have to invent one.
- **The password-user check lives on the session, not in the file.** The identities file holds key identities
  only, so there is no load-time "section on a password user" to find; the rule of 0006 §8 is kept where a
  password user can appear: a password session has no principal, and `ctx.section`, `ctx.section_of` return `None`
  for it even when a key identity of the same name has a section.
- **`section_of` is on the context** (and on `PolicyView`), not on a `host` object: there is no host handle yet.
  It reads only the calling extension's own sections.
- **`validate_all` and `policy_changed` take a `PolicyView`** (own sections, and the load's generation), the type
  step 5 grows the evaluator on. `validate_all` sees the generation the load will have; `policy_changed` runs
  after the sections are live, for an extension that declares sections, also after the first load.
- **Deferred:** the global policy file's `"ext": {"<capability>": {…}}` object and `ctx.close_session(reason)`
  (§6.7) are not in step 4; both are filed as follow-ons.

## A5. Evaluator, audit and counters: what step 5 settled (crs-h5u7, step 5)

- **`ext::policy` has types of its own** (`Rule`, `Lists`, `Flow`, `Consumer`, `Proto`, `Denial`) around the
  built-ins', so those can change without an API break. `evaluate(grant, global, flow)` takes two `Lists`.
- **`PolicyView::evaluate(grant, flow)`** applies the live global lists; `ctx.policy()` takes the view. The
  sections and the global lists of one load are published together.
- **`AuditEvent` is built, not filled in**: `AuditEvent::new(op, outcome).with_detail(..).with_remote(..)`.
  An `op` that is not a short lowercase word is recorded as `invalid`.
- **The repeat rule covers extension events.** Mapping events keep their own limit on failures (0011), so that
  no grant goes unrecorded. At most 1024 distinct events are remembered; past that, new ones are all written.
- **`audit` needs `extended`, not an extension domain.** `mappings_audit` still needs a domain, as before.
- **Counters** are `ctx.counter(name)`, per extension and server, and print on lines after Go's stats line.
  `describe` (open question 4) does not exist yet.
- **Deferred:** `ctx.log()` (§7), filed as a follow-on.

## A6. Disable and the breaker: what step 6 settled (crs-vbmh, step 6)

- **`on_disable` is a trait method** (`OnDisable::CloseSession` by default, or `KeepSession`), read once at
  `Server::new`.
- **`session_closed` is called once per session that agreed the extension**, when the session ends or the
  extension is disabled, after its handlers have returned or been dropped. A session it did not agree is not
  reported.
- **The grace period is `Config.extension_grace_period`** (5 s). It also applies when a session ends: an
  extension channel is no longer aborted with the session at once. `accept` keeps its own deadline.
- **`ctx.cancelled()` returns an owned future**, so a handler can move it into a task.
- **The breaker's limit is fixed** (3 panics in 10 minutes). A panic closes its session whatever
  `on_disable` says. `session_closed` panics count too.
- **`disable_extension` errs on a name the server does not run**, and is idempotent otherwise.
- **Not contained:** panics in `init`, `parse_section`, `validate_all` and `policy_changed`; a follow-on.
- **Requirements:** disabling an extension does not disable those that `require` it in sessions that
  already agreed them; new sessions do not agree them.
- **Role symmetry (0017):** the breaker, panic containment, cancellation and `OnDisable` are in `chisel_core`;
  the client half (step 7) uses them for `Client::disable_extension` and `Client::extensions`.

## A7. The client half: what step 7 settled (crs-wqz5)

- **One trait, `Extension`**, with `on_request` and `on_channel`; `API_LEVEL` is 2.
- **The offer carries `Data`**, as the answer does: `ChiselRsExtensions.Data.<capability>` is what `offer()`
  returned, and the acceptor reads it with `ctx.offer_data()`. Left out when empty, so the offer is unchanged
  without it.
- **`ctx.request` and `ctx.open_channel` wait for the agreement.** A context from `accept` or `offer` may be
  moved into a task that sends once the session has agreed the capability. A request handler must not await a
  request on its own session (SSH replies follow request order).
- **`on_negotiated` runs beside the session** for as long as it likes, under the same cancellation and grace
  period as a channel handler. The acceptor has no such hook: it sends from `accept`'s context.
- **No client-side section file yet.** The peers file (crs-0cfq) is the one (§6); until it lands a dialer has
  no principal and no sections, and that bead wires them. `ctx.facts().peer_addr()` is `None` on a dialer.
- **A client needs no `extension_domain`** for an extension with wire names (A1 is the acceptor's rule): it uses
  the server's. Without one, such an extension is not agreed.
- **A chain's jump hops run no extensions**; the last hop does.
- **`Client::registered_extensions`**, not `extensions`: that name already reports what was agreed.
- **Audit on a client goes to its log only** (`--audit` is a server setting); a dialer's lines say `by the
  server`.

## A8. A certificate login, alone or as a factor (crs-tlev)

0016 §4 lists two ways a session authenticated, `Key` and `Password`; 0006 §11.2 added a third, the client
certificate, after it. As built:

- **A certificate alone** gives `AuthMethod::Certificate`. `fingerprint()` is the certificate's `SHA256:…`
  fingerprint (of the DER, as the `Open` line's `cert=`), and `algorithm()` is `x509`: never an empty key
  fingerprint under a key algorithm the session did not use.
- **Every principal** has `certificate_fingerprint()`: the certificate that bound the identity, or `None`.
- **Both factors** (`require` `all`, and a `"require": "any"` key login whose connection certificate binds the
  same identity) stay `AuthMethod::Key`, with the key's fingerprint and algorithm, and name the certificate
  through `certificate_fingerprint()`. The key is what completed the sign-in and what grant files name;
  0016 §4 wants an extension to decide from its section and the evaluator, and to use the principal's facts
  as facts. An extension that wants a second factor checks `certificate_fingerprint().is_some()`, which works
  for both shapes; one that matches `auth_method() == Key` keeps working for two-factor sessions. A combined
  variant (`KeyAndCertificate`) was rejected for that reason: every existing `Key` check would miss it.
- **Sections:** a certificate identity reads its own sections, as a key identity does (0006 §8 keeps them
  from password users only).
- **Additive** (decision 0004): `AuthMethod` is `non_exhaustive`, so the variant is not a break, and
  `API_LEVEL` stays 2. Key-only and password sessions are unchanged.
- **Logs:** the audit line's fingerprint and the "not agreed" line use the certificate's fingerprint, the
  latter written `(certificate SHA256:…)`.
- **No certificate material:** the principal carries the identity's name and fingerprints only, never the
  certificate, its subject or its SANs (attacker-chosen text).
- **Client:** a dialer builds no principal yet; the peers file (crs-0cfq) will, from pinned host keys, so a
  dialer has no certificate peer today.

## A9. The CLI: what step 8 settled (crs-rzpq)

- **The command line is a library module, `chisel_rs::cli`** (feature `cli`). `cli::run()` is the stock
  `chisel`, whose `main` is now that one call; `cli::run_with(Registry)` (features `cli` and `ext`) is the same
  command line with the binary's extensions registered. `Registry::new().register(Arc<dyn Extension>)` adds
  one; `names()` lists them. The CLI's internals stay private: only `run`, `run_with` and `Registry` are API.
- **The flags exist in every build**, so the help is one text and a config file means the same everywhere.
  Without `ext` a given flag is refused at start (`flag --extension needs a chisel built with the ext
  feature`), as `--vpn-tun-fd` is without `vpn`. Changing that to "no such flag" is a matter of `cfg`-gating the
  flattened `ExtArgs`, at the cost of a help text per build.
- **One `ExtArgs` for both commands** (0017): `server` and `client` flatten the same struct, which checks
  names and paths and fills the same three config fields on either.
- **Names are checked by the CLI as well** (a usage error, the value escaped) so a bad one never reaches the
  library or the log; the library's own checks (unregistered, settings for an unregistered name, `init`)
  still decide the rest.
- **The settings file:** a regular file (opened without blocking, so a FIFO or a device is refused instead of
  hanging the start), one JSON object whose keys are all extension names, at most 1 MiB
  (`MAX_SETTINGS_BYTES`), read once at start, **not reloaded** (an extension's settings are start-time, like
  `init`). Errors give a line and column, never content, and never quote a key. The permission warnings are
  the identities file's, with their own consequence ("what the extensions do").
- **The library escapes extension names in its start errors** (`{:?}`): an embedder may pass settings keys and
  enabled names unchecked, and they must not carry a control character into the log.
- **Not built here:** an extension's own flags through the registry (0016 §8, `--vpn-l2-taps`); built in A13.

## A10. The conformance lane: what step 9 settled (crs-heam)

- **The lane runs a third binary, `chisel-ext-example`**, beside Go chisel and the stock `chisel`, so the
  stock binary's coverage is unchanged. `go run ./cmd/matrix` with `EXT=1` builds it
  (`matrix.ExampleBuildArgs`: the `chisel-rs-ext-example` package with its `ext` feature); CI builds it once in
  the build job and hands it over in `CHISEL_RUST_EXAMPLE_BIN`. The matrix gives it to the extension lane's
  tests only, as `CHISEL_EXAMPLE_BIN` (a missing build is a path that does not exist, so the tests fail rather
  than skip), and `harness.UseExample(t)` points each Rust side of a test at it.
- **Names follow the lane's convention** (`conformance/ext/doc.go`): `TestExtApi…` for rust-rust and
  `TestExtFallbackApi…` for go-rust and rust-go, rather than §10's `TestExtFallbackExample…`.
- **Covered black-box:** negotiation at the highest version, with both log lines; the acceptor's data in the
  answer; only an enabled extension is offered or agreed; request and channel echo under the wire names;
  refusal of both without agreement; settings reaching `init` (a decline, logged with its reason); the panic
  breaker; the audit line's identity and fingerprint; a Go peer on either side sees plain chisel (B-568, and
  the Conformance cells of B-423, B-491, B-494, B-563).
- **Not covered by the lane, still by the Rust tests:** a bad section and a bad reload, and a revoked grant,
  need the example to have a section, which it has not; a hung handler needs the request deadline (30 s, no
  flag) to be shortened from the command line. Both are follow-on beads.

## A11. The global `ext` object and `close_session` (crs-cbd2)

- **`Extension::parse_global(raw)`** reads an extension's entry in the global policy file's `"ext"` object into its
  own type, as `parse_section` does for an identity; `PolicyView::global_section::<T>()` reads it back. The default
  refuses (`the extension takes no global section`), so an entry for an extension that takes none fails the load
  rather than being ignored. Additive, with a default: `API_LEVEL` stays.
- **The checks are the loader's**, in this order: `ext` is an object; each key is an extension name (shown
  escaped); a registered extension; an enabled one; at most `MAX_GLOBAL_SECTION_BYTES` (64 KiB) as JSON; then the
  extension's own parse, whose message is shown with control and format characters replaced. Any failure fails
  the load and the last good policy stays.
- **Published with the lists** of the same load, so no reader sees a new global section next to old lists.
  `validate_all` still sees the lists and global sections live before the load (the identities file is parsed
  first); `policy_changed` follows the publish, now also for an extension that has a global section in this load
  or had one in the previous.
- **Without the `ext` feature** the object is a start error with that reason, not `unknown field`.
- **Not pushable**: the fleet admin's view of the policy file leaves the `ext` object out (0016 §12, T-API-10), and one in a pushed
  policy is not read.
- **A disabled extension is not called by a reload.** The host shares each extension's off switch with the
  loader, so after `disable_extension` or the breaker its `ext` entry and identity sections are left unread,
  `validate_all` and `policy_changed` are not called, and the reload goes on rather than failing on them.
- **An `ext` key is shown escaped and cut to 64 characters** in an error.
- **`ctx.close_session(reason) -> Result<(), Refusal>`** is synchronous, so `policy_changed` can call it directly.
  It sets a flag on the extension's part in the session; the session's supervisor logs the close and hangs up.
  The authority is the context itself: it works only while the part it belongs to is agreed and running, so an
  extension can never close a session that did not agree it, and cannot once disabled. The core audits it as
  `close-session` with the cleaned reason. A second call succeeds and closes nothing more.
- **On a dialer `close_session` means a reconnect**, paced by the client's backoff, which resets only after a
  session stayed up 5 s. To stay down, the extension declines its next offer, or the embedder calls
  `disable_extension` or closes the client.

## A13. An extension's own flags (crs-ljgs)

- **`Extension::flags() -> Vec<Flag>`**, defaulted to none, declares them: `Flag::text`, `Flag::switch` and
  `Flag::list`, each `name` and `help` line, any of them `.secret()`. Additive, with a default: `API_LEVEL` stays.
- **Namespaced: `--<capability>-<name>`** on both `chisel server` and `chisel client` (0017), so `taps` of `vpn-l2`
  is `--vpn-l2-taps`. `run_with` checks the registry before anything else: a name that is not a short lowercase
  identifier, or a full name that is a built-in flag of either command or another extension's (`a-b` + `c` and
  `a` + `b-c`), refuses the binary. So none shadows another, and an undeclared one stays `unknown flag`.
- **The value reaches `init`** in the settings object, under the flag's `name`, over the settings file's entry:
  text as a string, a switch as `true`, a list as an array of strings. Nothing else is new for the extension.
- **The checks are the CLI's**, as usage errors: an own flag needs `--extended` and its extension enabled
  (`flag --x-y needs --extension x`); a value is at most 4096 bytes, a list at most 64 values, and no value holds a
  control character. An error shows the value escaped and cut to 64 characters; a secret's is never shown.
- **A secret on the command line is warned about**, since `ps` shows it to every user of the machine. It can be
  set from `CHISEL_EXT_<CAPABILITY>_<NAME>` (dashes as underscores) instead, or in the settings file or the
  config file; neither of those is warned about. The warning never holds the value.
- **The config file can set them**, as any flag, under the command's section.
- **Help:** `server` and `client` help list the registered flags, with their extension, after the built-in ones.
- **Without the `ext` feature** nothing can be registered, so there are no own flags (A9 unchanged).
