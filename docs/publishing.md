# Publishing to crates.io

chisel-rs ships on crates.io as six crates. `cargo install chisel-rs` installs the `chisel` binary.

| Crate | Directory | Licence | What it is |
| ----- | --------- | ------- | ---------- |
| `chisel-rs-russh` | `vendor/russh` | Apache-2.0 | patched fork of russh 0.65.4 ([CHISEL_PATCHES.md](../vendor/russh/CHISEL_PATCHES.md)); its lib is still `russh` |
| `chisel-rs-core` | `crates/core` | MIT | internal building block, no stable API |
| `chisel-rs-tunnel` | `crates/tunnel` | MIT | internal building block, no stable API |
| `chisel-rs-client` | `crates/client` | MIT | internal building block, no stable API |
| `chisel-rs-server` | `crates/server` | MIT | internal building block, no stable API |
| `chisel-rs` | `crates/cli` | MIT | the `chisel` binary |

The name `chisel` on crates.io belongs to an unrelated crate. Inside the workspace the
libraries keep their old dependency keys (`chisel-core = { package = "chisel-rs-core", … }`
in the root `Cargo.toml`), so the code still says `use chisel_core::…` and `use russh::…`.
`scripts/test_crate_publishing.py` guards the names, the metadata, `publish = true` and the
versions on path dependencies.

## Publishing a release

Publishing the GitHub release publishes the crates. The `Publish crates` workflow
([`.github/workflows/crates.yml`](../.github/workflows/crates.yml)) runs
[`scripts/publish-crates`](../scripts/publish-crates) for the release's tag. Agents never
run `cargo publish` or `cargo login`, and never handle a crates.io token.

### Normal flow

1. Merge `dev` into `main` (the release merge, `docs/orchestration.md` "Releases") and push
   the `vX.Y.Z` tag on that merge commit. `release.yml` builds the archives and drafts the
   GitHub release.
2. Review the draft and publish it.
3. The `release: published` event starts `Publish crates`. The `crates-io` environment
   requires the maintainer's approval, so the publish job sits **waiting** (Actions → the
   `Publish crates` run for the release, titled with the release name → Review deployments)
   until it is approved. The crates follow. The event does fire for a draft that
   `release.yml` created with `GITHUB_TOKEN` and a person then published (v0.3.0's run,
   crs-5vip); a run that shows only the path filter and the gate and waits is that run, not a
   missing trigger.

The job, which only runs in `chisel-rs/chisel-rs` (never from a fork):

- copies `scripts/publish-crates` from the workflow's own commit to `$RUNNER_TEMP`, then
  checks the tag out over the workspace root and runs the copy with `--root .` (so a tag
  older than the script, such as `v0.1.0`, still publishes). The tag's tree must not sit
  inside another checkout: cargo looks for a workspace in every directory above a crate,
  and an outer `Cargo.toml` would claim `chisel-rs-russh`. The script refuses such a
  layout, and the pull-request dry run uses exactly the same checkout steps;
- checks the workspace crates' versions equal the tag minus `v`, and that the
  `[workspace.dependencies]` versions agree (`chisel-rs-russh` keeps its own version);
- publishes in dependency order: `vendor/russh` (`chisel-rs-russh`), `chisel-rs-core`,
  `chisel-rs-tunnel`, `chisel-rs-server`, `chisel-rs-client`, `chisel-rs`.

Before each crate it asks the crates.io API whether that name and version already exist,
and skips it if so. A rerun after a failure therefore continues where it stopped, and
`chisel-rs-russh` is only uploaded when its version changes. HTTP 429 (crates.io's limit on
brand-new crate names) is retried with a doubling backoff capped at 10 minutes, six tries in
all. After each upload it waits until the API shows the crate before publishing the next.

To publish an existing release tag, or to resume a failed run, start the workflow by hand
(Actions → Publish crates → Run workflow) with the tag, e.g. `v0.1.0`. A `workflow_dispatch`
run is no substitute for approving the release run, it is a second run: cancel the release
run that is still waiting (or approve it too: it skips the crates already on crates.io), so
no stale run stays pending.

### Which credential runs when

| `CARGO_REGISTRY_TOKEN` repository secret | Auth used |
| ---------------------------------------- | --------- |
| present | the secret. Needed for the first publish of a crate, before Trusted Publishing can be configured for it. |
| absent | crates.io [Trusted Publishing](https://crates.io/docs/trusted-publishing): `rust-lang/crates-io-auth-action` exchanges the job's OIDC token for a short-lived crates.io token, revoked when the job ends. |

Only the `publish` job gets `id-token: write`. The log says which path ran and never
prints a token.

### One-time setup

Done once by the maintainer, for the first publish (v0.1.0, an existing GitHub release
whose crates are not yet on crates.io):

1. On crates.io, Account Settings → API Tokens → New Token: scopes `publish-new` and
   `publish-update`, crate pattern `chisel-rs*`, a short expiry.
2. In the GitHub repository, Settings → Secrets and variables → Actions → New repository
   secret: name `CARGO_REGISTRY_TOKEN`, value the token.
3. Optional: Settings → Environments → New environment `crates-io`, with required
   reviewers (yourself) and deployments limited to tags `v*` and the default branch. The
   job names this environment; without protection rules it runs straight away.
4. Actions → Publish crates → Run workflow, tag `v0.1.0`. Rerun it if it stops on a 429;
   it skips what is already published.
5. For each of the six crates, on its crates.io page → Settings → Trusted Publishing → Add:
   owner `chisel-rs`, repository `chisel-rs`, workflow file `crates.yml`, environment
   `crates-io`.
6. Delete the `CARGO_REGISTRY_TOKEN` secret and revoke the token on crates.io. From now on
   the workflow uses Trusted Publishing.

A crate added to the workspace later is new on crates.io, so it needs the token path once
(steps 1, 2, 4, 5 and 6 for that crate).

### By hand

If the workflow cannot be used, from a clean checkout of the release tag (`cargo publish`
refuses a dirty tree), logged in with `cargo login`, publish in dependency order:

```sh
cargo publish --manifest-path vendor/russh/Cargo.toml
cargo publish -p chisel-rs-core
cargo publish -p chisel-rs-tunnel
cargo publish -p chisel-rs-client
cargo publish -p chisel-rs-server
cargo publish -p chisel-rs
```

Each `cargo publish` waits until the crate is visible in the index before it returns, so
the next one resolves it. If a publish is refused with HTTP 429, wait the time it names
and rerun that command and the ones after it. (`scripts/publish-crates --tag vX.Y.Z` does
all of this, skipping what is already published.)

`chisel-rs-russh` is not a workspace member, so `cargo publish --workspace` does not cover
it.

## Supply chain: SBOM, attestations, checksums

`release.yml` (crs-wwxa.14) is where a release's integrity records are made, and nowhere
else; nothing here publishes. On a pushed `v*` tag it builds the seven archives, then:

- **SBOM.** The `sbom` job runs `cargo-cyclonedx` (version pinned, `--locked`) on the
  `chisel-rs` crate and uploads `chisel-rs_<version>_sbom.cdx.json`, a CycloneDX 1.5 bill of
  materials of every crate linked into the binary, from `Cargo.lock`; and on `chisel-rs-app`
  with its `ui` feature, for `chisel-ui` (crs-jnep.5), as `chisel-rs_<version>_chisel-ui_sbom.cdx.json`.
  The frontend's npm packages bundled into `chisel-ui` are not in it yet.
- **SHA256SUMS.** The `checksums` job sums the seven archives and the two SBOMs (nine files).
- **Attestations.** The same job asks `actions/attest-build-provenance` for signed build
  provenance of those nine files and of `SHA256SUMS`, which signs the checksums too. Only
  this job holds `id-token: write` and `attestations: write`; the workflow's own permissions
  stay read-only, and `contents: write` stays on the draft-release job alone.
- The draft release holds the archives, the SBOMs and `SHA256SUMS`. A human reviews it and
  publishes it, as before.

The **dry run** (a manual run, or a pull request that changes `release.yml`) builds the SBOM
and the checksums and uploads them as workflow artifacts, but never attests (an attestation
is a public, permanent record) and never creates a release. Run it with
`gh workflow run release.yml` and check the `SBOM` job's output (`SBOM: 1.5 <n> components`).

To verify a release by hand, see the README: `sha256sum -c`, then
`gh attestation verify <file> --repo chisel-rs/chisel-rs`.

## Security advisories and patch releases

A vulnerability report arrives privately, through GitHub private vulnerability reporting
([SECURITY.md](../SECURITY.md)). Nothing about it goes into a public issue, a public branch, a
commit message on `dev` or `main`, or a bead, until the fix is released.

1. **Triage the report.** Reproduce it, decide the affected versions and the severity, and answer
   the reporter. If it is also in the Go original, tell jpillora/chisel privately.
2. **Draft the advisory.** On the report, choose **Start a temporary private fork** (GitHub's
   draft security advisory, "Security" tab, "Advisories"). Fill in the package (`chisel-rs` on
   crates.io, and the library crates if they are affected), the affected and patched versions, the
   severity and a CWE. Request a CVE from GitHub on the draft: GitHub is the CVE Numbering Authority, so no other
   form is needed.
3. **Fix it on the private fork.** Work on a branch in the advisory's temporary private fork,
   with the usual red, green and refactor commits and the full checks (`AGENTS.md`). Public CI
   does not run there, so run the checks by hand. The fix is cut from the supported release
   (`main`, at the latest release tag), not from `dev`, so the patch release carries only the fix.
4. **Release the patch from `main`.** Merge the fork's branch into `main` from the advisory page,
   bump the version (`docs/publishing.md` "Bumping versions"), update the changelog, push
   `vX.Y.Z` on the merge commit and publish the GitHub release. Publishing it publishes the
   crates ([Normal flow](#normal-flow)). Then merge `main` back into `dev`.
5. **Publish the advisory.** Once the crates are on crates.io, publish the GitHub advisory, which
   makes the CVE public. Credit the reporter, link the release and give the upgrade command.
6. **RustSec.** For a vulnerability in a published crate, open a pull request to
   [rustsec/advisory-db](https://github.com/rustsec/advisory-db) with an `RUSTSEC` entry under
   `crates/<crate>`, naming the CVE and the patched versions. Do it after the release, so the
   advisory points at a version that exists. If an old version was already yanked or should not
   be used, yank it (`cargo yank`), by hand, never from an agent.

A vulnerability in a dependency that the workspace takes is a normal change: bump it on `dev`,
and cut a patch release if chisel-rs is affected.

## Bumping versions

- Our crates share `version` in `[workspace.package]` of the root `Cargo.toml`. Bump it and
  the `version = "=…"` of the four `chisel-*` entries in `[workspace.dependencies]` together
  (the guard checks that they match). Those four are exact (`=`) pins: `chisel-rs` is the only
  crate with a stable API, and the pins keep an internal crate's change from reaching an
  embedder who stays on one `chisel-rs` version (decision 0004).
- `chisel-rs-russh` has its own version in `vendor/russh/Cargo.toml`, matched by the `russh`
  entry in `[workspace.dependencies]`. It started at russh's 0.65.4. A republish with new
  patches on the same base needs a new version: bump the **patch number** (0.65.4 had
  patches 1 to 12, 0.65.5 adds 13 to 16), and record which patches each version carries in
  `vendor/russh/CHISEL_PATCHES.md`. The base russh version is named there and in the fork's
  README and its `description` (for example "russh 0.65.4 … with chisel-rs patches 1–18"),
  not in its version number. From the rebase onto russh 0.66.0 the fork is versioned
  `<upstream>-chisel.<n>` (for example `0.66.0-chisel.1`), pinned exactly (`=`) since a
  pre-release sorts below its base; see crs-uwd8.
- Between releases `dev` may carry a prerelease of the next version, for example `0.5.0-dev`,
  with its changes under `## [Unreleased]` in the changelog; README and SECURITY keep naming
  the released minor. On `main`, in a pull request into it and for a tag the version must be a
  plain `X.Y.Z` that matches the newest changelog heading (`scripts/release-version`), so
  release prep replaces the prerelease before the release pull request.

## API compatibility

The `chisel_rs` library API follows semver from 0.2: within a minor series, changes are additive
(decision 0004, section 6). The `semver-checks` job of the `Rust` workflow
([`.github/workflows/rust.yml`](../.github/workflows/rust.yml)) runs, on every pull
request to and push to `dev` or `main` that touches Rust code or manifests:

```sh
cargo semver-checks --package chisel-rs --package chisel-rs-server --package chisel-rs-client --package chisel-rs-core
```

It compares each crate with its newest release on crates.io, so the baseline moves on with
each release. A breaking change fails it until the workspace version names the next minor. The
`cargo-semver-checks` version is pinned in the workflow; run the same version locally.

`chisel-rs-server`, `chisel-rs-client` and `chisel-rs-core` are checked only because
`chisel_rs` re-exports their types: `chisel_rs::server::Server` is `chisel_server::Server`.
cargo-semver-checks reads rustdoc JSON, which describes a crate's own items only, so
checking `chisel-rs` alone would miss a method removed from a re-exported type. It also
skips `#[doc(hidden)]` items, and everything in `chisel-rs-core` is hidden except its `log`
module, whose `Level`, `LogSink` and `Record` are `chisel_rs::log`'s. So
`chisel-rs-core` is checked for its `log` module only. 0.2.0 still hid that module, so those
three types are guarded from the first release after it. The internal crates still have
no stable API of their own. If the check flags an item of theirs that is not part of the
`chisel_rs` API, make it `#[doc(hidden)]` or `pub(crate)` in its own commit; never skip or
narrow the check. `scripts/test_semver_checks.py` keeps `chisel_core::log` showing exactly
the items `chisel_rs::log` re-exports. `chisel-rs-tunnel` and `chisel-rs-russh` are not
checked, as `chisel_rs` re-exports nothing of theirs.

The same all-features run covers the experimental `ext` feature (decision 0016): its types
live in `chisel-rs-core`'s `ext` module, visible only with the feature on, and the baseline
release has neither, so the check starts guarding them from the first release that has them.
`API_LEVEL` is the promise of record while `ext` is experimental.

One gap remains: the check cannot see a name dropped from the `pub use` lists in
`crates/cli/src/lib.rs` (crs-t7mm).

## Dry run

`python3 scripts/publish-crates --dry-run` runs the first two commands below; the
`Publish crates` workflow runs it, in the publish job's checkout layout, on every push to
`dev` or `main` and on every pull request that touches packaging: any `Cargo.toml`,
`Cargo.lock`, `build.rs`, `README.md` or `LICENSE`, `vendor/russh`, the workflow or the script. A file
missing from an `include` list, or a packaged build that no longer compiles, fails there
rather than at publish time. These never upload:

```sh
# chisel-rs-russh: all its dependencies are on crates.io, so this fully verifies it.
cargo publish --dry-run --manifest-path vendor/russh/Cargo.toml

# The workspace crates, verified against this tree only: chisel-rs-russh and every
# library crate are patched onto their local paths, so a crate of the same version
# already on crates.io (an older release's code) can never be built in their place.
cargo package --allow-dirty \
  --config 'patch.crates-io.chisel-rs-russh.path="vendor/russh"' \
  --config 'patch.crates-io.chisel-rs-core.path="crates/core"' \
  --config 'patch.crates-io.chisel-rs-tunnel.path="crates/tunnel"' \
  --config 'patch.crates-io.chisel-rs-client.path="crates/client"' \
  --config 'patch.crates-io.chisel-rs-server.path="crates/server"' \
  -p chisel-rs-core -p chisel-rs-tunnel -p chisel-rs-server -p chisel-rs-client -p chisel-rs

# What goes into each package.
cargo package --list -p chisel-rs
```

The patches stay even once everything is published. Without them, cargo may verify a
crate against a published one of the same version: in v0.2's preparation the dry run
checked chisel-rs-server against chisel-rs-core 0.1.0 from crates.io instead of the local
crate (crs-7w8). The script also fails if cargo's output shows one of our crates taken
from crates.io. cargo warns that a patch a given crate does not use "was not used in the
crate graph"; that is expected.

## What `chisel --version` reports

- A crates.io build (`cargo install chisel-rs`) reports the crate version, e.g. `0.1.0`, as
  Go's `go install pkg@version` reports the module version (B-002 in
  [behaviour.md](behaviour.md)). chisel-rs-core's `build.rs` spots a packaged crate by the
  `.cargo_vcs_info.json` that cargo writes into every `.crate` it packages from a git
  checkout (src/build_version.rs). Publish from the release tag's checkout, as above, so
  the marker is there.
- A build from a git checkout reports `0.0.0-src`, like an unstamped Go build. The
  conformance suite and the tests rely on that.
- `CHISEL_BUILD_VERSION` set at compile time wins over both. The release archives use it.

To check a packaged build before publishing, build `chisel` from the unpacked `.crate`
files that `cargo package --workspace` leaves in `target/package/`, with each `chisel-rs-*`
patched to its unpacked directory. It prints the crate version.
