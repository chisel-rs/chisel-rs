"""Guards for the tag-triggered release pipeline (.github/workflows/release.yml) and the
per-OS Rust CI (.github/workflows/rust.yml).

The release builds the Rust `chisel` binary only. It must never publish as upstream (Docker
images, upstream credentials) and must only ever create a DRAFT release.
"""

import re
import unittest

from workflow_jobs import FORK_GUARD, ROOT, all_workflows, job, needs, runs_off_linux, workflow
from workflow_steps import steps


# (cargo target, archive os_arch label)
TARGETS = {
    "x86_64-unknown-linux-gnu": "linux_x86_64",
    "aarch64-unknown-linux-gnu": "linux_aarch64",
    "x86_64-unknown-linux-musl": "linux_x86_64_musl",
    "aarch64-unknown-linux-musl": "linux_aarch64_musl",
    "x86_64-apple-darwin": "darwin_x86_64",
    "aarch64-apple-darwin": "darwin_aarch64",
    "x86_64-pc-windows-msvc": "windows_x86_64",
}


def matrix_entries(text):
    """The build matrix: each `- target:` entry as a dict of its keys, target included."""
    entries = []
    for target, body in re.findall(r"(?m)^          - target: (\S+)\n((?:            \S.*\n)*)", text):
        entry = dict(re.findall(r"(?m)^            (\w+): (.*)$", body))
        entry["target"] = target
        entries.append(entry)
    return entries


class ReleaseWorkflow(unittest.TestCase):
    def setUp(self):
        self.text = workflow("release.yml")
        self.matrix = matrix_entries(self.text)

    def test_builds_exactly_the_promised_targets(self):
        self.assertEqual(sorted(e["target"] for e in self.matrix), sorted(TARGETS))

    def test_archive_labels(self):
        self.assertEqual({e["target"]: e["label"] for e in self.matrix}, TARGETS)

    def test_archive_naming(self):
        self.assertIn("chisel-rs_${VERSION}_${{ matrix.label }}", self.text)
        self.assertIn(".tar.gz", self.text)
        self.assertIn(".zip", self.text)

    def test_archives_hold_binary_license_and_readme(self):
        for name in ("LICENSE", "README.md"):
            self.assertIn(name, self.text)

    def test_linux_archives_also_hold_the_tun_helper_and_its_systemd_unit(self):
        """crs-lpu4: built with the binary, packed in the same archive, so SHA256SUMS and
        the attestations (which name the archives) cover it with no extra asset."""
        for entry in self.matrix:
            with self.subTest(target=entry["target"]):
                self.assertEqual(entry.get("linux") == "true", "-linux-" in entry["target"])
        self.assertIn("cargo build --release --locked -p chisel-rs-tun-helper", self.text)
        self.assertIn("crates/tun-helper/systemd/chisel-tun-helper.service", self.text)
        self.assertRegex(self.text, r"if: matrix\.linux")
        # The verify step unpacks the archive and checks both files and that the helper runs.
        self.assertRegex(self.text, r"unpack/\$NAME/chisel-tun-helper\" --help")
        self.assertRegex(self.text, r"test -s \"unpack/\$NAME/chisel-tun-helper.service\"")

    def test_the_linux_binaries_carry_the_vpn_feature_and_the_others_do_not(self):
        """crs-y7yp: `--vpn-tun-fd` and `--vpn-helper`, and so the L3 mode, are in the released
        Linux binary. The TUN and the helper are Linux-only, so elsewhere the feature would add
        code and no use."""
        self.assertEqual(len(self.matrix), len(TARGETS))
        for entry in self.matrix:
            with self.subTest(target=entry["target"]):
                self.assertEqual(entry.get("features") == "vpn", "-linux-" in entry["target"])
        self.assertIn("FEATURES: ${{ matrix.features }}", self.text)
        self.assertIn(
            'cargo build --release --locked -p chisel-rs --features "$FEATURES" --target', self.text
        )

    def test_the_verify_step_checks_the_linux_binary_takes_the_tun_flags(self):
        # The binary reaches for the helper's socket rather than saying it lacks the feature.
        self.assertIn('client --extended --vpn-helper "$NO_HELPER" http://127.0.0.1:1', self.text)
        self.assertIn("built with the vpn feature", self.text)

    def test_every_archive_also_holds_chisel_ui_beside_chisel(self):
        """crs-jnep.5 (decision 0010 section 5, option A): `chisel ui` runs the chisel-ui beside
        chisel, so every archive holds both. Its frontend is the node build, embedded at build
        time; the verify step checks it reports the version, and that `chisel ui` reaches it."""
        self.assertIn("npm run build:node", self.text)
        # No npm package's install script runs in a release build (the build needs none).
        self.assertIn("npm ci --ignore-scripts", self.text)
        self.assertNotRegex(self.text, r"npm ci(?! --ignore-scripts)")
        self.assertIn("CHISEL_UI_DIST", self.text)
        self.assertIn("cargo build --release --locked -p chisel-rs-app --features ui --bin chisel-ui", self.text)
        self.assertRegex(self.text, r'unpack/\$NAME/\$UI_BIN" --version')
        self.assertRegex(self.text, r'unpack/\$NAME/\$BIN" ui --version')
        self.assertIn("chisel-ui.exe", self.text)

    def test_the_tun_helper_is_not_a_separate_asset_and_stays_off_crates_io(self):
        # Two SBOMs since crs-jnep.5: chisel's and chisel-ui's. Since crs-c0dy a macOS or
        # Windows archive may be missing, so the count is nine less those, never more.
        self.assertIn("Seven archives and the two SBOMs", self.text)
        self.assertIn('-eq $(( 9 - $(wc -w <<< "$missing") ))', self.text)
        manifest = (ROOT / "crates" / "tun-helper" / "Cargo.toml").read_text()
        self.assertIn("publish = false", manifest)

    def test_binary_reports_the_release_version(self):
        self.assertIn("CHISEL_BUILD_VERSION", self.text)

    def test_triggers_on_version_tags_and_manual_dry_run(self):
        self.assertRegex(self.text, r"tags:\s*\[\"v\*\"\]")
        self.assertIn("workflow_dispatch:", self.text)

    def test_release_is_a_draft_made_only_from_a_tag_push(self):
        self.assertIn("--draft", self.text)
        self.assertIn("startsWith(github.ref, 'refs/tags/v')", self.text)
        self.assertIn("github.event_name == 'push'", self.text)
        self.assertIn("SHA256SUMS", self.text)

    def test_write_permission_is_only_on_the_release_job(self):
        self.assertRegex(self.text, r"(?m)^permissions:\n  contents: read\n")
        self.assertEqual(self.text.count("contents: write"), 1)
        self.assertIn("contents: write", job(self.text, "release"))

    def test_never_runs_the_disabled_upstream_pipeline(self):
        lowered = self.text.lower()
        for forbidden in ("docker", "goreleaser", "jpillora", "ghcr.io"):
            self.assertNotIn(forbidden, lowered)


class LinuxFirst(unittest.TestCase):
    """crs-c0dy (maintainer ruling 2026-12-14): the Linux archives are the release. A macOS or
    Windows build that fails does not stop it; the platforms missing are named in the draft's
    notes, so they can follow in a later update."""

    def setUp(self):
        self.text = workflow("release.yml")

    def test_only_a_build_that_is_not_linux_may_fail(self):
        self.assertIn("continue-on-error: ${{ !matrix.linux }}", job(self.text, "build"))

    def test_the_checksums_need_every_linux_archive_and_name_the_platforms_missing(self):
        checksums = job(self.text, "checksums")
        for label in [l for l in TARGETS.values() if l.startswith("linux_")]:
            self.assertIn(label, checksums)
        self.assertNotIn("test \"$(ls | wc -l)\" -eq 9", checksums)
        self.assertIn("missing=", checksums)
        self.assertIn('>> "$GITHUB_OUTPUT"', checksums)
        self.assertIn("GITHUB_STEP_SUMMARY", checksums)
        self.assertRegex(checksums, r"outputs:\n\s+missing: \$\{\{ steps\.\w+\.outputs\.missing \}\}")

    def test_the_draft_release_names_the_platforms_missing(self):
        release = job(self.text, "release")
        self.assertIn("MISSING: ${{ needs.checksums.outputs.missing }}", release)
        self.assertIn("--notes", release)


class SupplyChain(unittest.TestCase):
    """crs-wwxa.14: every release carries an SBOM, build provenance attestations and signed
    checksums, all made inside the release workflow. Nothing here publishes: the maintainer
    tags and publishes the draft."""

    def setUp(self):
        self.text = workflow("release.yml")
        self.sbom = job(self.text, "sbom")
        self.checksums = job(self.text, "checksums")
        self.release = job(self.text, "release")

    def attest_step(self):
        """The checksums job's attest-build-provenance step."""
        found = [t for t in steps(self.checksums) if "uses: actions/attest-build-provenance@" in t]
        self.assertEqual(len(found), 1, "the checksums job needs one attest-build-provenance step")
        return found[0]

    def test_an_sbom_job_makes_a_cyclonedx_bom_on_every_run_including_the_dry_run(self):
        self.assertIsNotNone(self.sbom, "release.yml has no `sbom` job")
        self.assertRegex(self.sbom, r"cargo install cargo-cyclonedx --version \d+\.\d+\.\d+ --locked")
        self.assertIn("cargo cyclonedx", self.sbom)
        self.assertIn("--format json", self.sbom)
        self.assertNotRegex(self.sbom, r"(?m)^    if:", "the dry run must build the SBOM too")
        self.assertRegex(self.sbom, r"upload-artifact@\S+ # v\d+")

    def test_the_sbom_names_the_release_and_lists_the_binarys_dependencies(self):
        self.assertIn("chisel-rs_${VERSION}_sbom.cdx.json", self.sbom)
        self.assertIn("crates/cli", self.sbom)  # the chisel-rs crate: the shipped binary

    def test_chisels_sbom_lists_the_vpn_features_crates(self):
        # crs-y7yp: the Linux archives link smoltcp and its dependencies; one SBOM serves every
        # archive, so it is the Linux binary's, a superset of the others'.
        self.assertIn("--manifest-path crates/cli/Cargo.toml --features vpn", self.sbom)

    def test_chisel_ui_has_an_sbom_of_its_own(self):
        # crs-jnep.5: chisel-ui links the app core and its HTTP stack, which chisel does not.
        self.assertIn("chisel-rs_${VERSION}_chisel-ui_sbom.cdx.json", self.sbom)
        self.assertIn("crates/app/sbom.json", self.sbom)
        self.assertIn("--manifest-path crates/app/Cargo.toml --features ui", self.sbom)
        self.assertIn('"chisel-rs-app"', self.sbom)

    def test_the_sbom_is_checksummed_and_attached_to_the_draft_release(self):
        self.assertIn("sbom", needs(self.checksums))
        # `chisel-rs_*` takes both SBOMs' artifacts in with the seven archives: nine files, less
        # a macOS or Windows archive whose build failed (crs-c0dy).
        self.assertIn("sha256sum chisel-rs_* > SHA256SUMS", self.checksums)
        self.assertIn('-eq $(( 9 - $(wc -w <<< "$missing") ))', self.checksums)
        # The release job downloads every artifact and uploads them all.
        self.assertIn("assets/*", self.release)

    def test_provenance_is_attested_for_the_archives_the_sbom_and_the_checksums(self):
        step = self.attest_step()
        for subject in ("archives/chisel-rs_*", "archives/SHA256SUMS"):
            self.assertIn(subject, step)

    def test_attestations_are_made_only_for_a_tag_push_in_this_repository(self):
        step = self.attest_step()
        self.assertIn("github.event_name == 'push'", step)
        self.assertIn("startsWith(github.ref, 'refs/tags/v')", step)
        self.assertIn(FORK_GUARD, step)

    def test_only_the_checksums_job_may_attest_and_the_top_level_stays_read_only(self):
        self.assertRegex(self.text, r"(?m)^permissions:\n  contents: read\n")
        self.assertEqual(self.text.count("id-token: write"), 1)
        self.assertEqual(self.text.count("attestations: write"), 1)
        for needed in ("id-token: write", "attestations: write"):
            self.assertIn(needed, self.checksums)
        self.assertNotIn("contents: write", self.checksums)

    def test_nothing_in_the_new_jobs_publishes(self):
        for name, text in (("sbom", self.sbom), ("checksums", self.checksums)):
            for forbidden in ("gh release", "cargo publish", "cargo login", "CARGO_REGISTRY_TOKEN"):
                self.assertNotIn(forbidden, text or "", name)


class NoUpstreamPublishing(unittest.TestCase):
    def test_no_disabled_jobs_left_in_any_workflow(self):
        for wf in all_workflows():
            text = wf.read_text()
            self.assertNotRegex(text, r"(?m)^\s+if: false", wf.name)
            self.assertNotIn("DOCKERHUB_TOKEN", text, wf.name)
            self.assertNotIn("goreleaser", text.lower(), wf.name)


class RustCiPerOs(unittest.TestCase):
    def test_builds_and_tests_on_windows_and_macos(self):
        """The `os` job (Rust) and `ci-test-os` (upstream Go) run on both, and report: they
        are not gated (crs-c0dy, test_ci_gate)."""
        text = workflow("rust.yml")
        for name in ("os", "ci-test-os"):
            body = job(text, name)
            self.assertTrue(runs_off_linux(body), name)
            self.assertIn("windows-latest", body)
            self.assertIn("macos-latest", body)


class RusshSuite(unittest.TestCase):
    """The vendored russh fork's own test suite runs in CI (crs-5yd), so the patches listed in
    vendor/russh/CHISEL_PATCHES.md stay covered. Its agent tests spawn ssh-agent
    (openssh-client), and tests/auth_agent_req_channel_reply.rs spawns /usr/sbin/sshd
    (openssh-server), so the job installs both."""

    def setUp(self):
        self.job = job(workflow("rust.yml"), "russh")
        self.assertIsNotNone(self.job, "rust.yml has no `russh` job")

    def test_installs_openssh_client(self):
        self.assertRegex(self.job, r"apt-get install\b.*\bopenssh-client\b")

    def test_installs_openssh_server_for_sshd(self):
        self.assertRegex(self.job, r"apt-get install\b.*\bopenssh-server\b")

    def test_runs_the_russh_suite_in_its_own_directory(self):
        self.assertRegex(
            self.job,
            r"- run: cargo test --no-fail-fast\n\s+working-directory: vendor/russh\n",
        )

    def test_caches_the_russh_target_dir(self):
        self.assertRegex(self.job, r"Swatinem/rust-cache@\S+(?: # \S+)?\n\s+with:\n\s+workspaces: vendor/russh")


if __name__ == "__main__":
    unittest.main()
