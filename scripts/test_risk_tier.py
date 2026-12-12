"""scripts/risk-tier: how much to run locally before a push, from the changed paths (crs-7tgq).

T0 docs, T1 tooling, T2 one crate's contained code, T3 everything with `make ratchet` once.
The tier of a change is the highest tier of its paths, and CI runs the same whatever it says.
"""

import contextlib
import io
import re
import unittest

from script_module import load_script
from workflow_jobs import ROOT, jobs, workflow

SCRIPT = ROOT / "scripts" / "risk-tier"
LOCKED = "~/.cache/orch-checks/locked "


def run(*paths, ci="", extra=()):
    """What the script prints for these changed paths."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        load_script(SCRIPT).main([*extra, "--", *paths], env={"CI": ci})
    return out.getvalue()


def tier(*paths, **kwargs):
    return run(*paths, **kwargs).splitlines()[0].split(":")[0]


def commands(*paths, **kwargs):
    return [line for line in run(*paths, **kwargs).splitlines()[1:] if line and line[0] != "#"]


class Tiers(unittest.TestCase):
    def check(self, expected, *paths):
        for path in paths:
            with self.subTest(path=path):
                self.assertEqual(tier(path), expected)

    def test_docs_and_our_help_text_are_t0(self):
        self.check(
            "T0",
            "docs/protocol.md",
            "docs/security/threat-model.md",
            "README.md",
            "crates/server/README.md",
            "conformance/README.md",
            "crates/cli/src/help/topics/vpn.txt",
            "crates/cli/src/help/server-extensions.txt",
        )

    def test_tooling_is_t1(self):
        self.check(
            "T1",
            "scripts/ci-gate",
            "scripts/test_ci_gate.py",
            ".github/workflows/rust.yml",
            ".github/dependabot.yml",
            "Makefile",
            ".codespellrc",
        )

    def test_contained_code_is_t2(self):
        self.check(
            "T2",
            "crates/server/src/watch.rs",
            "crates/client/src/reload.rs",
            "crates/core/tests/some_test.rs",
            "crates/tunnel/tests/some_test.rs",
            "crates/test-keys/src/lib.rs",
        )

    def test_wire_crypto_auth_and_parity_are_t3(self):
        self.check(
            "T3",
            "crates/core/src/extensions.rs",
            "crates/core/src/remote/parse.rs",
            "crates/core/src/keys.rs",
            "crates/tunnel/src/ssh.rs",
            "crates/server/src/handshake.rs",
            "crates/server/src/identities.rs",
            "crates/server/src/mappings/new.rs",
            "crates/client/src/connect.rs",
            "crates/cli/src/cmd/server.rs",
            "crates/cli/src/help/server.txt",
            "crates/tun-helper/src/server.rs",
            "fixtures/keys.json",
            "conformance/expectations/go-rust.txt",
            "conformance/auth_test.go",
            "upstream/chisel/share/tunnel/tunnel.go",
        )

    def test_dependencies_build_scripts_and_release_are_t3(self):
        self.check(
            "T3",
            "Cargo.lock",
            "Cargo.toml",
            "crates/server/Cargo.toml",
            "crates/core/build.rs",
            "deny.toml",
            ".github/workflows/release.yml",
            ".github/workflows/crates.yml",
            "scripts/publish-crates",
        )

    def test_vendored_russh_is_t3_even_its_docs(self):
        self.check("T3", "vendor/russh/src/client/mod.rs", "vendor/russh/CHISEL_PATCHES.md")

    def test_a_path_nobody_classified_is_t3(self):
        self.check("T3", "something/new.bin", "fuzz/fuzz_targets/remote.rs", "e2e/main_test.go")

    def test_mixed_changes_take_the_higher_tier(self):
        self.assertEqual(tier("README.md", "scripts/ci-gate"), "T1")
        self.assertEqual(tier("README.md", "crates/server/src/watch.rs"), "T2")
        self.assertEqual(tier("scripts/ci-gate", "crates/server/src/watch.rs"), "T2")
        self.assertEqual(tier("docs/protocol.md", "crates/tunnel/src/ssh.rs"), "T3")

    def test_several_crates_are_t3(self):
        self.assertEqual(tier("crates/server/src/watch.rs", "crates/client/src/reload.rs"), "T3")

    def test_the_tier_can_be_raised_and_never_lowered(self):
        self.assertEqual(tier("README.md", extra=["--at-least", "T3"]), "T3")
        self.assertEqual(tier("Cargo.lock", extra=["--at-least", "T0"]), "T3")

    def test_it_says_which_path_decided(self):
        self.assertIn("Cargo.lock", run("README.md", "Cargo.lock").splitlines()[0])


class Commands(unittest.TestCase):
    def assert_runs(self, cmds, *needles):
        for needle in needles:
            with self.subTest(needle=needle):
                self.assertTrue([c for c in cmds if needle in c], f"{needle!r} not in {cmds}")

    def assert_does_not_run(self, cmds, *needles):
        for needle in needles:
            with self.subTest(needle=needle):
                self.assertFalse([c for c in cmds if needle in c], f"{needle!r} in {cmds}")

    def test_t0_runs_the_scripts_tests_and_the_doc_checks_only(self):
        cmds = commands("docs/protocol.md")
        self.assert_runs(
            cmds,
            "unittest discover -s scripts",
            "scripts/readme-status --check",
            "scripts/behaviour-check --check",
            "codespell",
        )
        self.assert_does_not_run(cmds, "cargo", "make ", "go -C", "zizmor")

    def test_t1_adds_zizmor_and_commit_lint(self):
        cmds = commands("scripts/ci-gate")
        self.assert_runs(
            cmds, "unittest discover", "zizmor", "scripts/commit-lint origin/dev HEAD"
        )
        self.assert_does_not_run(cmds, "cargo", "make ")

    def test_t2_tests_the_crate_and_its_dependents(self):
        cmds = commands("crates/server/src/watch.rs")
        # chisel-rs-client tests against the server (a dev-dependency), so it is a dependent.
        crates = "-p chisel-rs -p chisel-rs-client -p chisel-rs-ext-example -p chisel-rs-server"
        self.assert_runs(
            cmds,
            LOCKED + "cargo fmt --check",
            LOCKED + f"cargo clippy {crates} --all-targets -- -D warnings",
            LOCKED + f"cargo test {crates}",
        )
        self.assert_does_not_run(cmds, "chisel-rs-core", "make ratchet", "go -C")

    def test_t3_runs_everything_with_the_ratchet_once(self):
        cmds = commands("crates/tunnel/src/ssh.rs")
        self.assert_runs(
            cmds,
            LOCKED + "cargo fmt --check",
            LOCKED + "cargo clippy --all-targets -- -D warnings",
            LOCKED + "cargo test",
            LOCKED + "go -C conformance test ./...",
            "scripts/commit-lint",
            "unittest discover",
        )
        self.assertEqual([c for c in cmds if "ratchet" in c], [LOCKED + "make ratchet"])
        self.assert_does_not_run(cmds, "upstream/chisel", "vendor/russh")

    def test_t3_adds_the_suites_outside_the_workspace_that_changed(self):
        for path, needle in (
            ("upstream/chisel/main.go", "go -C upstream/chisel test ./..."),
            ("vendor/russh/src/lib.rs", "cargo test --manifest-path vendor/russh/Cargo.toml"),
            ("fuzz/src/lib.rs", "cargo test --manifest-path fuzz/Cargo.toml"),
            ("e2e/main_test.go", "go -C e2e test ./..."),
        ):
            with self.subTest(path=path):
                self.assert_runs(commands(path), LOCKED + needle)

    def test_in_ci_nothing_is_locked(self):
        cmds = commands("Cargo.lock", ci="true")
        self.assert_runs(cmds, "cargo test", "make ratchet")
        self.assert_does_not_run(cmds, "locked")


class FeatureBuilds(unittest.TestCase):
    """The feature builds CI runs are part of the local run (crs-5z6f)."""

    def ci_feature_builds(self):
        """Every `cargo clippy|test ... --features` that rust.yml runs. The `tun` job is left
        out: it needs a real TUN device, and only reruns tests of the client's `vpn` build."""
        found = {
            line
            for name, text in jobs(workflow("rust.yml")).items()
            if name != "tun"
            for line in re.findall(r"cargo (?:clippy|test)\b.*--(?:all-)?features.*", text)
        }
        self.assertTrue(found, "no feature builds found in rust.yml")
        return found

    def test_t3_prints_every_feature_build_ci_runs(self):
        cmds = commands("crates/tunnel/src/ssh.rs")
        for build in sorted(self.ci_feature_builds()):
            with self.subTest(build=build):
                self.assertIn(LOCKED + build, cmds)

    def test_t2_builds_the_features_of_the_crate_and_its_dependents(self):
        cmds = commands("crates/server/src/watch.rs")
        for build in (
            "cargo clippy -p chisel-rs --all-targets --features vpn -- -D warnings",
            "cargo test -p chisel-rs --features ext",
            "cargo test -p chisel-rs-client --features vpn",
            # CI names chisel-rs-core too, which a server change leaves alone.
            "cargo test -p chisel-rs-server -p chisel-rs-client -p chisel-rs-ext-example"
            " --features chisel-rs-ext-example/ext",
        ):
            with self.subTest(build=build):
                self.assertIn(LOCKED + build, cmds)

    def test_t2_leaves_out_the_features_of_crates_it_does_not_test(self):
        cmds = commands("crates/cli/src/watch.rs")
        self.assertIn(LOCKED + "cargo test -p chisel-rs --features ext", cmds)
        self.assertFalse([c for c in cmds if "-p chisel-rs-client" in c or "ext-example" in c], cmds)


class Patterns(unittest.TestCase):
    def test_every_high_risk_pattern_still_names_a_file(self):
        """A renamed wire module must not drop to T2 unnoticed."""
        module = load_script(SCRIPT)
        for pattern in module.HIGH_RISK_SOURCES:
            with self.subTest(pattern=pattern):
                self.assertTrue(list(ROOT.glob(pattern)), f"{pattern} matches nothing")


if __name__ == "__main__":
    unittest.main()
