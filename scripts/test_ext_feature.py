"""Guard: the extension API's shared types are an additive, experimental cargo feature, `ext`.

Decision 0016 §2 (crs-nqit): `chisel_rs::ext` holds `Principal`, `SessionFacts`, `Error`,
`Refusal`, `Reply` and `API_LEVEL`.

- it is off by default, so the stock `chisel` binary and plain embedders do not see the module;
- the types live in `chisel-rs-core` behind the same feature (the server and client crates will
  need them), and `chisel_rs` re-exports them, marked experimental;
- the default build proves the module is absent (a `compile_fail` doctest in `lib.rs`);
- CI builds, lints and tests it on (`rust.yml`), and semver-checks the API with all features on
  (the `semver-checks` job of `rust.yml`, checked in test_semver_checks.py), which covers `ext`.
"""

import re
import unittest

from crate_manifest import manifest
from workflow_jobs import ROOT, job, one_line_runs, workflow


def text(*parts):
    return ROOT.joinpath(*parts).read_text()


class ExtFeature(unittest.TestCase):
    def test_chisel_rs_forwards_it_to_core_and_does_not_default_to_it(self):
        features = manifest("cli")["features"]
        self.assertEqual(features["ext"], ["chisel-core/ext", "chisel-server?/ext", "chisel-client?/ext"])
        self.assertNotIn("ext", features["default"])

    def test_core_has_it_off_by_default(self):
        features = manifest("core")["features"]
        self.assertEqual(features["ext"], [])
        self.assertNotIn("default", features)

    def test_the_modules_are_gated_on_it(self):
        self.assertRegex(text("crates", "core", "src", "lib.rs"), r'#\[cfg\(feature = "ext"\)\]\npub mod ext;')
        self.assertRegex(text("crates", "cli", "src", "lib.rs"), r'(?:///.*\n)+#\[cfg\(feature = "ext"\)\]\npub mod ext \{')

    def test_the_module_is_marked_experimental(self):
        lib = text("crates", "cli", "src", "lib.rs")
        docs = re.search(r'((?:///.*\n)+)#\[cfg\(feature = "ext"\)\]\npub mod ext \{', lib).group(1)
        self.assertIn("**Experimental**", docs)

    def test_the_default_build_proves_it_is_absent(self):
        lib = text("crates", "cli", "src", "lib.rs")
        self.assertRegex(lib, r'cfg_attr\(\s*not\(feature = "ext"\),\s*doc = "```compile_fail,E0432')

    def test_ci_builds_lints_and_tests_it_on(self):
        ci = workflow("rust.yml")
        for name in ("features", "os"):
            for command in (
                "cargo clippy -p chisel-rs --all-targets --features ext -- -D warnings",
                "cargo test -p chisel-rs --features ext",
            ):
                with self.subTest(job=name, command=command):
                    self.assertIn(command, one_line_runs(job(ci, name)))

    def test_ci_runs_the_end_to_end_tests_of_the_example(self):
        # The workspace run leaves `ext` off, which compiles those tests to nothing. Linux only:
        # the os job is the longest a pull request waits for.
        ci = workflow("rust.yml")
        packages = "-p chisel-rs-core -p chisel-rs-server -p chisel-rs-client -p chisel-rs-ext-example"
        for command in (
            f"cargo clippy {packages} --all-targets --features chisel-rs-ext-example/ext -- -D warnings",
            f"cargo test {packages} --features chisel-rs-ext-example/ext",
        ):
            with self.subTest(command=command):
                self.assertIn(command, one_line_runs(job(ci, "features")))

    def test_semver_checks_it_through_all_features(self):
        semver = job(workflow("rust.yml"), "semver-checks")
        self.assertRegex(semver, r"run: cargo semver-checks --all-features --package chisel-rs ")
        self.assertRegex(semver, r"(?m)^\s+# .*`ext` feature")
        self.assertIn("`ext`", text("docs", "publishing.md"))


if __name__ == "__main__":
    unittest.main()
