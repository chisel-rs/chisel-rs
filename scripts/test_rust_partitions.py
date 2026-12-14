"""Guard: the Rust workspace tests run as parallel nextest partitions of one build (crs-pl8a).

The `fmt, clippy, test` job was the long pole of every pull request and merge group (about
15 minutes on one runner). It is split:
- `rust`: fmt and clippy, nothing else;
- `test-build`: builds the workspace tests once into a nextest archive, and fails if nextest
  lists a different number of tests than `cargo test` (doctests aside), so no test is dropped;
- `test`: one job per partition, each running its slice of that archive;
- `doctest`: the doctests, which nextest does not run;
- `features`: the vpn, ext and ui feature builds, the embedding example and the release build.
The Rust gate needs every one of them, and so every partition.
"""

import re
import unittest

from workflow_jobs import SKIP_QUEUE, condition, job, needs, one_line_runs, workflow
from workflow_steps import steps

NEXTEST = "cargo-nextest@0.9.152"
ARCHIVE = "nextest-archive.tar.zst"


class TheRustTestsArePartitioned(unittest.TestCase):
    def setUp(self):
        self.text = workflow("rust.yml")

    def body(self, name):
        found = job(self.text, name)
        self.assertIsNotNone(found, f"rust.yml has no `{name}` job")
        return found

    def test_the_rust_job_only_formats_and_lints(self):
        rust = self.body("rust")
        self.assertIn("name: fmt, clippy\n", rust)
        self.assertEqual(one_line_runs(rust)[-2:], [
            "cargo fmt --all --check",
            "cargo clippy --workspace --all-targets -- -D warnings",
        ])
        self.assertNotIn("cargo test", rust)
        self.assertNotIn("nextest", rust)

    def test_one_build_is_archived_with_a_pinned_nextest(self):
        build = self.body("test-build")
        self.assertEqual(needs(build), ["changes"])
        self.assertIn(f"tool: {NEXTEST}", build)
        self.assertIn(f"cargo nextest archive --workspace --archive-file {ARCHIVE}", build)
        upload = [s for s in steps(build) if "actions/upload-artifact@" in s]
        self.assertEqual(len(upload), 1, "the archive is uploaded once")
        self.assertIn(f"path: {ARCHIVE}", upload[0])

    def test_the_archive_lists_as_many_tests_as_cargo_test(self):
        build = self.body("test-build")
        self.assertIn(f"cargo nextest list --archive-file {ARCHIVE}", build)
        self.assertIn("cargo test --workspace -- --list --format terse", build)
        # Doctests are named `path - item (line N)` and left out of the count; they run in
        # their own job.
        self.assertRegex(build, r"grep -Evc '.*line \[0-9\]\+.*: test\$'")

    def test_every_partition_runs_its_slice_of_the_one_archive(self):
        test = self.body("test")
        self.assertEqual(needs(test), ["changes", "test-build"])
        matrix = re.search(r"(?m)^        partition: \[([\d, ]+)\]$", test)
        self.assertIsNotNone(matrix, "no partition matrix")
        partitions = [int(p) for p in matrix.group(1).split(",")]
        total = len(partitions)
        self.assertGreaterEqual(total, 3)
        self.assertEqual(partitions, list(range(1, total + 1)))
        self.assertIn("fail-fast: false", test)
        self.assertIn(f"tool: {NEXTEST}", test)
        self.assertIn("actions/download-artifact@", test)
        run = re.search(r"cargo nextest run [^\n]+", test)
        self.assertIsNotNone(run, "no nextest run")
        self.assertIn(f"--archive-file {ARCHIVE}", run.group(0))
        self.assertIn(f"--partition slice:${{{{ matrix.partition }}}}/{total}", run.group(0))
        # The tests bake their paths in at build time (`env!("CARGO_BIN_EXE_chisel")`), so the
        # archive's target dir goes back where the build job had it.
        self.assertIn('--extract-to "$GITHUB_WORKSPACE" --extract-overwrite', run.group(0))
        self.assertIn("--no-fail-fast", run.group(0))

    def test_the_partitions_have_what_the_tests_run(self):
        test = self.body("test")
        # Go for tests/go_server.rs and Pebble, the local ACME server, for --tls-domain.
        self.assertIn("actions/setup-go@", test)
        self.assertIn("run: scripts/install-pebble", test)

    def test_doctests_run_on_their_own(self):
        doctest = self.body("doctest")
        self.assertEqual(needs(doctest), ["changes"])
        self.assertIn("cargo test --workspace --doc", one_line_runs(doctest))

    def test_the_merge_queue_runs_lint_tests_and_doctests_but_not_the_features(self):
        for name in ("rust", "test-build", "test", "doctest"):
            with self.subTest(job=name):
                self.assertNotIn(SKIP_QUEUE, condition(self.body(name)))
                for step in steps(self.body(name)):
                    self.assertNotIn(SKIP_QUEUE, step)
        self.assertIn(SKIP_QUEUE, condition(self.body("features")))

    def test_the_features_job_keeps_the_embedding_example_and_the_release_build(self):
        features = self.body("features")
        runs = one_line_runs(features)
        self.assertIn("cargo run -p chisel-rs --example embed", runs)
        self.assertIn("cargo build --release && test -x target/release/chisel && "
                      "target/release/chisel --version", features)

    def test_the_rust_gate_needs_every_part(self):
        self.assertEqual(
            needs(self.body("gate")),
            ["changes", "rust", "test-build", "test", "doctest", "features", "doc", "russh",
             "tun"])


if __name__ == "__main__":
    unittest.main()
