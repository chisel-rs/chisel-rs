"""CI runs in tiers (crs-4ooh.1): the merge queue gets a fast gate, everything else the full suite.

Each merge-queue entry used to start about 80 jobs, and the queue builds several entries at
once, so jobs waited most of an hour for a runner. The tiers:

- pull request: the full suite, path-filtered (docs-only and scripts-only changes skip the Rust
  and conformance matrices; every required check still reports);
- merge queue (`merge_group`): fmt, clippy and cargo test, a conformance smoke run of the combos
  with a Rust server (go-rust, rust-rust) and their ratchet, and the cheap repository checks;
- every push to dev: the full suite, which gates nothing (the orchestrator's sweep reads it);
- nightly: the full suite on a timer.

A job is left out of the merge queue by `github.event_name != 'merge_group'` in its own `if:`,
or by needing a job that is. The always-running gates still report, so the required checks of
the rulesets are satisfied with their names unchanged.
"""

import re
import unittest

from script_module import load_script
from workflow_jobs import (ROOT, SKIP_QUEUE, STATUS_FUNCTIONS, condition, filter_env, job, jobs,
                           needs, top, workflow)
from workflow_steps import steps

# The jobs a merge group starts, per workflow: the fast gate, its path filters and the gates
# that report the required checks.
MERGE_QUEUE = {
    # The control plane's own workspace is small, so its fmt, clippy and test join the fast gate.
    "rust.yml": {"changes", "rust", "test-build", "test", "doctest", "gate", "ci-gate", "semver-gate", "tun-gate", "crates-gate",
                 "fuzz-gate", "coverage-gate", "control-plane-changes", "control-plane",
                 "control-plane-gate", "required"},
    "conformance.yml": {"changes", "smoke", "gate", "e2e-gate"},
    "checks.yml": {"commit-lint", "scripts-tests", "codespell", "gitleaks", "secrets-gate",
                   "deny-changes", "deny", "deny-gate", "analyze", "govulncheck-changes",
                   "govulncheck-conformance", "govulncheck-upstream", "govulncheck-gate",
                   "gui-changes", "gui", "gui-gate", "required"},
}


def in_merge_queue(text):
    """The ids of the jobs a merge group starts: a job is skipped when its own `if:` leaves the
    merge queue out, or when it needs a skipped job and has no status function to run anyway."""
    all_jobs = jobs(text)
    memo = {}

    def runs(job_id):
        if job_id not in memo:
            body = all_jobs[job_id]
            cond = condition(body)
            if SKIP_QUEUE in cond:
                memo[job_id] = False
            elif STATUS_FUNCTIONS.search(cond):
                memo[job_id] = True
            else:
                memo[job_id] = all(runs(n) for n in needs(body))
        return memo[job_id]

    return {j for j in all_jobs if runs(j)}


def cargo_steps_in_merge_queue(body):
    """The `run: cargo ...` commands of a job that a merge group runs (no step-level skip)."""
    found = []
    for step in steps(body):
        command = re.search(r"run: (cargo .+)", step)
        if command and SKIP_QUEUE not in step:
            found.append(command.group(1))
    return found


class MergeQueueRunsTheFastGate(unittest.TestCase):
    def test_a_merge_group_starts_only_the_fast_gate(self):
        for name, expected in MERGE_QUEUE.items():
            with self.subTest(workflow=name):
                self.assertEqual(in_merge_queue(workflow(name)), expected)

    def test_the_queue_runs_fmt_clippy_the_test_partitions_and_the_doctests(self):
        rust = workflow("rust.yml")
        self.assertEqual(cargo_steps_in_merge_queue(job(rust, "rust")), [
            "cargo fmt --all --check",
            "cargo clippy --workspace --all-targets -- -D warnings",
        ])
        self.assertIn("cargo nextest archive --workspace", job(rust, "test-build"))
        self.assertIn("cargo nextest run", job(rust, "test"))
        self.assertEqual(cargo_steps_in_merge_queue(job(rust, "doctest")),
                         ["cargo test --workspace --doc"])
        # The feature builds still run on a pull request and a push (crs-pl8a).
        features = job(rust, "features")
        self.assertIn(SKIP_QUEUE, condition(features))
        self.assertGreater(len([s for s in steps(features) if "run: cargo" in s]), 3)

    def test_codeql_reports_its_required_names_but_analyses_nothing_in_the_queue(self):
        """A matrix job skipped by its own `if:` reports one check under its unexpanded name,
        so `Analyze (rust)` would never report: the job runs and its steps skip."""
        body = job(workflow("checks.yml"), "analyze")
        self.assertNotIn(SKIP_QUEUE, condition(body))
        for step in steps(body):
            with self.subTest(step=step.splitlines()[0]):
                self.assertIn(SKIP_QUEUE, step)

    def test_a_merge_group_is_path_filtered_from_its_base(self):
        """A docs-only merge group skips the Rust and conformance fast gates too."""
        for name, changes_id in (("rust.yml", "changes"), ("conformance.yml", "changes"),
                                 ("rust.yml", "control-plane-changes")):
            with self.subTest(workflow=name, filter=changes_id):
                self.assertIn("BEFORE: ${{ github.event.before || github.event.merge_group.base_sha }}",
                              job(workflow(name), changes_id))


class LightPullRequestsSkipTheMatrices(unittest.TestCase):
    """A pull request that changes only docs or only scripts/ runs none of the Rust or
    conformance jobs: every path filter of those workflows says no."""

    FILTERS = {
        "rust.yml": ["changes", "ci-changes", "semver-changes", "tun-changes", "crates-changes",
                     "fuzz-changes", "coverage-changes", "control-plane-changes"],
        "conformance.yml": ["changes", "platforms-changes", "e2e-changes"],
    }
    CHANGES = {
        # Not README.md: the crates dry run rightly runs for it, as it ships in the crate.
        "docs only": ["docs/orchestration.md", "docs/security/threat-model.md"],
        "scripts only": ["scripts/test_ci_tiers.py", "scripts/ci-gate", "scripts/workflow_jobs.py"],
    }

    @classmethod
    def setUpClass(cls):
        cls.gate = load_script(ROOT / "scripts" / "ci-gate")

    def test_every_filter_says_no(self):
        for name, filters in self.FILTERS.items():
            text = workflow(name)
            for changes_id in filters:
                env = {"EVENT": "pull_request", **filter_env(job(text, changes_id))}
                for kind, files in self.CHANGES.items():
                    with self.subTest(workflow=name, filter=changes_id, change=kind):
                        self.assertFalse(self.gate.should_run(env, lambda before=None: files))

    def test_the_upstream_go_tests_follow_upstream(self):
        env = {"EVENT": "pull_request", **filter_env(job(workflow("rust.yml"), "ci-changes"))}
        self.assertTrue(self.gate.should_run(env, lambda before=None: ["upstream/chisel/main.go"]))


class ConformanceSmoke(unittest.TestCase):
    def setUp(self):
        self.text = workflow("conformance.yml")
        self.smoke = job(self.text, "smoke") or ""

    def test_the_smoke_runs_only_in_the_merge_queue(self):
        self.assertEqual(needs(self.smoke), ["changes"])
        self.assertEqual(condition(self.smoke),
                         "needs.changes.outputs.run == 'true' && github.event_name == 'merge_group'")

    def test_it_builds_its_own_binaries(self):
        """One job, not build then smoke: each extra job is another wait for a runner."""
        self.assertIn("go build -o", self.smoke)
        self.assertIn("cargo build --release", self.smoke)
        self.assertNotIn("download-artifact", self.smoke)

    def test_it_runs_and_ratchets_the_combos_with_a_rust_server(self):
        self.assertIn("COMBO: go-rust,rust-rust", self.smoke)
        order = [self.smoke.index(s) for s in
                 ("go run ./cmd/matrix", "go run ./cmd/summary", "go run ./cmd/ratchet")]
        self.assertEqual(order, sorted(order))
        # The whole parity suite, so the ratchet gates it: a RUN subset is never gated.
        self.assertNotIn("RUN:", self.smoke)

    def test_the_conformance_gate_waits_for_it(self):
        self.assertIn("smoke", needs(job(self.text, "gate")))


class ConformanceShards(unittest.TestCase):
    """The plain and extended lanes ran one job per combo, nine jobs with the extension suite
    and a ratchet job after them. Now one job per lane runs all four combos side by side."""

    def setUp(self):
        self.text = workflow("conformance.yml")
        self.suite = job(self.text, "suite") or ""

    def test_one_job_per_lane(self):
        self.assertEqual(needs(self.suite), ["build"])
        self.assertIn(SKIP_QUEUE, condition(self.suite))
        self.assertIn("lane: [parity, extended]", self.suite)
        self.assertIn("COUNT: 2", self.suite)
        self.assertNotIn("COMBO:", self.suite)
        for gone in ("combo", "extended-combo", "ext", "ratchet"):
            self.assertIsNone(job(self.text, gone), gone)

    def test_each_lane_ratchets_its_own_results(self):
        self.assertIn("EXTENDED: ${{ matrix.lane == 'extended' && '1' || '' }}", self.suite)
        matrix = self.suite.index("go run ./cmd/matrix")
        self.assertLess(matrix, self.suite.index("go run ./cmd/ratchet"))

    def test_the_extended_shard_also_runs_and_gates_the_extension_suite(self):
        ext = [s for s in steps(self.suite) if "EXT: 1" in s]
        self.assertTrue(ext, "no EXT=1 step")
        joined = "\n".join(ext)
        for command in ("go run ./cmd/matrix", "go run ./cmd/ratchet"):
            self.assertIn(command, joined)
        for step in ext:
            self.assertIn("if: matrix.lane == 'extended'", step)
        self.assertIn('net.ipv4.ping_group_range="0 2147483647"', self.suite)

    def test_far_fewer_linux_suite_jobs(self):
        linux = [j for j in jobs(self.text) if j not in ("platform", "platforms-changes")]
        self.assertLessEqual(len(linux), 11, linux)


class DevAndNightly(unittest.TestCase):
    def test_every_push_to_dev_runs_the_full_suite(self):
        for name in ("rust.yml", "conformance.yml"):
            with self.subTest(workflow=name):
                self.assertRegex(top(workflow(name)), r"\n  push:\n    branches: \[main, dev, master\]\n")
        # The upstream Go build and tests ran only on pull requests before.
        self.assertNotIn("github.event_name != 'push'", condition(job(workflow("rust.yml"), "ci-changes")))

    def test_the_full_suite_runs_nightly(self):
        rust = workflow("rust.yml")
        self.assertRegex(top(rust), r"\n  schedule:\n    - cron: ")
        self.assertIn("schedule", condition(job(rust, "fuzz")))
        conformance = job(workflow("conformance.yml"), "changes")
        self.assertIn("github.event.schedule == '23 2 * * *'", condition(conformance))

    def test_the_tiers_and_the_dev_sweep_are_written_down(self):
        docs = (ROOT / "docs" / "orchestration.md").read_text()
        self.assertIn("## CI tiers", docs)
        section = docs[docs.index("## CI tiers"):]
        section = section[: section.index("\n## ", 1)]
        for words in ("merge_group", "nightly", "gh run list --branch dev --event push",
                      "go-rust", "rust-rust"):
            self.assertIn(words, section)


if __name__ == "__main__":
    unittest.main()
