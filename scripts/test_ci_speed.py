"""Guard: what keeps a pull request's CI short without losing coverage (crs-cywa)."""

import re
import unittest

from workflow_jobs import ROOT, concurrency, fuzz_targets, gate_problems, job, needs, workflow
from workflow_steps import run_blocks, steps

TARGETS = fuzz_targets()

# The workflows a pull request runs.
PR_WORKFLOWS = ("checks.yml", "conformance.yml", "rust.yml")


class Concurrency(unittest.TestCase):
    def test_a_pull_request_replaces_its_older_run(self):
        for name in PR_WORKFLOWS:
            with self.subTest(workflow=name):
                block = concurrency(workflow(name))
                self.assertIn("github.ref", block["group"])
                self.assertIn("github.event_name == 'pull_request'", block["cancel-in-progress"])

    def test_a_push_to_dev_or_main_never_shares_a_group(self):
        """GitHub cancels a *pending* run when a newer one joins its group, whatever
        `cancel-in-progress` says, so only a group of its own keeps a dev or main run."""
        for name in PR_WORKFLOWS:
            with self.subTest(workflow=name):
                self.assertIn("github.run_id", concurrency(workflow(name))["group"])

# (workflow, the one check a ruleset needs from it, the required checks' jobs it stands for).
# Conformance already has one: "Conformance gate" (test_ci_gate.py).
AGGREGATES = (
    ("checks.yml", "Checks required", ["commit-lint", "scripts-tests", "codespell", "analyze",
                                       "deny-gate"]),
    ("rust.yml", "Rust required", ["gate", "ci-gate", "semver-gate", "crates-gate", "fuzz-gate",
                                   "coverage-gate", "control-plane-gate"]),
)


class OneRequiredCheckPerWorkflow(unittest.TestCase):
    def test_each_workflow_ends_in_one_gate_over_its_required_jobs(self):
        for name, _, needed in AGGREGATES:
            with self.subTest(workflow=name):
                self.assertEqual(gate_problems(workflow(name), needed, "required"), [])

    def test_only_a_pull_request_or_merge_group_reports_the_required_name(self):
        """A push run of the same commit skips jobs a pull request runs, so its pass must not
        count as the required check's."""
        for name, check, _ in AGGREGATES:
            with self.subTest(workflow=name):
                body = job(workflow(name), "required") or ""
                self.assertIn(
                    "name: ${{ (github.event_name == 'pull_request' || github.event_name == "
                    f"'merge_group') && '{check}' || ", body)

    def test_the_branch_protection_change_is_written_down(self):
        docs = (ROOT / "docs" / "orchestration.md").read_text()
        for _, check, _ in AGGREGATES:
            self.assertIn(f"`{check}`", docs)

# Every cargo command the macOS and Windows job ran before it was split, and its shard now.
OS_COMMANDS = {
    "cargo clippy --workspace --all-targets -- -D warnings": "workspace",
    "cargo test --workspace --no-fail-fast": "workspace",
    "cargo clippy -p chisel-rs-client --all-targets --features vpn -- -D warnings": "features",
    "cargo test -p chisel-rs-client --features vpn": "features",
    "cargo clippy -p chisel-rs --all-targets --features vpn -- -D warnings": "features",
    "cargo test -p chisel-rs --features vpn --test tun_fd": "features",
    "cargo clippy -p chisel-rs --all-targets --features ext -- -D warnings": "features",
    "cargo test -p chisel-rs --features ext": "features",
    "cargo clippy -p chisel-rs-app --all-targets --features ui -- -D warnings": "features",
    "cargo test -p chisel-rs-app --features ui": "features",
    "cargo build --release": "features",
}


class OsShards(unittest.TestCase):
    """The macOS and Windows tests are the longest thing a pull request waits for, so they run as
    two jobs per OS side by side, with no command lost."""

    def setUp(self):
        self.body = job(workflow("rust.yml"), "os")

    def test_each_os_runs_both_shards(self):
        self.assertIn("os: [windows-latest, macos-latest]", self.body)
        self.assertIn("shard: [workspace, features]", self.body)
        self.assertIn("name: build, clippy, test (${{ matrix.os }}, ${{ matrix.shard }})", self.body)
        self.assertIn("key: ${{ matrix.shard }}", self.body)

    def test_every_command_runs_in_exactly_one_shard(self):
        found = {}
        for step in steps(self.body):
            command = re.search(r"run: (cargo .+)", step)
            if command:
                shard = re.search(r"if: matrix.shard == '(\w+)'", step)
                self.assertNotIn(command.group(1), found)
                found[command.group(1)] = shard.group(1) if shard else None
        self.assertEqual(found, OS_COMMANDS)

class FuzzTargetsBuiltOnce(unittest.TestCase):
    """The instrumented targets are built in one job and handed to the per-target jobs."""

    def setUp(self):
        self.text = workflow("rust.yml")
        self.build = job(self.text, "fuzz-build") or ""
        self.fuzz = job(self.text, "fuzz")

    def test_one_job_builds_every_target_and_uploads_them_with_the_seeds(self):
        self.assertIn("run: cargo fuzz build\n", self.build)
        self.assertIn("run: cargo run --example seed\n", self.build)
        self.assertIn("actions/upload-artifact@", self.build)
        for path in ("fuzz/bins/", "fuzz/corpus/"):
            self.assertIn(path, self.build)

    def test_the_target_jobs_download_them_and_build_nothing(self):
        self.assertEqual(needs(self.fuzz), ["fuzz-replay", "fuzz-build"])
        self.assertIn("actions/download-artifact@", self.fuzz)
        for block in run_blocks(self.fuzz):
            self.assertNotRegex(block, r"cargo |rustup ")

    def test_every_target_still_replays_its_inputs_and_fuzzes(self):
        match = re.search(r"target:\n((?:          - \w+\n)+)", self.fuzz)
        self.assertEqual(sorted(match.group(1).split()[1::2]), TARGETS)
        replay, random = [s for s in steps(self.fuzz) if '"fuzz/bins/$TARGET"' in s]
        self.assertIn("-runs=0", replay)
        self.assertIn('"fuzz/regressions/$TARGET"', replay)
        self.assertIn('-max_total_time="$FUZZ_SECONDS"', random)
        self.assertIn("continue-on-error: true", random)

    def test_a_failed_build_fails_the_fuzz_gate(self):
        """The target jobs are skipped when the build fails, and a skip passes a gate."""
        self.assertIn("fuzz-build", needs(job(self.text, "fuzz-gate")))


if __name__ == "__main__":
    unittest.main()
