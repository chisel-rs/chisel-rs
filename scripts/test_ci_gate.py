"""Always-running gate jobs, so path-filtered workflows can be required checks (bead crs-rgax).

A ruleset can require only a check that starts on every pull request: a required check that never
starts blocks the merge for good. So each path-filtered workflow:

- has no `paths:` / `paths-ignore:` on its pull_request trigger (that stops the whole workflow);
- filters in a `changes` job instead (`scripts/ci-gate changes`), which every real job waits on,
  directly (with `needs.changes.outputs.run == 'true'` in its `if:`) or through another job;
- ends with a `gate` job (`if: always()`, since a skipped job counts as passing) that needs every
  real job and fails if one of them failed or was cancelled (`scripts/ci-gate verdict`).

Pushes keep their workflow-level filters: no ruleset requires a check on a push.
docs/orchestration.md ("Branch protection") lists every gate as a required check.
"""

import io
import json
import re
import unittest
from contextlib import redirect_stdout

from script_module import load_script
from workflow_jobs import (ROOT, STATUS_FUNCTIONS, condition, filter_env, gate_problems, jobs,
                           needs, top, workflow)

SCRIPT = ROOT / "scripts" / "ci-gate"
ORCHESTRATION = ROOT / "docs" / "orchestration.md"

# Each path-filtered part of a workflow: (file, its `changes` job, its gate job, the gate's name
# (the check a ruleset requires), the real jobs the gate waits for). A file holds several parts
# once workflows are merged (crs-n0pf), so a part's filter and gate carry a prefix.
PARTS = [
    ("rust.yml", "changes", "gate", "Rust gate", {"rust", "doc", "russh", "tun"}),
    ("rust.yml", "ci-changes", "ci-gate", "CI gate", {"ci-test"}),
    ("rust.yml", "semver-changes", "semver-gate", "Semver gate", {"semver-checks"}),
    ("rust.yml", "crates-changes", "crates-gate", "Crates gate", {"dry-run"}),
    ("rust.yml", "fuzz-changes", "fuzz-gate", "Fuzz gate", {"fuzz-replay", "fuzz-build", "fuzz"}),
    ("rust.yml", "coverage-changes", "coverage-gate", "Coverage gate", {"coverage"}),
    ("conformance.yml", "changes", "gate", "Conformance gate",
     {"unit", "build", "smoke", "suite"}),
    ("checks.yml", "deny-changes", "deny-gate", "Deny gate", {"deny"}),
]

# A macOS or Windows runner label: windows-latest, macos-15-intel, macos-latest.
RUNNER_NOT_LINUX = r"\b(windows|macos)-[\w.]+"

_script = []


def script():
    """scripts/ci-gate as a module, loaded on first use."""
    if not _script:
        _script.append(load_script(SCRIPT))
    return _script[0]


class Workflows(unittest.TestCase):
    def each(self):
        """(file, changes id, gate id, check, real jobs, text) per part; callers open the subTest."""
        return [(f, c, g, check, real, workflow(f)) for f, c, g, check, real in PARTS]

    def test_pull_requests_always_start_the_workflow(self):
        for name in sorted({f for f, *_ in PARTS}):
            with self.subTest(workflow=name):
                m = re.search(r"(?ms)^  pull_request:\n(.*?)(?=^  \S|\Z)", top(workflow(name)))
                self.assertIsNotNone(m, "no pull_request trigger")
                self.assertNotRegex(m.group(1), r"paths(-ignore)?:")

    def test_a_changes_job_filters_the_paths(self):
        for name, c, _, check, _, text in self.each():
            with self.subTest(part=check):
                changes = jobs(text).get(c)
                self.assertIsNotNone(changes, f"no `{c}` job")
                self.assertEqual(needs(changes), [])
                self.assertIn("fetch-depth: 2", changes)
                self.assertIn("run: python3 scripts/ci-gate changes >> \"$GITHUB_OUTPUT\"", changes)
                self.assertIn("run: ${{ steps.filter.outputs.run }}", changes)
                self.assertEqual(len(filter_env(changes)), 1, "exactly one of PATHS, PATHS_IGNORE")

    def test_every_real_job_waits_for_the_filter(self):
        for name, c, _, check, real, text in self.each():
            with self.subTest(part=check):
                all_jobs = jobs(text)
                filtered = f"needs.{c}.outputs.run == 'true'"

                def reaches_changes(job_id):
                    deps = needs(all_jobs[job_id])
                    return c in deps or any(reaches_changes(d) for d in deps)

                for job_id in sorted(real):
                    with self.subTest(job=job_id):
                        body = all_jobs[job_id]
                        if c in needs(body):
                            self.assertIn(filtered, condition(body))
                        else:
                            self.assertTrue(reaches_changes(job_id), "not filtered")
                            # A status function would run it even when its filtered needs were skipped.
                            self.assertNotRegex(condition(body), STATUS_FUNCTIONS)

    def test_the_gate_needs_its_filter_and_every_real_job(self):
        for name, c, g, check, real, text in self.each():
            with self.subTest(part=check):
                self.assertEqual(gate_problems(text, needs(jobs(text).get(g, "")), g), [])
                gate = jobs(text)[g]
                self.assertEqual(sorted(needs(gate)), sorted(real | {c}))
                self.assertIn(f"    name: {check}\n", gate)
                self.assertIn("NEEDS: ${{ toJSON(needs) }}", gate)

    def test_every_real_job_of_a_gated_workflow_is_gated_or_listed_here(self):
        """A job added to rust.yml, conformance.yml or checks.yml must join a part or be listed."""
        # The jobs no part gates: the TUN helper's (its own gate, tested in test_tun_helper.py),
        # the control plane's (its own gate, which only `Rust required` stands for, so no ruleset
        # name changes; tested in test_control_plane.py), coverage (advisory and slow, pf-wrt),
        # the macOS and Windows lanes and the GUI frontend (not required; test_gui_workflow.py).
        apart = {
            "rust.yml": {"tun-changes", "real-tun", "tun-gate", "semver-changes", "semver-gate",
                         "ci-changes", "ci-gate", "crates-changes", "crates-gate", "fuzz-changes",
                         "fuzz-gate", "coverage-changes", "coverage-gate", "changes", "gate",
                         "os", "ci-test-os",
                         "required", "control-plane-changes",
                         "control-plane", "control-plane-gate"},
            "conformance.yml": {"changes", "gate", "coverage", "platforms-changes", "platform", "e2e-changes", "topology",
                "e2e-gate"},
            "checks.yml": {"commit-lint", "scripts-tests", "codespell", "gitleaks", "secrets-gate",
                           "deny-changes", "deny-gate", "analyze", "govulncheck-changes",
                           "govulncheck-conformance", "govulncheck-upstream", "govulncheck-gate",
                           "gui-changes", "gui", "gui-gate", "required"},
        }
        for name, listed in apart.items():
            parts = set().union(*(real for f, _, _, _, real in PARTS if f == name))
            self.assertEqual(set(jobs(workflow(name))) - parts - listed, set(), name)

    def test_no_gate_waits_for_a_macos_or_windows_job(self):
        """crs-c0dy (maintainer ruling 2026-12-14): macOS and Windows jobs run and report, but a
        merge never waits for them. Only Linux jobs feed a gate."""
        for name, c, g, check, real, text in self.each():
            with self.subTest(part=check):
                for job_id in real:
                    body = "\n".join(l for l in jobs(text)[job_id].splitlines()
                                     if not l.lstrip().startswith("#"))
                    self.assertNotRegex(body, RUNNER_NOT_LINUX, f"{check} waits for {job_id}")

    def test_the_rulesets_require_every_gate(self):
        docs = ORCHESTRATION.read_text()
        section = docs[docs.index("## Branch protection") :]
        section = section[: section.index("\n## ", 1)]
        for _, _, _, check, _ in PARTS:
            with self.subTest(check=check):
                self.assertIn(f"`{check}`", section)


def run(argv, env):
    out = io.StringIO()
    with redirect_stdout(out):
        code = script().main(argv, env, changed_files=lambda before=None: FILES)
    return code, out.getvalue()


FILES = ["docs/protocol.md", "crates/core/src/lib.rs"]


class Globs(unittest.TestCase):
    def test_github_filter_semantics(self):
        cases = [
            ("crates/**", "crates/core/src/lib.rs", True),
            ("crates/**", "fuzz/crates/x", False),
            ("Cargo.toml", "Cargo.toml", True),
            ("Cargo.toml", "crates/core/Cargo.toml", False),
            ("**/Cargo.toml", "Cargo.toml", True),
            ("**/Cargo.toml", "crates/core/Cargo.toml", True),
            ("**/*.md", "README.md", True),
            ("**/*.md", "docs/decisions/0004.md", True),
            ("**/*.md", "docs/x.mdx", False),
            ("*.md", "docs/x.md", False),
            ("docs/**", "docs/a/b.txt", True),
            (".github/workflows/rust.yml", ".github/workflows/rustxyml", False),
            ("fixtures/?.json", "fixtures/a.json", True),
            ("fixtures/?.json", "fixtures/ab.json", False),
        ]
        for pattern, path, expected in cases:
            with self.subTest(pattern=pattern, path=path):
                self.assertEqual(script().matches(pattern, path), expected)

    def test_patterns_it_cannot_read_are_refused(self):
        for pattern in ("!docs/**", "src/[ab].rs", "a+.txt"):
            with self.subTest(pattern=pattern), self.assertRaises(ValueError):
                script().matches(pattern, "x")


class Changes(unittest.TestCase):
    def test_anything_but_a_pull_request_runs(self):
        for event in ("push", "release", "schedule", "workflow_dispatch"):
            with self.subTest(event=event):
                self.assertEqual(run(["changes"], {"EVENT": event, "PATHS": '["nope/**"]'}),
                                 (0, "run=true\n"))

    def test_paths_run_when_any_file_matches(self):
        pr = {"EVENT": "pull_request"}
        self.assertEqual(run(["changes"], {**pr, "PATHS": '["crates/**"]'}), (0, "run=true\n"))
        self.assertEqual(run(["changes"], {**pr, "PATHS": '["fuzz/**", "Cargo.toml"]'}),
                         (0, "run=false\n"))

    def test_paths_ignore_runs_when_any_file_is_not_ignored(self):
        pr = {"EVENT": "pull_request"}
        self.assertEqual(run(["changes"], {**pr, "PATHS_IGNORE": '["docs/**"]'}),
                         (0, "run=true\n"))
        self.assertEqual(run(["changes"], {**pr, "PATHS_IGNORE": '["docs/**", "crates/**"]'}),
                         (0, "run=false\n"))

    def test_exactly_one_filter(self):
        pr = {"EVENT": "pull_request"}
        for env in (pr, {**pr, "PATHS": "[]", "PATHS_IGNORE": "[]"}):
            with self.subTest(env=env), self.assertRaises(SystemExit):
                run(["changes"], env)


class PushChanges(unittest.TestCase):
    """A push is filtered like a pull request when its job says where it started (crs-n0pf):
    BEFORE is the event's `before`, and the changed files are BEFORE..HEAD."""

    SHA = "1" * 40

    def changes(self, env, files=FILES):
        asked = []

        def changed_files(before=None):
            asked.append(before)
            return files

        out = io.StringIO()
        with redirect_stdout(out):
            code = script().main(["changes"], {"EVENT": "push", **env}, changed_files=changed_files)
        return code, out.getvalue(), asked

    def test_a_push_diffs_from_before_and_applies_the_paths(self):
        env = {"BEFORE": self.SHA, "PATHS": '["crates/**"]'}
        self.assertEqual(self.changes(env), (0, "run=true\n", [self.SHA]))
        self.assertEqual(self.changes({**env, "PATHS": '["fuzz/**"]'}), (0, "run=false\n", [self.SHA]))

    def test_a_push_applies_paths_ignore_too(self):
        env = {"BEFORE": self.SHA, "PATHS_IGNORE": '["docs/**", "crates/**"]'}
        self.assertEqual(self.changes(env)[1], "run=false\n")
        self.assertEqual(self.changes({**env, "PATHS_IGNORE": '["docs/**"]'})[1], "run=true\n")

    def test_a_new_branch_or_a_force_push_runs_everything_without_a_diff(self):
        for before in ("", "0" * 40):
            with self.subTest(before=before):
                env = {"BEFORE": before, "PATHS": '["fuzz/**"]'}
                self.assertEqual(self.changes(env), (0, "run=true\n", []))

    def test_a_before_that_cannot_be_diffed_runs_everything(self):
        env = {"BEFORE": self.SHA, "PATHS": '["fuzz/**"]'}
        self.assertEqual(self.changes(env, files=None)[1], "run=true\n")

    def test_a_push_can_have_its_own_filter(self):
        env = {"BEFORE": self.SHA, "PATHS": '["nope/**"]', "PUSH_PATHS_IGNORE": '["docs/**"]'}
        self.assertEqual(self.changes(env)[1], "run=true\n")

    def test_a_push_job_without_before_still_runs_always(self):
        self.assertEqual(self.changes({"PATHS": '["fuzz/**"]'}), (0, "run=true\n", []))

    def test_a_merge_group_diffs_from_its_base_like_a_push(self):
        """The merge queue's fast gate is path-filtered too (crs-4ooh.1): BEFORE is the merge
        group's base_sha. A push's own filter never applies to it."""
        env = {"BEFORE": self.SHA, "PATHS": '["fuzz/**"]', "PUSH_PATHS_IGNORE": '["docs/**"]'}
        out = io.StringIO()
        with redirect_stdout(out):
            script().main(["changes"], {"EVENT": "merge_group", **env},
                          changed_files=lambda before=None: FILES)
        self.assertEqual(out.getvalue(), "run=false\n")

    def test_the_git_diff_of_a_push_names_before_and_falls_back_to_none(self):
        calls = []

        def fake_run(cmd, **kw):
            calls.append(cmd)
            raise script().subprocess.CalledProcessError(128, cmd)

        real = script().subprocess.run
        script().subprocess.run = fake_run
        try:
            self.assertIsNone(script().git_changed_files(self.SHA))
        finally:
            script().subprocess.run = real
        self.assertIn(["git", "diff", "--name-only", "--no-renames", self.SHA, "HEAD"], calls)


class Verdict(unittest.TestCase):
    def verdict(self, **results):
        return run(["verdict"], {"NEEDS": json.dumps({k: {"result": v, "outputs": {}}
                                                       for k, v in results.items()})})

    def test_passes_when_every_job_passed_or_was_filtered_out(self):
        code, out = self.verdict(changes="success", rust="success", doc="skipped")
        self.assertEqual(code, 0)
        self.assertIn("doc: skipped", out)

    def test_fails_when_a_job_failed_or_was_cancelled(self):
        for result in ("failure", "cancelled"):
            with self.subTest(result=result):
                code, out = self.verdict(changes="success", rust=result, doc="success")
                self.assertEqual(code, 1)
                self.assertIn(f"::error::rust: {result}", out)

    def test_fails_on_no_results(self):
        self.assertEqual(run(["verdict"], {"NEEDS": "{}"})[0], 1)


if __name__ == "__main__":
    unittest.main()
