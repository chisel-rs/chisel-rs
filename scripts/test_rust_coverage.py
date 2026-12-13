"""Rust line coverage, uploaded to GitHub for the ruleset rule "Restrict code coverage" (crs-cctq).

The rule judges the line coverage uploaded with `actions/upload-code-coverage` (Cobertura XML
only), on a pull request against the default branch, `main`. It does not wait for an upload, so
the check that uploads is a required one: `Rust coverage` sits behind its own path filter and the
`Coverage gate`, which `Rust required` stands for. So:

- pull requests and pushes to main and dev run it (a push to main is the default branch's
  baseline); the merge queue and the nightly timer skip it, and the gate reports the skip as a
  pass, so the queue never waits on a coverage run;
- `cargo llvm-cov --no-report --no-fail-fast`, then a separate `cargo llvm-cov report`, so a flaky
  test (crs-3m9r) cannot stop the report; tests and fuzz are left out of the number, and vendored
  russh is not a workspace member, so it is never instrumented;
- the job alone may write code quality, and only this Rust report is uploaded, never the Go one;
- the job summary carries a per-crate table (`scripts/coverage-summary`), and the HTML and lcov
  are an artifact.
"""

import re
import unittest

from script_module import load_script
from workflow_jobs import ROOT, condition, filter_env, job, needs, workflow
from workflow_steps import steps

SCRIPT = ROOT / "scripts" / "coverage-summary"
SKIP_QUEUE = "github.event_name != 'merge_group'"


def step_with(body, text):
    """The one step of a job that contains `text`."""
    found = [s for s in steps(body) if text in s]
    if len(found) != 1:
        raise AssertionError(f"{len(found)} steps contain {text!r}")
    return found[0]


class CoverageJob(unittest.TestCase):
    def setUp(self):
        self.text = workflow("rust.yml")
        self.body = job(self.text, "coverage") or ""
        self.changes = job(self.text, "coverage-changes") or ""

    def test_it_is_named_and_filtered(self):
        self.assertIn("    name: Rust coverage\n", self.body)
        self.assertEqual(needs(self.body), ["coverage-changes"])
        self.assertEqual(condition(self.body), "needs.coverage-changes.outputs.run == 'true'")

    def test_the_merge_queue_and_the_timer_skip_it_and_pushes_are_not_filtered(self):
        cond = condition(self.changes)
        self.assertIn(SKIP_QUEUE, cond)
        self.assertIn("github.event_name != 'schedule'", cond)
        # Every push to main uploads the baseline, whatever it changed.
        self.assertNotIn("BEFORE:", self.changes)

    def test_the_filter_follows_the_rust_code_and_the_summary_script(self):
        paths = filter_env(self.changes)["PATHS"]
        for path in ("crates/**", "Cargo.lock", ".github/workflows/rust.yml",
                     "scripts/coverage-summary"):
            self.assertIn(f'"{path}"', paths)

    def test_tests_run_without_failing_fast_and_the_report_is_a_separate_step(self):
        run = step_with(self.body, "cargo llvm-cov --no-report")
        self.assertIn("--workspace", run)
        self.assertIn("--no-fail-fast", run)
        # A failed test is the `rust` job's to report; here it must not stop the upload.
        self.assertIn("continue-on-error: true", run)
        report = step_with(self.body, "cargo llvm-cov report --cobertura")
        self.assertLess(self.body.index(run), self.body.index(report))
        # cargo llvm-cov report does not create the output path's directory.
        self.assertLess(report.index("mkdir -p target/coverage"), report.index("cargo llvm-cov report"))

    def test_tests_and_fuzz_are_left_out_of_the_number(self):
        regex = re.search(r"IGNORE: '(.+)'", self.body)
        self.assertIsNotNone(regex, "no IGNORE filename regex")
        for path in ("crates/core/tests/x.rs", "fuzz/fuzz_targets/remote.rs",
                     "vendor/russh/russh/src/lib.rs"):
            self.assertRegex(path, regex.group(1))
        self.assertNotRegex("crates/core/src/lib.rs", regex.group(1))
        self.assertEqual(self.body.count('--ignore-filename-regex "$IGNORE"'), 3)

    def test_the_cobertura_report_is_uploaded_the_github_way(self):
        upload = step_with(self.body, "uses: actions/upload-code-coverage@")
        self.assertRegex(upload, r"actions/upload-code-coverage@[0-9a-f]{40} # v1")
        self.assertIn("language: Rust", upload)
        self.assertIn("label: code-coverage/cargo-llvm-cov", upload)
        report = step_with(self.body, "cargo llvm-cov report --cobertura")
        output = re.search(r"--output-path (\S+)", report).group(1)
        self.assertIn(f"file: {output}", upload)
        # A fork's token cannot write code quality.
        self.assertIn("github.event.pull_request.head.repo.full_name == github.repository", upload)

    def test_only_this_job_writes_code_quality(self):
        self.assertIn("    permissions:\n      contents: read\n      code-quality: write\n", self.body)
        for name in ("rust.yml", "conformance.yml", "checks.yml", "nightly.yml"):
            with self.subTest(workflow=name):
                expected = 1 if name == "rust.yml" else 0
                self.assertEqual(workflow(name).count("code-quality: write"), expected)
                self.assertEqual(workflow(name).count("upload-code-coverage"), expected)

    def test_a_per_crate_summary_and_the_reports_as_an_artifact(self):
        summary = step_with(self.body, "scripts/coverage-summary")
        self.assertIn('>> "$GITHUB_STEP_SUMMARY"', summary)
        artifact = step_with(self.body, "uses: actions/upload-artifact@")
        self.assertIn("name: rust-coverage", artifact)
        self.assertIn("if: always()", artifact)

    def test_the_gate_waits_for_it_and_rust_required_stands_for_the_gate(self):
        gate = job(self.text, "coverage-gate") or ""
        self.assertIn("    name: Coverage gate\n", gate)
        self.assertIn("coverage-gate", needs(job(self.text, "required")))

    def test_the_maintainer_steps_are_written_down(self):
        docs = (ROOT / "docs" / "orchestration.md").read_text()
        for words in ("Restrict code coverage", "`Rust coverage`", "make coverage-rust"):
            self.assertIn(words, docs)
        self.assertIn("coverage-rust:", (ROOT / "Makefile").read_text())


LCOV = """\
SF:/chisel/crates/core/src/lib.rs
DA:1,1
LF:10
LH:9
end_of_record
SF:/chisel/crates/core/src/remote.rs
LF:30
LH:30
end_of_record
SF:/home/runner/work/chisel-rs/chisel-rs/crates/cli/src/main.rs
LF:20
LH:10
end_of_record
SF:/chisel/crates/ext-example/src/lib.rs
LF:0
LH:0
end_of_record
"""


class Summary(unittest.TestCase):
    def setUp(self):
        self.script = load_script(SCRIPT)

    def test_lines_are_summed_per_crate(self):
        self.assertEqual(self.script.per_crate(LCOV),
                         {"cli": (20, 10), "core": (40, 39), "ext-example": (0, 0)})

    def test_the_table_has_a_row_per_crate_and_a_total(self):
        table = self.script.markdown(self.script.per_crate(LCOV))
        self.assertIn("| crate | lines | covered | line coverage |", table)
        self.assertIn("| cli | 20 | 10 | 50.0% |", table)
        self.assertIn("| core | 40 | 39 | 97.5% |", table)
        self.assertIn("| ext-example | 0 | 0 | n/a |", table)
        self.assertIn("| **total** | 60 | 49 | 81.7% |", table)
        self.assertLess(table.index("| cli "), table.index("| core "))

    def test_a_file_outside_crates_is_refused(self):
        with self.assertRaises(ValueError):
            self.script.per_crate("SF:/elsewhere/src/lib.rs\nLF:1\nLH:1\nend_of_record\n")


if __name__ == "__main__":
    unittest.main()
