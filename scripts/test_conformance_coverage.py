"""The Go coverage report stays off the conformance gate's path (bead pf-wrt).

`make coverage` builds an instrumented Go chisel and runs the whole suite against it, which
added a minute or more to the ratchet job, the check every PR waits on (the ratchets now run in
the lane shards and the merge queue's smoke job). It needs nothing that
job produces, so it runs as its own job that starts with the others (after the path filter), and
neither the ratchet nor the workflow's gate job waits for it. The `go-coverage` artifact is still uploaded.
"""

import unittest

from workflow_jobs import WORKFLOWS, job, jobs, needs

CONFORMANCE_CI = WORKFLOWS / "conformance.yml"


class CoverageJob(unittest.TestCase):
    def setUp(self):
        self.text = CONFORMANCE_CI.read_text()

    def test_the_gate_does_not_run_coverage(self):
        # The ratchets run in the lane shards and the merge queue's smoke job (crs-4ooh.1).
        for name in ("suite", "smoke"):
            with self.subTest(job=name):
                body = job(self.text, name)
                self.assertIsNotNone(body)
                self.assertNotIn("make coverage", body)
                self.assertNotIn("go-coverage", body)

    def test_a_coverage_job_runs_the_report_and_uploads_it(self):
        coverage = job(self.text, "coverage")
        self.assertIsNotNone(coverage, "no `coverage` job in conformance.yml")
        self.assertIn("run: make coverage", coverage)
        upload = coverage[coverage.index("run: make coverage") :]
        self.assertIn("uses: actions/upload-artifact@", upload)
        self.assertIn("name: go-coverage", upload)
        self.assertIn("path: conformance/coverage/", upload)
        # A failed suite still leaves a useful partial report.
        self.assertIn("if: always()", upload)

    def test_only_the_coverage_job_runs_coverage(self):
        running = [name for name, text in jobs(self.text).items() if "make coverage" in text]
        self.assertEqual(running, ["coverage"])

    def test_coverage_waits_for_nothing_and_nothing_waits_for_it(self):
        all_jobs = jobs(self.text)
        # It waits only for the path filter, a few seconds (crs-rgax).
        self.assertEqual(needs(all_jobs["coverage"]), ["changes"], "coverage should start at once")
        for name, text in all_jobs.items():
            self.assertNotIn("coverage", needs(text), f"{name} waits for coverage")


if __name__ == "__main__":
    unittest.main()
