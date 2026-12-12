"""Tests for scripts/bench-record (crs-t1s2): a benchmark run is not done until its numbers are
committed as markdown, a dated history file per run and the latest tables.

The repository lets no workflow open a pull request, so the script is what does it: it takes a
run's artifacts and writes the files; what needs `gh` is not tested here.
"""

import json
import tempfile
import unittest
from pathlib import Path

from script_module import load_script
from test_readme_perf import vpn_results

ROOT = Path(__file__).resolve().parent.parent
br = load_script(ROOT / "scripts" / "bench-record")

RUN = {
    "databaseId": 123, "url": "https://github.com/o/r/actions/runs/123", "workflowName": "Nightly",
    "headBranch": "dev", "headSha": "a" * 40, "createdAt": "2026-12-11T10:00:00Z",
}


class Record(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.artifacts = self.root / "artifacts"
        self.artifacts.mkdir()
        (self.root / "docs" / "bench").mkdir(parents=True)
        self.vpn = self.root / "docs" / "bench" / "vpn-compare.md"
        self.vpn.write_text("# t\n<!-- VPNBENCH:START -->\nold\n<!-- VPNBENCH:END -->\ntail\n")
        self.perf = self.root / "docs" / "perf.md"
        self.perf.write_text("# p\n<!-- LATEST:START -->\nold\n<!-- LATEST:END -->\ntail\n")
        self.readme = self.root / "README.md"
        self.readme.write_text("# r\n<!-- VPN:START -->\nstale\n<!-- VPN:END -->\n")

    def history(self):
        return self.root / "docs" / "bench" / "history" / "2026-12-11-123.md"

    def test_a_vpn_run_gets_a_history_file_and_the_latest_tables(self):
        (self.artifacts / "vpn-bench.md").write_text(vpn_results() + "\n\nTABLE\n")
        (self.artifacts / "vpn-bench-sha.txt").write_text("b" * 40 + "\n")
        written = br.record(self.root, RUN, self.artifacts)
        self.assertEqual(set(written), {self.history(), self.vpn, self.readme})
        readme = self.readme.read_text()
        self.assertIn("| lan | chisel-rs `vpn-tun` |", readme)
        self.assertIn(RUN["url"].rsplit("/", 1)[1], readme)
        for path in (self.history(), self.vpn):
            text = path.read_text()
            self.assertIn("TABLE", text)
            self.assertIn(RUN["url"], text)
            self.assertIn("2026-12-11", text)
            self.assertIn("b" * 12, text)  # the code measured, not the harness's commit
        self.assertIn("tail\n", self.vpn.read_text())
        self.assertNotIn("old", self.vpn.read_text())

    def test_a_bench_run_updates_perf_md(self):
        (self.artifacts / "bench.md").write_text("| BENCH |\n")
        written = br.record(self.root, RUN, self.artifacts)
        self.assertEqual(set(written), {self.history(), self.perf})
        self.assertIn("| BENCH |", self.perf.read_text())
        self.assertIn("a" * 12, self.perf.read_text())

    def test_a_baseline_run_goes_to_history_alone(self):
        (self.artifacts / "vpn-bench.md").write_text("TABLE\n")
        self.assertEqual(br.record(self.root, RUN, self.artifacts, history_only=True), [self.history()])
        self.assertIn("old", self.vpn.read_text())

    def test_a_run_without_results_is_an_error(self):
        with self.assertRaises(SystemExit):
            br.record(self.root, RUN, self.artifacts)


class Docs(unittest.TestCase):
    def test_the_docs_carry_the_markers_the_script_writes_between(self):
        for doc, name in (("docs/perf.md", "LATEST"), ("docs/bench/vpn-compare.md", "VPNBENCH")):
            text = (ROOT / doc).read_text()
            self.assertIn(f"<!-- {name}:START -->", text)
            self.assertIn(f"<!-- {name}:END -->", text)

    def test_the_readme_carries_the_vpn_markers(self):
        text = (ROOT / "README.md").read_text()
        self.assertIn("<!-- VPN:START -->", text)
        self.assertIn("<!-- VPN:END -->", text)

    def test_agents_md_says_a_run_is_not_done_until_its_numbers_are_committed(self):
        text = " ".join((ROOT / "AGENTS.md").read_text().split())
        self.assertIn("A benchmark run isn't done until its numbers are committed as md", text)
        self.assertIn("scripts/bench-record", text)


if __name__ == "__main__":
    unittest.main()
