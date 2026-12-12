"""CI runs both extension lanes of decision 0005 next to the plain matrix (crs-10g.1).

- `EXTENDED=1` reruns the whole parity suite with every Rust binary in extension mode, against
  the same expectations: all four combos, each test twice (COUNT=2), gated by the ratchet with
  `EXTENDED=1`. It is the `extended` shard of the `suite` job (crs-4ooh.1), whose `parity`
  shard runs the plain lane.
- `EXT=1` runs the extension suite (`conformance/ext`) for all four combos in the `extended`
  shard too, which also gates it: it is small.
- The workflow's gate waits for both.
"""

import re
import unittest

from workflow_jobs import WORKFLOWS, job, needs
from workflow_steps import steps

CONFORMANCE_CI = WORKFLOWS / "conformance.yml"


class ExtensionLanes(unittest.TestCase):
    def setUp(self):
        self.text = CONFORMANCE_CI.read_text()
        self.suite = job(self.text, "suite")
        self.assertIsNotNone(self.suite, "no `suite` job in conformance.yml")

    def test_the_extended_lane_runs_each_combo_twice(self):
        self.assertEqual(needs(self.suite), ["build"])
        self.assertIn("lane: [parity, extended]", self.suite)
        run = next(s for s in steps(self.suite) if "go run ./cmd/matrix" in s and "EXT: 1" not in s)
        for line in ("EXTENDED: ${{ matrix.lane == 'extended' && '1' || '' }}", "COUNT: 2"):
            self.assertIn(line, run)
        # No COMBO: every combo, side by side in one job.
        self.assertNotIn("COMBO:", self.suite)

    def test_the_ratchet_gates_the_extended_lane(self):
        ratchet = next(s for s in steps(self.suite) if "go run ./cmd/ratchet" in s and "EXT: 1" not in s)
        self.assertIn("EXTENDED: ${{ matrix.lane == 'extended' && '1' || '' }}", ratchet)

    def test_each_lane_uploads_under_its_own_name(self):
        names = re.findall(r"(?m)^\s+name: ([\w-]+-results.*)$", self.text)
        self.assertIn("conformance-results-${{ matrix.lane }}", names)
        self.assertEqual(len(names), len(set(names)), names)

    def test_the_platform_lanes_upload_under_a_name_the_linux_lanes_never_use(self):
        # PR 338: a macOS or Windows artifact sharing the Linux prefix overwrote its results.
        platform = job(self.text, "platform")
        self.assertIsNotNone(platform, "no `platform` job in conformance.yml")
        self.assertIn("name: platform-results-${{ matrix.lane }}", platform)
        self.assertNotIn("name: conformance-results-", platform)

    def test_the_ext_lane_runs_and_gates_the_extension_suite(self):
        ext = "\n".join(s for s in steps(self.suite) if "EXT: 1" in s)
        for line in ("COUNT: 2", "go run ./cmd/matrix", "go run ./cmd/ratchet"):
            self.assertIn(line, ext)
        self.assertLess(ext.index("go run ./cmd/matrix"), ext.index("go run ./cmd/ratchet"))

    def test_the_gate_waits_for_both_lanes(self):
        self.assertIn("suite", needs(job(self.text, "gate")))


if __name__ == "__main__":
    unittest.main()
