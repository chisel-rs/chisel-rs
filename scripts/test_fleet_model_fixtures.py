"""Tests for scripts/fleet-model-fixtures: the fixture in the repository is what the script
writes, and its tree hash treats a fleet file's inline nodes as files of their own."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from script_module import load_script

SCRIPT = Path(__file__).resolve().parent / "fleet-model-fixtures"
gen = load_script(SCRIPT)


class FleetModelFixtures(unittest.TestCase):
    def test_the_fixture_is_current(self):
        run = subprocess.run([sys.executable, str(SCRIPT), "--check"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)

    def test_inline_nodes_and_node_files_hash_alike(self):
        node = {"fingerprint": gen.fp("A"), "url": "https://a.example"}
        with tempfile.TemporaryDirectory() as one, tempfile.TemporaryDirectory() as two:
            Path(one, "fleet.json").write_text(json.dumps({"fleet": "f", "nodes": {"a": node}}))
            Path(two, "nodes").mkdir()
            Path(two, "fleet.json").write_text(json.dumps({"fleet": "f"}))
            Path(two, "nodes", "a.json").write_text(json.dumps(node, indent=2))
            self.assertEqual(gen.tree_hash(Path(one)), gen.tree_hash(Path(two)))

    def test_a_changed_value_changes_the_hash(self):
        with tempfile.TemporaryDirectory() as one, tempfile.TemporaryDirectory() as two:
            Path(one, "fleet.json").write_text(json.dumps({"fleet": "f"}))
            Path(two, "fleet.json").write_text(json.dumps({"fleet": "g"}))
            self.assertNotEqual(gen.tree_hash(Path(one)), gen.tree_hash(Path(two)))


if __name__ == "__main__":
    unittest.main()
