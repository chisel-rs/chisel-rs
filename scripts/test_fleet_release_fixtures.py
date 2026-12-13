"""Tests for scripts/fleet-release-fixtures: the fixture in the repository is what the script
writes, and the script's Merkle tree has the properties decision 0021 §4 asks for."""

import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

from script_module import load_script

SCRIPT = Path(__file__).resolve().parent / "fleet-release-fixtures"
gen = load_script(SCRIPT)


def walk(leaf, steps):
    node = leaf
    for step in steps:
        sibling = bytes.fromhex(step["hash"][len("sha256:"):])
        node = gen.inner(sibling, node) if step["side"] == "left" else gen.inner(node, sibling)
    return node


class FleetReleaseFixtures(unittest.TestCase):
    def test_the_fixture_is_current(self):
        run = subprocess.run([sys.executable, str(SCRIPT), "--check"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)

    def test_every_proof_reaches_the_root_for_every_size(self):
        for n in range(1, 18):
            leaves = [hashlib.sha256(bytes([i])).digest() for i in range(n)]
            top = gen.root(leaves)
            for i, leaf in enumerate(leaves):
                self.assertEqual(walk(leaf, gen.proof(leaves, i)), top, (n, i))

    def test_a_leaf_and_an_inner_node_never_collide(self):
        a, b = hashlib.sha256(b"a").digest(), hashlib.sha256(b"b").digest()
        self.assertNotEqual(gen.inner(a, b), hashlib.sha256(a + b).digest())
        self.assertNotEqual(gen.leaf(a, {}, {}), gen.inner(a, b))

    def test_the_salt_changes_the_leaf(self):
        view, rollout = {"format": 2}, {"wave": 0}
        self.assertNotEqual(gen.leaf(b"\x00" * 32, view, rollout), gen.leaf(b"\x01" * 32, view, rollout))


if __name__ == "__main__":
    unittest.main()
