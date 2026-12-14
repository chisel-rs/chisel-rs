"""scripts/test-executable: the CI sudo steps' pick of a test executable from cargo's JSON."""

import json
import unittest
from pathlib import Path

from script_module import load_script

SCRIPT = load_script(Path(__file__).resolve().parent / "test-executable")


def message(name, exe):
    return json.dumps({"reason": "compiler-artifact", "target": {"name": name}, "executable": exe})


class Executable(unittest.TestCase):
    def test_it_is_the_named_targets(self):
        lines = [
            "not json",
            json.dumps({"reason": "build-script-executed"}),
            message("real_tun", None),
            message("cli", "/t/cli-1"),
            message("real_l3", "/t/real_l3-2"),
        ]
        self.assertEqual(SCRIPT.executable(lines, "real_l3"), "/t/real_l3-2")

    def test_a_target_with_no_executable_or_another_name_is_none(self):
        self.assertIsNone(SCRIPT.executable([message("real_tun", None)], "real_tun"))
        self.assertIsNone(SCRIPT.executable([message("cli", "/t/cli")], "real_tun"))


if __name__ == "__main__":
    unittest.main()
