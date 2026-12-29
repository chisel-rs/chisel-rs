"""Guard: chisel-rs is built with `panic = "unwind"` (decision 0016 §5, amendment A6).

The extension host contains a panic with `catch_unwind`: a handler's closes only its session,
and one in `init`, `parse_section`, `parse_global`, `validate_all` or `policy_changed` fails
that start or load, or is logged (crs-vbmh, crs-mv7v). With `panic = "abort"` every one of
those would end the process instead, and nothing else would say so. So no build of this
workspace may set it: not a profile in a manifest or in `.cargo/config.toml`, and not
`-C panic=abort` in rustflags there or in a CI workflow. An embedder's own `panic = "abort"`
build is its choice, which the extension docs state.
"""

import re
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# `-C panic=abort`, `-Cpanic=abort`, or the two words as list items (`"-C", "panic=abort"`).
ABORT_FLAG = re.compile(r"""-C["',\s]*panic\s*=\s*abort""")


def aborting_profiles(settings):
    """The profiles of a parsed manifest or cargo config that set `panic = "abort"`."""
    profiles = settings.get("profile", {})
    found = [name for name, profile in profiles.items() if profile.get("panic") == "abort"]
    for name, profile in profiles.items():
        for package, overrides in profile.get("package", {}).items():
            if overrides.get("panic") == "abort":
                found.append(f"{name}.package.{package}")
    return sorted(found)


def manifests():
    return [ROOT / "Cargo.toml"] + sorted((ROOT / "crates").glob("*/Cargo.toml"))


def cargo_configs():
    return [p for p in (ROOT / ".cargo" / "config.toml", ROOT / ".cargo" / "config") if p.is_file()]


def load(path):
    with open(path, "rb") as f:
        return tomllib.load(f)


class PanicUnwind(unittest.TestCase):
    def test_the_check_finds_an_aborting_profile(self):
        settings = tomllib.loads(
            '[profile.release]\npanic = "abort"\n'
            '[profile.dev]\npanic = "unwind"\n'
            '[profile.bench.package.chisel-rs-core]\npanic = "abort"\n'
        )
        self.assertEqual(
            aborting_profiles(settings), ["bench.package.chisel-rs-core", "release"]
        )
        self.assertTrue(ABORT_FLAG.search('rustflags = ["-C", "panic=abort"]'))
        self.assertTrue(ABORT_FLAG.search("RUSTFLAGS: -C panic=abort"))
        self.assertTrue(ABORT_FLAG.search("RUSTFLAGS: -Cpanic=abort"))

    def test_no_manifest_profile_aborts_on_panic(self):
        for manifest in manifests():
            with self.subTest(manifest=str(manifest.relative_to(ROOT))):
                self.assertEqual(aborting_profiles(load(manifest)), [])

    def test_no_cargo_config_aborts_on_panic(self):
        for config in cargo_configs():
            with self.subTest(config=str(config.relative_to(ROOT))):
                self.assertEqual(aborting_profiles(load(config)), [])
                self.assertIsNone(ABORT_FLAG.search(config.read_text()))

    def test_no_workflow_builds_with_panic_abort(self):
        for workflow in sorted((ROOT / ".github" / "workflows").glob("*.y*ml")):
            with self.subTest(workflow=workflow.name):
                self.assertIsNone(ABORT_FLAG.search(workflow.read_text()))


if __name__ == "__main__":
    unittest.main()
