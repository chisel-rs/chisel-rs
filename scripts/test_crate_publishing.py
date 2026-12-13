"""Guard: every crate is ready for crates.io (bead crs-46e, docs/publishing.md).

- Packages are named `chisel-rs` (crates/cli) and `chisel-rs-<dir>` (the libraries and
  the patched russh fork in vendor/russh). `chisel` on crates.io is an unrelated crate.
- The binary is still called `chisel`, so `cargo install chisel-rs` installs `chisel`.
- Every manifest carries the crates.io metadata, an `include` list (no tests or fixtures
  ship) and `publish = true`.
- Every dependency on one of our crates has a `version` next to its `path`, which
  `cargo publish` needs.
- No published crate ships a test helper: the files its `include` list packages hold no
  `test_*` source (crs-3cx5).
"""

import re
import tomllib
import unittest

from cargo_manifest import dependency_tables
from workflow_jobs import ROOT, workflow

REPOSITORY = "https://github.com/chisel-rs/chisel-rs"
REQUIRED = (
    "description",
    "repository",
    "homepage",
    "readme",
    "keywords",
    "categories",
    "license",
    "rust-version",
    "include",
)
LIBRARIES = ("core", "tunnel", "client", "server")
# Workspace crates for this tree's tests only: `publish = false`, and named by the crates
# that use them as a path-only dev-dependency, which `cargo package` drops (crs-3cx5).
DEV_ONLY = ("test-keys",)
# Workspace binaries that are built and shipped by their own means, not published to crates.io
# (crs-10g.5: the privileged TUN helper, installed by hand or by a package; crs-6thm: the in-tree
# example of the extension API, a test fixture; crs-jnep.4: the GUI's app core, internal to the
# shells and the control plane, decision 0010 §4).
UNPUBLISHED = ("tun-helper", "ext-example", "app")
RUSSH = ROOT / "vendor" / "russh"


def load(path):
    with open(path, "rb") as f:
        return tomllib.load(f)


WORKSPACE = load(ROOT / "Cargo.toml")["workspace"]


def package(crate_dir):
    """The [package] table, with `field.workspace = true` resolved."""
    pkg = dict(load(crate_dir / "Cargo.toml")["package"])
    for key, value in list(pkg.items()):
        if isinstance(value, dict) and value.get("workspace"):
            pkg[key] = WORKSPACE["package"][key]
    return pkg


def crates():
    """(dir, expected package name, expected license) for every published crate."""
    yield ROOT / "crates" / "cli", "chisel-rs", "MIT"
    for lib in LIBRARIES:
        yield ROOT / "crates" / lib, f"chisel-rs-{lib}", "MIT"
    yield RUSSH, "chisel-rs-russh", "Apache-2.0"




def packaged(crate):
    """The files `cargo package` takes from `crate`: those its `include` globs match (every
    published manifest has one), as paths relative to the crate. Read from the tree, so no
    cargo, registry or network is needed."""
    files = set()
    for pattern in package(crate)["include"]:
        files |= {p.relative_to(crate).as_posix()
                  for p in crate.glob(pattern.lstrip("/")) if p.is_file()}
    return sorted(files)


def dev_only(crate, spec):
    """Whether the path dependency `spec` of `crate` points at a crate that is never published: a
    dev-dependency on one carries no version, so `cargo package` drops it (crs-3cx5)."""
    target = (crate / spec["path"]).resolve()
    return any(target == (ROOT / "crates" / dev).resolve() for dev in DEV_ONLY + UNPUBLISHED)


class CrateManifests(unittest.TestCase):
    def test_every_crate_dir_is_covered(self):
        dirs = sorted(p.name for p in (ROOT / "crates").iterdir() if (p / "Cargo.toml").is_file())
        self.assertEqual(sorted(set(dirs) - set(DEV_ONLY) - set(UNPUBLISHED)), sorted(("cli",) + LIBRARIES))

    def test_dev_only_crates_are_never_published(self):
        for dev in DEV_ONLY + UNPUBLISHED:
            crate = ROOT / "crates" / dev
            if (crate / "Cargo.toml").is_file():
                with self.subTest(crate=dev):
                    self.assertIs(package(crate).get("publish"), False)

    def test_package_names(self):
        for crate, name, _ in crates():
            with self.subTest(crate=crate.name):
                self.assertEqual(package(crate)["name"], name)

    def test_required_metadata_and_publish(self):
        for crate, name, license in crates():
            pkg = package(crate)
            with self.subTest(crate=name):
                for field in REQUIRED:
                    self.assertTrue(pkg.get(field), f"{name} has no `{field}`")
                self.assertEqual(pkg.get("repository"), REPOSITORY)
                self.assertEqual(pkg.get("license"), license)
                self.assertIs(pkg.get("publish"), True, f"{name} must set publish = true")
                self.assertTrue((crate / pkg["readme"]).is_file(), f"{name} readme is missing")
                self.assertLessEqual(len(pkg["keywords"]), 5, "crates.io allows 5 keywords")

    def test_packages_ship_no_tests_or_fixtures(self):
        """Judged on the files the include list selects, not its text, so a broad glob
        (`/**/*.rs`) that would pull in `tests/` is caught too."""
        for crate, name, _ in crates():
            shipped = [f for f in packaged(crate)
                       if re.match(r"(tests|benches|fixtures|examples)/", f)]
            with self.subTest(crate=name):
                self.assertEqual(shipped, [], f"{name} ships tests or fixtures")

    def test_packages_ship_no_test_helpers(self):
        """Test helpers (keys and passwords made at run time, temporary files) are for this
        tree's tests only, never part of a published crate (crs-3cx5)."""
        for crate, name, _ in crates():
            if crate == RUSSH:
                continue  # the fork ships upstream russh's own src/test_agent.rs as is
            helpers = [f for f in packaged(crate)
                       if re.search(r"(^|/)test_[^/]*\.rs$|(^|/)test_[^/]*/", f)]
            with self.subTest(crate=name):
                self.assertEqual(helpers, [], f"{name} ships test helpers")

    def test_libraries_say_they_are_internal(self):
        for lib in LIBRARIES:
            crate = ROOT / "crates" / lib
            with self.subTest(crate=lib):
                self.assertIn("internal", package(crate)["description"].lower())
                docs = (crate / "src" / "lib.rs").read_text()
                self.assertIn("no stable API", docs)

    def test_russh_fork_keeps_its_attribution(self):
        pkg = package(RUSSH)
        self.assertIn("Pierre-Étienne Meunier <pe@pijul.org>", pkg["authors"])
        self.assertTrue((RUSSH / "LICENSE").is_file())
        self.assertIn("LICENSE", [e.lstrip("/") for e in pkg["include"]])
        readme = (RUSSH / pkg["readme"]).read_text()
        for needle in ("patched fork", "0.65.4", "CHISEL_PATCHES.md", "crs-xaa"):
            self.assertIn(needle, readme)


class Binary(unittest.TestCase):
    def test_binary_is_still_called_chisel(self):
        manifest = load(ROOT / "crates" / "cli" / "Cargo.toml")
        self.assertEqual([b["name"] for b in manifest["bin"]], ["chisel"])

    def test_readme_installs_from_crates_io(self):
        self.assertIn("cargo install chisel-rs", (ROOT / "README.md").read_text())

    def test_release_builds_the_renamed_package(self):
        text = workflow("release.yml")
        self.assertRegex(text, r"cargo build [^\n]*-p chisel-rs ")


class Dependencies(unittest.TestCase):
    def test_workspace_path_dependencies_have_versions(self):
        for name, spec in WORKSPACE["dependencies"].items():
            if isinstance(spec, dict) and "path" in spec:
                with self.subTest(dep=name):
                    self.assertIn("version", spec, f"workspace dependency {name} needs a version")
                    self.assertTrue(spec.get("package", "").startswith("chisel-rs-"))

    def test_crate_path_dependencies_have_versions(self):
        for crate, name, _ in crates():
            for table, deps in dependency_tables(load(crate / "Cargo.toml")):
                for dep, spec in deps.items():
                    if isinstance(spec, dict) and "path" in spec:
                        if table.endswith("dev-dependencies") and dev_only(crate, spec):
                            # No version, so `cargo package` drops it.
                            with self.subTest(crate=name, table=table, dep=dep):
                                self.assertNotIn("version", spec)
                            continue
                        with self.subTest(crate=name, table=table, dep=dep):
                            self.assertIn("version", spec)

    def test_versions_match_the_crates_they_point_at(self):
        for name, spec in WORKSPACE["dependencies"].items():
            if isinstance(spec, dict) and "path" in spec:
                with self.subTest(dep=name):
                    target = package(ROOT / spec["path"])
                    self.assertEqual(target["name"], spec.get("package"))
                    self.assertTrue(
                        re.fullmatch(rf"=?{re.escape(target['version'])}", spec.get("version", "")),
                        f"{name}: version {spec.get('version')} != {target['version']}",
                    )


class EmbeddingApi(unittest.TestCase):
    """Decision 0004: `chisel-rs` is the one public crate; the libraries carry no CLI."""

    def test_libraries_do_not_depend_on_clap(self):
        for lib in LIBRARIES:
            with self.subTest(crate=lib):
                for table, deps in dependency_tables(load(ROOT / "crates" / lib / "Cargo.toml")):
                    self.assertNotIn("clap", deps, f"chisel-rs-{lib} [{table}] still uses clap")

    def test_internal_crates_are_pinned_exactly(self):
        # A change in an internal crate must never reach an embedder on one chisel-rs version.
        for lib in LIBRARIES:
            spec = WORKSPACE["dependencies"][f"chisel-{lib}"]
            with self.subTest(dep=lib):
                self.assertTrue(spec["version"].startswith("="), f"{lib}: {spec['version']}")

    def test_facade_features_and_cli_gating(self):
        manifest = load(ROOT / "crates" / "cli" / "Cargo.toml")
        features = manifest.get("features", {})
        self.assertEqual(sorted(features.get("default", [])), ["cli", "client", "server"])
        self.assertEqual(manifest["lib"]["name"], "chisel_rs")
        self.assertEqual([b.get("required-features") for b in manifest["bin"]], [["cli"]])
        deps = manifest["dependencies"]
        for dep in ("clap", "chisel-client", "chisel-server"):
            with self.subTest(dep=dep):
                self.assertIs(deps[dep].get("optional"), True, f"{dep} must be optional")


if __name__ == "__main__":
    unittest.main()
