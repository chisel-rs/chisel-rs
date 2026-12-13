"""Guard: the control plane is its own Cargo workspace, built and checked by CI on its own
(decision 0023 §2.2, bead crs-jnep.14).

- the root workspace excludes `apps/`, and nothing the control plane pulls in (its database
  driver, HTTP framework, sign-in code) reaches the root `Cargo.lock`;
- `apps/control-plane` has its own `[workspace]`, lock file and cargo-deny configuration, and is
  never published;
- `rust.yml` builds and tests it in its own job, behind its own path filter and gate, and the
  workflow's one required check waits for that gate; a push to dev is filtered the same way;
- the nightly run tests it whatever changed; the daily `cargo deny` checks its workspace too.
"""

import json
import tomllib
import unittest

from workflow_jobs import ROOT, WORKFLOWS, filter_env, gate_problems, job, jobs, needs

APP = ROOT / "apps" / "control-plane"
RUST = WORKFLOWS / "rust.yml"
OWN_CRATES = ("axum", "rusqlite", "libsqlite3-sys")


def lock_names(path):
    return {p["name"] for p in tomllib.loads(path.read_text())["package"]}


class Workspace(unittest.TestCase):
    def test_the_root_workspace_excludes_apps(self):
        workspace = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]
        self.assertIn("apps", workspace["exclude"])
        self.assertTrue(all(not m.startswith("apps") for m in workspace["members"]))

    def test_it_is_a_workspace_of_its_own_and_never_published(self):
        manifest = tomllib.loads((APP / "Cargo.toml").read_text())
        self.assertIn("workspace", manifest)
        self.assertIs(manifest["package"]["publish"], False)
        self.assertTrue((APP / "Cargo.lock").is_file())

    def test_its_dependencies_stay_out_of_the_root_lock(self):
        root = lock_names(ROOT / "Cargo.lock")
        mine = lock_names(APP / "Cargo.lock")
        for name in OWN_CRATES:
            with self.subTest(crate=name):
                self.assertIn(name, mine)
                self.assertNotIn(name, root)

    def test_its_deny_config_is_as_strict_as_the_roots(self):
        root = tomllib.loads((ROOT / "deny.toml").read_text())
        mine = tomllib.loads((APP / "deny.toml").read_text())
        self.assertEqual(mine["sources"], root["sources"])
        self.assertTrue(set(mine["licenses"]["allow"]) <= set(root["licenses"]["allow"]))
        self.assertEqual(mine["advisories"].get("ignore", []), [])


class Ci(unittest.TestCase):
    def setUp(self):
        self.text = RUST.read_text()

    def test_its_own_filter_job_and_gate(self):
        filt = job(self.text, "control-plane-changes")
        # It builds crates/app (the control API's types, crs-jnep.31) and tests against its
        # fixture, so a change to either runs it too.
        self.assertEqual(json.loads(filter_env(filt)["PATHS"]),
                         ["apps/control-plane/**", "crates/app/**", "fixtures/control_api.json",
                          ".github/workflows/rust.yml"])
        self.assertIn("BEFORE: ${{ github.event.before || github.event.merge_group.base_sha }}", filt,
                      "a push and a merge group are filtered too")
        body = job(self.text, "control-plane")
        self.assertEqual(needs(body), ["control-plane-changes"])
        for command in ("cargo fmt --check", "cargo clippy --all-targets -- -D warnings", "cargo test"):
            self.assertIn(command, body)
        self.assertIn("working-directory: apps/control-plane", body)
        self.assertEqual(gate_problems(self.text, ["control-plane-changes", "control-plane"],
                                       "control-plane-gate"), [])

    def test_the_required_check_waits_for_it(self):
        self.assertIn("control-plane-gate", needs(job(self.text, "required")))

    def test_nightly_tests_it(self):
        nightly = (WORKFLOWS / "nightly.yml").read_text()
        self.assertIn("control-plane", jobs(nightly))
        body = job(nightly, "control-plane")
        self.assertIn("working-directory: apps/control-plane", body)
        self.assertIn("cargo test", body)

    def test_cargo_deny_checks_it(self):
        checks = (WORKFLOWS / "checks.yml").read_text()
        self.assertIn("cargo deny --manifest-path apps/control-plane/Cargo.toml check", job(checks, "deny"))
        paths = json.loads(filter_env(job(checks, "deny-changes"))["PATHS"])
        self.assertIn("apps/control-plane/deny.toml", paths)


if __name__ == "__main__":
    unittest.main()
