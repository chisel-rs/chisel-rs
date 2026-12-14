"""Guard: the GUI frontend's CI part in checks.yml (bead crs-jnep.3, decision 0010 section 14).

The frontend under apps/gui has its own JS toolchain. Its jobs run only when a pull request,
merge group or push touches apps/gui, the app core whose listener its node UI suite drives
(crates/app), or this workflow, so other Rust changes never start Node.
They are cheap and path-filtered, so they stay in the merge queue's fast gate (test_ci_tiers.py).
Its gate is not required by a ruleset: the required check names stay as they are
(test_workflow_layout.py), the way the Govulncheck gate works.
"""

import re
import unittest

from workflow_jobs import condition, job, jobs, needs, workflow

GUI_JOBS = ("gui-changes", "gui", "gui-gate")


class GuiWorkflow(unittest.TestCase):
    def setUp(self):
        self.text = workflow("checks.yml")

    def test_the_gui_part_lives_in_checks_yml(self):
        for name in GUI_JOBS:
            self.assertTrue(name in jobs(self.text), f"{name} is missing from checks.yml")

    def test_the_filter_names_the_frontend_and_this_workflow_only(self):
        changes = job(self.text, "gui-changes")
        self.assertIn("ci-gate changes", changes)
        # A merge group is filtered from its base (crs-4ooh.1), so a queue entry that does not
        # touch apps/gui skips the frontend job.
        self.assertIn("BEFORE: ${{ github.event.before || github.event.merge_group.base_sha }}", changes)
        paths = re.search(r"PATHS: '(.+)'", changes).group(1)
        # crates/app too: the node UI's end-to-end suite drives its listener (crs-jnep.5).
        self.assertEqual(paths, '["apps/gui/**", "crates/app/**", ".github/workflows/checks.yml"]')
        self.assertIn("github.event_name != 'schedule'", condition(changes))

    def test_the_frontend_job_waits_for_the_filter_and_runs_every_check(self):
        gui = job(self.text, "gui")
        self.assertEqual(needs(gui), ["gui-changes"])
        self.assertEqual(condition(gui), "needs.gui-changes.outputs.run == 'true'")
        self.assertIn("working-directory: apps/gui", gui)
        self.assertIn("cache-dependency-path: apps/gui/package-lock.json", gui)
        for step in ("npm ci", "npm run lint", "npm run check", "npm test", "npm run build",
                     "npx playwright install --with-deps chromium", "npm run test:e2e",
                     "npm run build:node", "npm run test:e2e:node"):
            self.assertIn(f"run: {step}\n", gui, step)

    def test_the_node_ui_suite_runs_against_a_real_listener(self):
        # The node build, embedded in the ui-harness example and served by chisel_app::ui's
        # Listener (crs-jnep.5, crs-jge6): it needs a Rust toolchain, and runs after both builds.
        gui = job(self.text, "gui")
        self.assertIn("rustup toolchain install stable --profile minimal --no-self-update", gui)
        self.assertLess(gui.index("run: npm run build:node\n"), gui.index("run: npm run test:e2e:node\n"))
        self.assertLess(gui.index("rustup toolchain install"), gui.index("run: npm run test:e2e:node\n"))

    def test_the_chisel_ui_binary_is_tested_with_its_frontend_embedded(self):
        # Without CHISEL_UI_DIST, chisel-ui's tests can only check that it refuses to start; the
        # GUI job has the node build, so it runs them against a running chisel-ui (crs-jnep.5).
        gui = job(self.text, "gui")
        self.assertIn("cargo test --locked -p chisel-rs-app --features ui --test chisel_ui", gui)
        self.assertIn("CHISEL_UI_DIST: ${{ github.workspace }}/apps/gui/dist-node", gui)
        self.assertLess(gui.index("run: npm run build:node\n"), gui.index("--test chisel_ui"))

    def test_the_gate_always_runs_and_is_not_required(self):
        gate = job(self.text, "gui-gate")
        self.assertEqual(sorted(needs(gate)), ["gui", "gui-changes"])
        self.assertEqual(condition(gate), "always()")
        self.assertIn("    name: GUI gate\n", gate)
        self.assertIn("ci-gate verdict", gate)
        self.assertNotIn("gui-gate", needs(job(self.text, "required")))


if __name__ == "__main__":
    unittest.main()
