"""Guard: no workflow runs on every branch push (crs-gfxk).

A push to a pull request's branch already runs CI through `pull_request`, and a merge-queue group
through `merge_group`. A push trigger that also matches those branches runs it all a second time:
on 2026-12-12 that left about 70 runs waiting and the merge queue barely moved. So a workflow that
runs on a branch push names the long-lived branches only; `schedule`, `workflow_dispatch` and
tag pushes are not affected.
"""

import re
import unittest

from workflow_jobs import all_workflows, top, workflow

# The branches a workflow may run on a push to: never a pattern, so never a topic branch and
# never the merge queue's own `gh-readonly-queue/**` branches. `master` is upstream's old name,
# kept by rust.yml and conformance.yml.
LONG_LIVED = {"main", "dev", "master"}

# `on:`'s `push:` key and everything indented under it (comments included).
PUSH = re.compile(r"(?m)^  push:[ \t]*\n((?:(?:    .*|[ \t]*#.*|[ \t]*)\n)*)")


def push_branches(text):
    """The branch patterns a workflow's push trigger matches: None without a push trigger, []
    for tags only, and ["**"] for one with no filter (or one that only excludes)."""
    head = top(text) + "\n"
    assert re.search(r"(?m)^on:[ \t]*$", head), "`on:` must be written as a block"
    m = PUSH.search(head)
    if not m:
        return None
    block = m.group(1)
    inline = re.search(r"(?m)^    branches: \[(.*)\]", block)
    if inline:
        return [b.strip().strip("\"'") for b in inline.group(1).split(",")]
    listed = re.search(r"(?m)^    branches:[ \t]*\n((?:      - .+\n)+)", block)
    if listed:
        return [b.strip().strip("\"'") for b in re.findall(r"- (.+)", listed.group(1))]
    return [] if re.search(r"(?m)^    tags:", block) else ["**"]


class PushTriggers(unittest.TestCase):
    def test_a_push_runs_a_workflow_on_the_long_lived_branches_only(self):
        for path in all_workflows():
            with self.subTest(workflow=path.name):
                branches = push_branches(path.read_text()) or []
                self.assertLessEqual(set(branches), LONG_LIVED, "topic or merge-queue pushes")

    def test_checks_still_runs_on_dev_main_pull_requests_and_the_merge_queue(self):
        text = workflow("checks.yml")
        self.assertLessEqual({"main", "dev"}, set(push_branches(text)))
        self.assertRegex(top(text), r"(?m)^  pull_request:$")
        self.assertRegex(top(text), r"(?m)^  merge_group:$")


class PushBranches(unittest.TestCase):
    """The reader above, over the ways a push trigger can be written."""

    def on(self, push):
        return push_branches(f"on:\n  pull_request:\n{push}\njobs:\n  a: {{}}\n")

    def test_it_reads_each_form(self):
        self.assertIsNone(self.on(""))
        self.assertEqual(self.on('  push:\n    branches: ["**"]'), ["**"])
        self.assertEqual(self.on("  push:\n    # why\n    branches: [main, dev]"), ["main", "dev"])
        self.assertEqual(self.on("  push:\n    branches:\n      - 'gh-readonly-queue/**'"),
                         ["gh-readonly-queue/**"])
        self.assertEqual(self.on('  push:\n    tags: ["v*"]'), [])

    def test_no_branch_filter_means_every_branch(self):
        self.assertEqual(self.on("  push:"), ["**"])
        self.assertEqual(self.on("  push:\n    paths: [a]"), ["**"])
        self.assertEqual(self.on("  push:\n    branches-ignore: [gh-readonly-queue/**]"), ["**"])


if __name__ == "__main__":
    unittest.main()
