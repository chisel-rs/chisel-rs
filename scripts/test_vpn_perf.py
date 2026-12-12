"""Tests for scripts/vpn_perf.py and the workflow jobs around it (crs-2yzn): the regression gate
of the Nightly Bench-VPN, the before/after table of a `perf`-labelled pull request and the one
comment it keeps."""

import json
import tempfile
import unittest
from pathlib import Path

import vpn_perf as perf
from workflow_jobs import job, top, workflow

HEAD = "| Contender | connect ms | download Mbit/s | upload Mbit/s |\n|---|---:|---:|---:|\n"
BETTER = "| **Better** | ↓ lower | ↑ higher | ↑ higher |\n"


def table(profile, rows):
    lines = "".join(
        f"| {name} | 1.0 | {down} | {up} |\n" if up is not None else f"| {name} | failed: {down} |\n"
        for name, (down, up) in rows.items()
    )
    return f"### {profile}\n\n{HEAD}{BETTER}{lines}\n"


def pq_table():
    return "Post-quantum against classical:\n\n| Mode | classical kex |\n|---|---|\n| ws | x |\n"


def ok(down, up):
    return {"down_mbit": down, "up_mbit": up, "connect_ms": 1.0, "latency": {"median": 0.1}}


class History(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def write(self, name, *tables):
        (self.dir / name).write_text("# Benchmark run\n\n" + "".join(tables) + pq_table())

    def test_each_row_is_compared_with_the_last_run_that_recorded_it(self):
        self.write("2026-01-01-9.md", table("lan", {"chisel-rs ws": (100.0, 200.0), "chisel-rs socks": (5.0, 6.0)}))
        self.write("2026-01-02-10.md", table("lan", {"chisel-rs ws": (300.0, 400.0)}))
        got = perf.recorded(self.dir)
        self.assertEqual(got[("lan", "chisel-rs ws")], {"download": 300.0, "upload": 400.0})
        self.assertEqual(got[("lan", "chisel-rs socks")], {"download": 5.0, "upload": 6.0})

    def test_runs_of_one_day_are_ordered_by_run_number_not_as_text(self):
        self.write("2026-01-01-10.md", table("lan", {"chisel-rs ws": (2.0, 2.0)}))
        self.write("2026-01-01-9.md", table("lan", {"chisel-rs ws": (1.0, 1.0)}))
        self.assertEqual(perf.recorded(self.dir)[("lan", "chisel-rs ws")]["download"], 2.0)

    def test_a_failed_row_and_the_pq_table_record_nothing(self):
        self.write("2026-01-01-1.md", table("lan", {"chisel-rs ws": ("no sshd", None)}))
        self.assertEqual(perf.recorded(self.dir), {})

    def test_the_committed_history_is_read(self):
        got = perf.recorded(Path(__file__).resolve().parent.parent / "docs" / "bench" / "history")
        self.assertIn(("lan", "chisel-rs vpn-tun"), got)
        self.assertIn(("wan", "chisel-rs ws"), got)


class Gate(unittest.TestCase):
    BASE = {("lan", "chisel-rs ws"): {"download": 1000.0, "upload": 1000.0},
            ("lan", "go chisel ws"): {"download": 1000.0, "upload": 1000.0},
            ("lossy", "chisel-rs ws"): {"download": 1000.0, "upload": 1000.0}}

    def gate(self, results, recorded=None):
        return perf.gate(results, self.BASE if recorded is None else recorded)

    def test_a_row_more_than_15_percent_below_fails_and_is_named(self):
        code, out = self.gate({"lan": {"chisel-rs ws": ok(1000.0, 849.0)}})
        self.assertEqual(code, 1)
        self.assertIn("lan / chisel-rs ws: upload 849.0 Mbit/s, was 1000.0 (-15.1%)", out)

    def test_exactly_15_percent_below_and_any_gain_pass(self):
        code, _ = self.gate({"lan": {"chisel-rs ws": ok(850.0, 5000.0)}})
        self.assertEqual(code, 0)

    def test_a_row_that_recorded_numbers_and_now_fails_is_a_regression(self):
        code, out = self.gate({"lan": {"chisel-rs ws": {"error": "no tunnel"}}})
        self.assertEqual(code, 1)
        self.assertIn("lan / chisel-rs ws: failed: no tunnel", out)

    def test_only_chisel_rs_rows_on_the_lan_and_wan_profiles_are_gated(self):
        code, _ = self.gate({"lan": {"chisel-rs ws": ok(1000.0, 1000.0), "go chisel ws": ok(1.0, 1.0)},
                             "lossy": {"chisel-rs ws": ok(1.0, 1.0)}})
        self.assertEqual(code, 0)

    def test_a_run_of_ungated_profiles_alone_passes(self):
        code, _ = self.gate({"lossy": {"chisel-rs ws": ok(1.0, 1.0)}})
        self.assertEqual(code, 0)

    def test_a_gated_profile_with_nothing_to_compare_is_an_error_not_a_pass(self):
        code, out = self.gate({"lan": {"chisel-rs brand new": ok(1.0, 1.0)}})
        self.assertEqual(code, 2)
        self.assertIn("nothing", out)


class Compare(unittest.TestCase):
    def test_the_table_gives_before_after_and_the_change_per_row(self):
        body = perf.compare(
            {"lan": {"chisel-rs ws": ok(1000.0, 200.0)}},
            {"lan": {"chisel-rs ws": ok(1100.0, 150.0)}},
            "a" * 40, "b" * 40, "https://example/run",
        )
        self.assertTrue(body.startswith(perf.MARKER))
        self.assertIn("| lan / chisel-rs ws | 1000.0 | 1100.0 | +10.0% | 200.0 | 150.0 | -25.0% |", body)
        self.assertIn("aaaaaaaaaaaa", body)
        self.assertIn("bbbbbbbbbbbb", body)
        self.assertIn("https://example/run", body)

    def test_a_row_that_failed_or_is_missing_on_one_side_says_so(self):
        body = perf.compare(
            {"lan": {"chisel-rs ws": {"error": "boom | pipe"}}},
            {"lan": {"chisel-rs ws": ok(1.0, 1.0), "chisel-rs new": ok(2.0, 2.0)}},
            "a" * 40, "b" * 40, "u",
        )
        self.assertIn("| lan / chisel-rs ws | failed | 1.0 | n/a | failed | 1.0 | n/a |", body)
        self.assertIn("| lan / chisel-rs new | n/a | 2.0 | n/a | n/a | 2.0 | n/a |", body)


class Comment(unittest.TestCase):
    def post(self, comments):
        calls = []

        def gh(*args):
            calls.append(args)
            return json.dumps(comments) if "--paginate" in args else "{}"

        with tempfile.NamedTemporaryFile("w", suffix=".md") as body:
            body.write(perf.MARKER + "\nx\n")
            body.flush()
            perf.upsert_comment("o/r", 7, body.name, gh)
        return calls[-1], body.name

    def test_the_first_run_posts_a_comment(self):
        last, body = self.post([[{"id": 1, "body": "hello", "user": {"login": "someone"}}]])
        self.assertIn("repos/o/r/issues/7/comments", last)
        self.assertIn(f"body=@{body}", last)
        self.assertNotIn("PATCH", last)

    def test_a_rerun_updates_the_bots_comment_instead(self):
        bot = {"id": 42, "body": perf.MARKER + " old", "user": {"login": "github-actions[bot]"}}
        last, _ = self.post([[{"id": 1, "body": "x", "user": {"login": "a"}}], [bot]])
        self.assertIn("repos/o/r/issues/comments/42", last)
        self.assertIn("PATCH", last)

    def test_someone_elses_comment_with_the_marker_is_left_alone(self):
        theirs = {"id": 42, "body": perf.MARKER, "user": {"login": "someone"}}
        last, _ = self.post([[theirs]])
        self.assertNotIn("PATCH", last)


class PerfLabelWorkflow(unittest.TestCase):
    TEXT = workflow("bench.yml")
    RUN = job(TEXT, "perf") or ""
    COMMENT = job(TEXT, "perf-comment") or ""

    def test_labelling_and_pushing_a_pull_request_start_it_but_never_as_the_target(self):
        head = top(self.TEXT)
        self.assertIn("\n  pull_request:\n    types: [labeled, opened, reopened, synchronize]", head)
        self.assertNotIn("pull_request_target", self.TEXT)

    def test_it_runs_only_for_the_perf_label_and_never_for_a_fork(self):
        for text in (self.RUN, self.COMMENT):
            self.assertIn("contains(github.event.pull_request.labels.*.name, 'perf')", text)
            self.assertIn("github.event.pull_request.head.repo.full_name == github.repository", text)

    def test_the_other_bench_jobs_do_not_run_on_a_pull_request(self):
        self.assertIn("if: github.event_name != 'pull_request'", job(self.TEXT, "bench"))

    def test_it_measures_dev_and_the_head_on_the_lan_only(self):
        self.assertIn("ref: ${{ github.event.pull_request.base.sha }}", self.RUN)
        self.assertIn("ref: ${{ github.event.pull_request.head.sha }}", self.RUN)
        self.assertIn("--profiles lan", self.RUN)

    def test_only_the_job_that_comments_may_write_and_it_builds_nothing(self):
        self.assertNotIn("write", self.RUN)
        self.assertRegex(self.COMMENT, r"permissions:\n      contents: read\n      pull-requests: write\n")
        self.assertEqual(self.TEXT.count("pull-requests: write"), 1)
        self.assertNotIn("cargo", self.COMMENT)
        self.assertIn("vpn_perf.py compare", self.COMMENT)
        self.assertIn("vpn_perf.py comment", self.COMMENT)


class NightlyWorkflow(unittest.TestCase):
    TEXT = job(workflow("nightly.yml"), "vpn-bench")

    def test_the_gate_runs_on_this_refs_own_numbers_after_they_are_uploaded(self):
        gate = self.TEXT.index("vpn_perf.py gate")
        self.assertIn("--history docs/bench/history", self.TEXT)
        self.assertGreater(gate, self.TEXT.index("name: vpn-bench-results"))
        self.assertIn("!inputs.build_ref", self.TEXT)
        self.assertIn("set -o pipefail", self.TEXT)

    def test_both_vpn_bench_workflows_upload_flamegraphs_without_failing_on_them(self):
        for text in (self.TEXT, job(workflow("bench.yml"), "perf") or ""):
            self.assertIn("--flame flame", text)
            self.assertIn("name: vpn-flamegraphs", text)
            self.assertIn("cargo install inferno --version", text)
            self.assertIn("continue-on-error: true", text)
            self.assertIn("flame/README.md", text)


if __name__ == "__main__":
    unittest.main()
