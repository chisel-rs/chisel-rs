"""Black-box tests for scripts/readme-perf.

Each test builds a throwaway tree (docs/bench/latest.json, README.md, docs/perf.md) and runs the
script over it with --root. --import is driven through a fake `gh` on PATH.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "readme-perf"
START = "<!-- PERF:START -->"
END = "<!-- PERF:END -->"
RUN = "46804292139"
VPN_RUN = "48846666983"
VPN_START = "<!-- VPN:START -->"
VPN_END = "<!-- VPN:END -->"
VPN_CONTENDERS = ("chisel-rs ws", "chisel-rs vpn-socks", "chisel-rs vpn-socks +require-pq",
                  "chisel-rs vpn-tun", "go chisel ws", "go chisel socks", "wireguard (kernel)",
                  "chisel-rs vpn-l3", "chisel-rs socks", "chisel-rs quic ws", "chisel-rs quic socks",
                  "chisel-rs reverse ws", "chisel-rs reverse socks", "chisel-rs wss", "chisel-rs vpn-offer")
VPN_UDP_CONTENDERS = ("chisel-rs udp", "chisel-rs quic udp", "chisel-rs vpn-tun udp", "chisel-rs vpn-l3 udp",
                      "go chisel udp", "wireguard (kernel) udp")


def summary(median, p95=None, lo=None, hi=None):
    return {"n": 7, "median": median, "p95": p95 or median, "min": lo or median, "max": hi or median}


def bench():
    """A two-metric Bench report shaped like conformance/cmd/bench's bench.json."""
    return {
        "meta": {"time": "2026-12-02T03:42:04Z", "iterations": 7, "quick": False},
        "metrics": [
            {
                "name": "connect_ms",
                "unit": "ms",
                "higher_better": False,
                "combos": {
                    "go-go": summary(4.949, 5.205),
                    "rust-go": summary(2.752, 2.7954563),
                    "go-rust": summary(5.466, 5.578, 5.311, 5.607),
                    "rust-rust": summary(2.664, 2.724),
                },
            },
            {
                "name": "throughput_1MB_MBps",
                "unit": "MB/s",
                "higher_better": True,
                "combos": {
                    "go-go": summary(332.0, 346.0),
                    "rust-go": summary(676.0, 821.0),
                    "go-rust": summary(328.0, 342.0, 292.0, 345.0),
                    "rust-rust": summary(613.0, 697.0),
                },
            },
        ],
    }


def latest(**run):
    data = bench()
    data["run"] = {"id": RUN, "sha": "fd344590f71799e1a4744683905564c5f1ccc0de", "event": "workflow_dispatch",
                   "branch": "main", "date": "2026-12-02", **run}
    return data


def vpn_table(base):
    """A vpn_bench.py results table: contender i measures latency base+i, download base+100+i,
    upload base+200+i, so every cell names its row and column."""
    head = ("| Contender | connect ms | latency median ms | latency p95 ms | jitter ms "
            "| download Mbit/s | upload Mbit/s | host CPU s | tunnel RSS MB |")
    rows = [head, "|---|" + "---:|" * 8, "| **Better** |" + " x |" * 8]
    for i, name in enumerate(VPN_CONTENDERS):
        v = base + i
        rows.append(f"| {name} | 1.0 | {v}.5 | 9.9 | 0.0 | {v + 100}.0 | {v + 200}.0 | 1.0 | 2.0 |")
    return "\n".join(rows)


def vpn_udp_table(base):
    """vpn_bench.py's UDP table: contender i delivers base+i down at loss i.5 %, base+100+i up
    at loss i.25 %."""
    head = ("| UDP contender | download Mbit/s | download loss % | upload Mbit/s | upload loss % "
            "| jitter ms | host CPU s | tunnel RSS MB |")
    rows = ["UDP, iperf3 at 100 Mbit/s offered each way:", "", head, "|---|" + "---:|" * 7,
            "| **Better** |" + " x |" * 7]
    for i, name in enumerate(VPN_UDP_CONTENDERS):
        rows.append(f"| {name} | {base + i}.0 | {i}.5 | {base + 100 + i}.0 | {i}.25 | 0.1 | 1.0 | 2.0 |")
    return "\n".join(rows)


def vpn_results(udp=True):
    """vpn-bench.md as vpn_bench.py renders it: a section per profile, its UDP table after the
    TCP one, then the post-quantum table, whose rows must not be read as contenders."""
    pq = "Post-quantum against classical:\n\n| Mode | classical kex |\n|---|---|\n| vpn-tun | x |"
    profiles = [("lan", 1000), ("wan (delay 20ms rate 100mbit each way)", 2000),
                ("lossy (delay 20ms loss 1% rate 100mbit each way)", 3000)]
    out = []
    for heading, base in profiles:
        out += [f"### {heading}", vpn_table(base)]
        if udp:
            out.append(vpn_udp_table(base + 500))
        out.append(pq)
    return "\n\n".join(out)


def vpn_doc(udp=True):
    note = (f"Run [{VPN_RUN}](https://github.com/chisel-rs/chisel-rs/actions/runs/{VPN_RUN}) of the Nightly "
            "workflow, 2026-12-11, from `dev`, measuring commit `66259cff21b1`, on a GitHub-hosted runner.")
    return f"# vpn\n\n<!-- VPNBENCH:START -->\n{note}\n\n{vpn_results(udp)}\n<!-- VPNBENCH:END -->\ntail\n"


def tree(root, data=None):
    (root / "docs" / "bench").mkdir(parents=True)
    (root / "docs" / "bench" / "latest.json").write_text(json.dumps(data or latest()))
    (root / "docs" / "bench" / "vpn-compare.md").write_text(vpn_doc())
    (root / "README.md").write_text(f"# t\n\n### Performance\n\n{START}\nold\n{END}\n\n"
                                    f"{VPN_START}\nstale\n{VPN_END}\n\n## Install\n")
    (root / "docs" / "perf.md").write_text(f"# Perf\n\n## Results\n\n{START}\nold\n{END}\n\ntail\n")


def run(root, *args, env=None):
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(root), *args],
        capture_output=True,
        text=True,
        env=env,
    )


class ReadmePerf(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def read(self, name):
        return (self.root / name).read_text()

    def test_readme_table_has_all_four_combos_better_column_and_both_ratios(self):
        tree(self.root)
        self.assertEqual(run(self.root, "--write").returncode, 0)
        text = self.read("README.md")
        self.assertIn("| Metric | Better | go-go | rust-go | go-rust | rust-rust | rust-rust / go-go | go-rust / go-go |", text)
        self.assertIn("| Connect time (ms) | ↓ lower | 4.95 | 2.75 | 5.47 | 2.66 | 0.54x | 1.10x |", text)
        self.assertIn("| Throughput, 1 MB (MB/s) | ↑ higher | 332 | 676 | 328 | 613 | 1.85x | 0.99x |", text)
        self.assertNotIn("old", text)
        self.assertTrue(text.startswith("# t\n"))
        self.assertTrue(text.endswith("## Install\n"))

    def test_readme_keeps_run_link_caveat_perf_link_and_reading_notes(self):
        tree(self.root)
        run(self.root, "--write")
        text = self.read("README.md")
        self.assertIn(f"[run {RUN}](https://github.com/chisel-rs/chisel-rs/actions/runs/{RUN})", text)
        self.assertIn("`fd34459`", text)
        self.assertIn("**Indicative only**", text)
        self.assertIn("shared hosted runner", text)
        self.assertIn("[docs/perf.md](docs/perf.md)", text)
        self.assertIn("written client-server", text)
        # The headline sentence is derived from the data: throughput ratios of each pairing.
        self.assertIn("rust-rust moves 1.85x go-go's throughput", text)
        self.assertIn("go-rust reaches 0.99x", text)

    def test_perf_page_has_median_p95_cells_and_the_go_rust_range(self):
        tree(self.root)
        run(self.root, "--write")
        text = self.read("docs/perf.md")
        self.assertIn(f"[Run {RUN}](https://github.com/chisel-rs/chisel-rs/actions/runs/{RUN})", text)
        self.assertIn("| connect_ms | ms | ↓ lower | 4.95 (5.21) | 2.75 (2.80) | 5.47 (5.58) | 2.66 (2.72) | 0.54x | 1.10x |", text)
        self.assertIn("| throughput_1MB_MBps | 0.99 (0.88-1.04) |", text)
        self.assertTrue(text.endswith("tail\n"))

    def test_check_passes_when_fresh_and_fails_when_stale(self):
        tree(self.root)
        self.assertEqual(run(self.root, "--check").returncode, 1)
        run(self.root, "--write")
        self.assertEqual(run(self.root, "--check").returncode, 0)
        (self.root / "docs" / "bench" / "latest.json").write_text(json.dumps(latest(id="1")))
        stale = run(self.root, "--check")
        self.assertEqual(stale.returncode, 1)
        self.assertIn("readme-perf --write", stale.stderr)

    def test_check_catches_a_stale_perf_page_alone(self):
        tree(self.root)
        run(self.root, "--write")
        perf = self.root / "docs" / "perf.md"
        perf.write_text(perf.read_text().replace("0.54x", "0.55x"))
        self.assertEqual(run(self.root, "--check").returncode, 1)

    def test_missing_markers_is_an_error(self):
        tree(self.root)
        (self.root / "docs" / "perf.md").write_text("# no markers\n")
        self.assertEqual(run(self.root, "--write").returncode, 2)

    def test_import_records_the_bench_report_with_its_run(self):
        tree(self.root)
        bindir = self.root / "bin"
        bindir.mkdir()
        report = self.root / "bench.json"
        report.write_text(json.dumps(bench()))
        # A fake gh: `run view` prints the run's metadata, `run download` drops bench.json in -D.
        gh = bindir / "gh"
        gh.write_text(
            "#!/bin/sh\n"
            'case "$2" in\n'
            "  view) echo '{\"headSha\":\"abc1234def\",\"event\":\"schedule\",\"headBranch\":\"main\","
            "\"createdAt\":\"2026-12-03T03:17:00Z\"}' ;;\n"
            f'  download) while [ "$1" != -D ]; do shift; done; cp {report} "$2/bench.json" ;;\n'
            "esac\n"
        )
        gh.chmod(0o755)
        env = {**os.environ, "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}"}
        result = run(self.root, "--import", "999", env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(self.read("docs/bench/latest.json"))
        self.assertEqual(data["run"], {"id": "999", "sha": "abc1234def", "event": "schedule",
                                       "branch": "main", "date": "2026-12-03"})
        self.assertEqual(data["metrics"], bench()["metrics"])

    def vpn_block(self):
        return self.read("README.md").split(VPN_START)[1].split(VPN_END)[0]

    def test_vpn_block_compares_its_contenders_on_lan_and_wan(self):
        tree(self.root)
        self.assertEqual(run(self.root, "--write").returncode, 0)
        block = self.vpn_block()
        self.assertIn("| Profile | Contender | download Mbit/s | upload Mbit/s | latency median ms |", block)
        tcp = block.split("| UDP contender |")[0]
        rows = [line for line in tcp.splitlines() if line.startswith(("| lan", "| wan", "| lossy"))]
        expected = []
        for profile, base in (("lan", 1000), ("wan", 2000)):
            for name, i in (
                ("chisel-rs `vpn-tun`", 3), ("chisel-rs `vpn-l3`", 7), ("chisel-rs `vpn-socks`", 1),
                ("chisel-rs `vpn-offer` (reverse VPN)", 14), ("chisel-rs `ws`", 0), ("chisel-rs `socks`", 8),
                ("chisel-rs `quic ws`", 9), ("chisel-rs `quic socks`", 10), ("chisel-rs `reverse ws`", 11),
                ("chisel-rs `reverse socks`", 12), ("chisel-rs `wss`", 13), ("WireGuard (kernel)", 6),
                ("Go chisel (`ws`)", 4), ("Go chisel (`socks`)", 5),
            ):
                v = base + i
                expected.append(f"| {profile} | {name} | {v + 100}.0 | {v + 200}.0 | {v}.5 |")
        self.assertEqual(rows, expected)

    def test_vpn_block_compares_udp_links_with_their_loss(self):
        tree(self.root)
        self.assertEqual(run(self.root, "--write").returncode, 0)
        udp = self.vpn_block().split("| Profile | UDP contender |")[1]
        self.assertIn(" download Mbit/s | download loss % | upload Mbit/s | upload loss % |", udp)
        rows = [line for line in udp.splitlines() if line.startswith(("| lan", "| wan", "| lossy"))]
        expected = []
        for profile, base in (("lan", 1500), ("wan", 2500)):
            for name, i in (
                ("chisel-rs `udp`", 0), ("chisel-rs `quic udp`", 1), ("chisel-rs `vpn-tun`", 2),
                ("chisel-rs `vpn-l3`", 3), ("WireGuard (kernel)", 5), ("Go chisel (`udp`)", 4),
            ):
                expected.append(
                    f"| {profile} | {name} | {base + i}.0 | {i}.5 | {base + 100 + i}.0 | {i}.25 |"
                )
        self.assertEqual(rows, expected)
        self.assertIn("offered load", self.vpn_block())

    def test_a_vpn_doc_without_udp_tables_shows_the_udp_rows_as_dashes(self):
        tree(self.root)
        (self.root / "docs" / "bench" / "vpn-compare.md").write_text(vpn_doc(udp=False))
        self.assertEqual(run(self.root, "--write").returncode, 0)
        self.assertIn("| lan | chisel-rs `udp` | - | - | - | - |", self.vpn_block())

    def test_vpn_block_says_what_the_l3_row_is(self):
        tree(self.root)
        run(self.root, "--write")
        self.assertIn("`vpn-l3` is its L3 packet mode", self.vpn_block())

    def test_vpn_block_names_the_run_links_the_full_table_and_warns_of_noise(self):
        tree(self.root)
        run(self.root, "--write")
        block = self.vpn_block()
        self.assertIn(f"[run {VPN_RUN}](https://github.com/chisel-rs/chisel-rs/actions/runs/{VPN_RUN})", block)
        self.assertIn("2026-12-11", block)
        self.assertIn("`66259cf`", block)
        self.assertIn("[docs/bench/vpn-compare.md](docs/bench/vpn-compare.md)", block)
        self.assertIn("shared hosted runner is noisy", block)

    def test_check_catches_a_stale_vpn_block_alone(self):
        tree(self.root)
        run(self.root, "--write")
        doc = self.root / "docs" / "bench" / "vpn-compare.md"
        doc.write_text(doc.read_text().replace("1103.0", "1104.0"))
        stale = run(self.root, "--check")
        self.assertEqual(stale.returncode, 1)
        self.assertIn("README.md", stale.stderr)

    def test_a_vpn_doc_without_a_wan_table_is_an_error(self):
        tree(self.root)
        doc = self.root / "docs" / "bench" / "vpn-compare.md"
        doc.write_text(doc.read_text().replace("### wan", "### wam"))
        result = run(self.root, "--write")
        self.assertEqual(result.returncode, 2)
        self.assertIn("wan", result.stderr)

    def test_a_contender_that_did_not_run_is_a_dash(self):
        tree(self.root)
        doc = self.root / "docs" / "bench" / "vpn-compare.md"
        doc.write_text(doc.read_text().replace("| wireguard (kernel) |", "| wireguard (userspace) |"))
        self.assertEqual(run(self.root, "--write").returncode, 0)
        self.assertIn("| lan | WireGuard (kernel) | - | - | - |", self.vpn_block())


if __name__ == "__main__":
    unittest.main()
