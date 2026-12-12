#!/usr/bin/env python3
"""Watch the VPN benchmark's numbers for regressions (crs-2yzn).

usage: vpn_perf.py baseline --history docs/bench/history
       vpn_perf.py gate --json vpn-bench.json
       vpn_perf.py compare --before dev.json --after head.json --base SHA --head SHA --run-url URL
       vpn_perf.py comment --repo OWNER/NAME --pr N --body comment.md

baseline print the commit the last recorded run measured, for the job to build beside its own.
gate     the Nightly Bench-VPN: exit 1, naming them, when a chisel-rs row of the lan or wan
         profile is more than 15% below that baseline's row, measured by the same run
         (download or upload), or fails where the baseline works; exit 2 when there was nothing
         to compare. A slower runner slows both, so only the code moves the ratio. A row that
         looks slower is measured twice (vpn_bench.py), and fails if both say so. The lossy
         profile is not gated: identical builds differ there by several times.
compare  a `perf`-labelled pull request: the before/after table, as the comment's body.
comment  post that body, or update the one this script posted before (needs `gh`).
"""

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

THRESHOLD = 0.15
GATED_PROFILES = ("lan", "wan")
GATED_ROWS = "chisel-rs "
# The throughputs: the table's column, the results' key.
METRICS = {"download": ("download Mbit/s", "down_mbit"), "upload": ("upload Mbit/s", "up_mbit")}
MARKER = "<!-- vpn-perf -->"
BOT = "github-actions[bot]"


# ---- the baseline ------------------------------------------------------------------------


def run_order(path):
    """History files are named <date>-<run id>.md: by date, then by the number."""
    date, run = re.match(r"(\d{4}-\d\d-\d\d)-(\d+)", path.name).groups()
    return date, int(run)


def baseline_commit(history):
    """The commit the last recorded run measured, or None."""
    for path in sorted(Path(history).glob("*.md"), key=run_order, reverse=True):
        if found := re.search(r"measuring commit `([0-9a-f]+)`", path.read_text()):
            return found.group(1)
    return None


# ---- the gate ----------------------------------------------------------------------------


def gated(profile, name):
    """Whether this row is measured against the baseline. Not +classical: that needs a second
    build of the baseline, and its bulk data takes the same path as the other rows'."""
    return profile in GATED_PROFILES and name.startswith(GATED_ROWS) and not name.endswith("+classical")


def shortfalls(pairs):
    """What the head is slower at in every pair measured: [] when it keeps up, None when the
    baseline never ran."""
    usable = [p for p in pairs if "error" not in p["base"]]
    if not usable:
        return None
    worked = [p for p in usable if "error" not in p["head"]]
    if not worked:
        return [f"failed: {usable[-1]['head']['error']}"]
    out = []
    for metric, (_, key) in METRICS.items():
        ratios = [(p["head"][key] / p["base"][key], p) for p in worked if p["base"][key] > 0]
        if not ratios:
            continue
        ratio, best = max(ratios, key=lambda r: r[0])
        if ratio < 1 - THRESHOLD:
            out.append(f"{metric} {best['head'][key]:.1f} Mbit/s, "
                       f"baseline {best['base'][key]:.1f} ({(ratio - 1) * 100:+.1f}%)")
    return out


def gate(results):
    """(exit status, report) for a run's rows against the baseline measured beside them."""
    compared, bad, skipped, any_gated = 0, [], [], False
    for profile, rows in results.items():
        any_gated = any_gated or profile in GATED_PROFILES
        for name, row in rows.items():
            if not gated(profile, name):
                continue
            found = shortfalls(row.get("pairs", []))
            if found is None:
                skipped.append(f"{profile} / {name}")
                continue
            compared += 1
            bad += [f"{profile} / {name}: {line}" for line in found]
    limit = f"{THRESHOLD * 100:g}%"
    note = [f"", f"Without a baseline, so not compared: {', '.join(skipped)}."] if skipped else []
    if any_gated and not compared:
        return 2, "VPN regression gate: nothing to compare (no gated row was measured beside a baseline)."
    if bad:
        head = [f"VPN regression gate: more than {limit} below the baseline measured beside it:", ""]
        return 1, "\n".join(head + [f"- {line}" for line in bad] + note)
    return 0, "\n".join([f"VPN regression gate: {compared} rows within {limit} of the baseline."] + note)


# ---- the pull request's table ------------------------------------------------------------


def side(row, key):
    if row is None:
        return None, "n/a"
    if "error" in row:
        return None, "failed"
    return row[key], f"{row[key]:.1f}"


def compare(before, after, base_sha, head_sha, run_url):
    """The comment: each row's throughput on dev and on the pull request's head."""
    lines = [
        MARKER,
        "### VPN performance (lan)",
        "",
        f"dev `{base_sha[:12]}` against this pull request's `{head_sha[:12]}`, from one "
        f"[run]({run_url}). A shared runner is noisy: identical builds can differ by 20%.",
        "",
        "| Row | download dev | download head | change | upload dev | upload head | change |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for profile in dict.fromkeys([*before, *after]):
        old, new = before.get(profile, {}), after.get(profile, {})
        for name in dict.fromkeys([*old, *new]):
            out = [f"{profile} / {name}"]
            for _, key in METRICS.values():
                a, a_text = side(old.get(name), key)
                b, b_text = side(new.get(name), key)
                change = f"{(b / a - 1) * 100:+.1f}%" if a and b is not None else "n/a"
                out += [a_text, b_text, change]
            lines.append("| " + " | ".join(out) + " |")
    return "\n".join(lines) + "\n"


def run_gh(*args):
    return subprocess.run(["gh", "api", *args], check=True, capture_output=True, text=True).stdout


def upsert_comment(repo, pr, body_file, gh=run_gh):
    """Post the body as a comment on the pull request, or update the one already there."""
    pages = json.loads(gh(f"repos/{repo}/issues/{pr}/comments", "--paginate", "--slurp"))
    mine = [c for page in pages for c in page
            if c["user"]["login"] == BOT and c["body"].startswith(MARKER)]
    body = ["-F", f"body=@{body_file}"]
    if mine:
        gh(f"repos/{repo}/issues/comments/{mine[0]['id']}", "-X", "PATCH", *body)
    else:
        gh(f"repos/{repo}/issues/{pr}/comments", *body)


# ---- command line ------------------------------------------------------------------------


def load(path):
    return json.loads(Path(path).read_text())


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("gate")
    g.add_argument("--json", required=True)
    b = sub.add_parser("baseline")
    b.add_argument("--history", required=True)
    c = sub.add_parser("compare")
    for name in ("before", "after", "base", "head", "run-url"):
        c.add_argument(f"--{name}", required=True)
    m = sub.add_parser("comment")
    for name in ("repo", "pr", "body"):
        m.add_argument(f"--{name}", required=True)
    args = p.parse_args(argv)
    if args.cmd == "baseline":
        sha = baseline_commit(args.history)
        print(sha or "")
        return 0 if sha else 1
    if args.cmd == "gate":
        code, report = gate(load(args.json))
        print(report)
        return code
    if args.cmd == "compare":
        print(compare(load(args.before), load(args.after), args.base, args.head, args.run_url), end="")
    else:
        upsert_comment(args.repo, args.pr, args.body)
    return 0


if __name__ == "__main__":
    sys.exit(main())
