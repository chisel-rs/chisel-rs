#!/usr/bin/env python3
"""Watch the VPN benchmark's numbers for regressions (crs-2yzn).

usage: vpn_perf.py gate --json vpn-bench.json --history docs/bench/history
       vpn_perf.py compare --before dev.json --after head.json --base SHA --head SHA --run-url URL
       vpn_perf.py comment --repo OWNER/NAME --pr N --body comment.md

gate     the Nightly Bench-VPN: exit 1, naming them, when a chisel-rs row of the lan or wan
         profile is more than 15% below the last run that recorded it in docs/bench/history
         (download or upload), or now fails; exit 2 when there was nothing to compare. The lossy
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


# ---- the recorded runs -------------------------------------------------------------------


def cells(line):
    return [c.strip() for c in line.strip().strip("|").split("|")]


def parse_tables(text):
    """{(profile, row): {metric: Mbit/s}} of the contender tables in a history file."""
    out, profile, columns = {}, None, None
    for line in text.splitlines():
        if line.startswith("### "):
            profile, columns = line.split()[1], None
        elif line.startswith("| Contender |"):
            columns = cells(line)
        elif not line.startswith("|"):
            columns = None
        elif columns and profile:
            row = cells(line)
            if len(row) != len(columns) or row[0] in ("**Better**", "---"):
                continue
            values = dict(zip(columns, row))
            try:
                out[(profile, row[0])] = {m: float(values[c]) for m, (c, _) in METRICS.items()}
            except (KeyError, ValueError):
                continue
    return out


def run_order(path):
    """History files are named <date>-<run id>.md: by date, then by the number."""
    date, run = re.match(r"(\d{4}-\d\d-\d\d)-(\d+)", path.name).groups()
    return date, int(run)


def recorded(history):
    """Each row as the last run that has it recorded it."""
    out = {}
    for path in sorted(Path(history).glob("*.md"), key=run_order):
        out.update(parse_tables(path.read_text()))
    return out


# ---- the gate ----------------------------------------------------------------------------


def gate(results, before):
    """(exit status, report) for a run's results against the recorded rows."""
    compared, bad, gated = 0, [], False
    for profile, rows in results.items():
        if profile not in GATED_PROFILES:
            continue
        gated = True
        for name, row in rows.items():
            base = before.get((profile, name))
            if not name.startswith(GATED_ROWS) or base is None:
                continue
            compared += 1
            if "error" in row:
                bad.append(f"{profile} / {name}: failed: {row['error']}")
                continue
            for metric, (_, key) in METRICS.items():
                now, was = row[key], base[metric]
                if now < was * (1 - THRESHOLD):
                    change = (now / was - 1) * 100
                    bad.append(f"{profile} / {name}: {metric} {now:.1f} Mbit/s, was {was:.1f} ({change:+.1f}%)")
    limit = f"{THRESHOLD * 100:g}%"
    if gated and not compared:
        return 2, "VPN regression gate: nothing to compare (no gated row has a recorded run)."
    if bad:
        return 1, "\n".join([f"VPN regression gate: more than {limit} below the last recorded run:", ""]
                            + [f"- {line}" for line in bad])
    return 0, f"VPN regression gate: {compared} rows within {limit} of the last recorded run."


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
    g.add_argument("--history", required=True)
    c = sub.add_parser("compare")
    for name in ("before", "after", "base", "head", "run-url"):
        c.add_argument(f"--{name}", required=True)
    m = sub.add_parser("comment")
    for name in ("repo", "pr", "body"):
        m.add_argument(f"--{name}", required=True)
    args = p.parse_args(argv)
    if args.cmd == "gate":
        code, report = gate(load(args.json), recorded(args.history))
        print(report)
        return code
    if args.cmd == "compare":
        print(compare(load(args.before), load(args.after), args.base, args.head, args.run_url), end="")
    else:
        upsert_comment(args.repo, args.pr, args.body)
    return 0


if __name__ == "__main__":
    sys.exit(main())
