"""Slicing a GitHub Actions workflow into its parts, for the tests that pin what CI runs and for
scripts/risk-tier, which runs some of it locally.

Plain text slicing, not a YAML parser: the tests assert on the workflow's own wording (comments
included), which a parsed document would lose.
"""

import re
from pathlib import Path

# The repository root and its workflow files, for the tests that read them.
ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
# The repository the release, publish, bench and nightly jobs are pinned to (never a fork).
REPO = "chisel-rs/chisel-rs"
FORK_GUARD = f"github.repository == '{REPO}'"

def fuzz_targets():
    """The names of the cargo-fuzz targets, sorted: one per file in fuzz/fuzz_targets."""
    return sorted(p.stem for p in (ROOT / "fuzz" / "fuzz_targets").glob("*.rs"))


def all_workflows():
    """Every workflow file, sorted by name."""
    return sorted(WORKFLOWS.glob("*.yml"))


def workflow(name):
    """The text of the workflow file `name` (for example `rust.yml`)."""
    return (WORKFLOWS / name).read_text()


JOB_KEY = re.compile(r"(?m)^  ([\w-]+):\n")


def top(text):
    """Everything above `jobs:` (triggers, permissions, concurrency)."""
    return text[: text.index("\njobs:\n")]


def concurrency(text):
    """The workflow's own `concurrency:` as {key: value}, as written; {} without one."""
    m = re.search(r"(?m)^concurrency:\n((?:[ ]+.*\n?)*)", top(text) + "\n")
    return dict(re.findall(r"(?m)^  ([\w-]+): (.+)$", m.group(1))) if m else {}


def jobs(text):
    """{job id: its text, from its key up to the next job key (or the end)}. By key rather than
    by position, so adding or reordering jobs cannot hand a test the wrong job."""
    body = text[text.index("\njobs:\n") + len("\njobs:\n") :]
    keys = list(JOB_KEY.finditer(body))
    ends = [k.start() for k in keys[1:]] + [len(body)]
    return {k.group(1): body[k.start() : end] for k, end in zip(keys, ends)}


def job(text, name):
    """The `name` job's text, or None if the workflow has no such job."""
    return jobs(text).get(name)


def one_line_runs(job_text):
    """The commands of a job's one-line `- run:` steps, as written, in order."""
    return re.findall(r"(?m)^      - run: (.+)$", job_text)


NEEDS = re.compile(r"(?m)^    needs: (\[[^\]]*\]|[\w-]+)$")


def needs(job_text):
    """The job ids a job's `needs:` names (one id or a [list]), in order; [] without one."""
    m = NEEDS.search(job_text)
    if not m:
        return []
    return [n.strip() for n in m.group(1).strip("[]").split(",") if n.strip()]


CONDITION = re.compile(r"(?m)^    if: (.+)$")
# In a job's or a step's `if:`, it leaves the merge queue out (the CI tiers, crs-4ooh.1).
SKIP_QUEUE = "github.event_name != 'merge_group'"
# The status functions: in a job's `if:`, one makes it run even when a job it needs was skipped.
STATUS_FUNCTIONS = re.compile(r"always\(\)|cancelled\(\)|failure\(\)|success\(\)")


def condition(job_text):
    """A job's own `if:` condition (not a step's), or "" if it runs unconditionally."""
    m = CONDITION.search(job_text)
    return m.group(1) if m else ""


FILTER = re.compile(r"\n          (PATHS|PATHS_IGNORE): '(\[.+\])'\n")


def filter_env(changes_job):
    """{PATHS or PATHS_IGNORE: its JSON list} that a path filter job hands `ci-gate changes`, as
    written in its step's env."""
    return dict(FILTER.findall(changes_job))


def gate_problems(text, gate_needs, name="gate"):
    """What is wrong with a workflow's always-reporting gate job (crs-rgax); [] when it is right.

    The gate must need exactly `gate_needs`, run under `always()` (a skipped gate would count as
    passing) and call `ci-gate verdict`.
    """
    gate = job(text, name)
    if gate is None:
        return [f"no `{name}` job"]
    problems = []
    if needs(gate) != gate_needs:
        problems.append(f"needs {needs(gate)}, expected {gate_needs}")
    if condition(gate) != "always()":
        problems.append(f"if is {condition(gate)!r}, expected 'always()'")
    if "ci-gate verdict" not in gate:
        problems.append("does not run `ci-gate verdict`")
    return problems


def runs_off_linux(job_text):
    """Whether a job runs on a macOS or Windows runner (windows-latest, macos-15-intel), in its
    `runs-on` or its matrix; comments are not read (crs-c0dy)."""
    body = "\n".join(l for l in job_text.splitlines() if not l.lstrip().startswith("#"))
    return re.search(r"\b(windows|macos)-[\w.]+", body) is not None
