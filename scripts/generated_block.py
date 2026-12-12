"""Shared plumbing for the scripts that keep a generated block between marker comments in a doc
(readme-status, readme-perf, bench-record, vpn_bench.py): splice the block in, and for the README
scripts either write it or report it stale.

Their exit statuses: 0 fresh or written, 1 stale (--check), 2 file or marker missing.
"""

import sys


class Missing(Exception):
    """A file or marker the generator needs is absent (exit status 2)."""


def splice_text(text, start, end, block, name="the doc"):
    """text with block between the start and end markers."""
    i, j = text.find(start), text.find(end)
    if i < 0 or j < i:
        raise Missing(f"{name} needs {start} and {end} markers")
    return text[: i + len(start)] + "\n" + block + "\n" + text[j:]


def splice(path, start, end, block):
    """(current text, text with block between the markers) for the doc at path."""
    try:
        text = path.read_text()
    except OSError as e:
        raise Missing(f"cannot read {path}: {e}")
    return text, splice_text(text, start, end, block, path.name)


def rewrite(path, start, end, block):
    """Put block between start and end in the doc at path; path."""
    _, updated = splice(path, start, end, block)
    path.write_text(updated)
    return path


def fail(script, err):
    print(f"{script}: {err}", file=sys.stderr)
    return 2


def sync(script, start, end, blocks, write):
    """Write each {path: block} between start and end, or (write=False) check them; exit status."""
    try:
        spliced = {path: splice(path, start, end, block) for path, block in blocks.items()}
    except Missing as e:
        return fail(script, e)
    if write:
        for path, (_, updated) in spliced.items():
            path.write_text(updated)
        return 0
    stale = [path.name for path, (current, updated) in spliced.items() if current != updated]
    if stale:
        print(f"{script}: generated block in {', '.join(stale)} is stale; run scripts/{script} --write",
              file=sys.stderr)
        return 1
    return 0
