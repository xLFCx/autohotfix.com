# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The lines in the docs that name the current release: check them, or bump them all at once.

Usage: python -m tools.release_lines <command> ... [--root DIR]

  check <V>
      Every current-release line names V. Each line's pattern must match exactly once.
  bump <old> <new>
      Rewrites every current-release line from <old> to <new>. Refuses, writing nothing, unless
      each line's pattern matches exactly once and names <old>.

Only the lines in LINES are touched: the screenshot's alt text and the console example in
docs/install.md describe a picture and a captured screen, and change only when those are retaken.
--root defaults to the repository this file lives in.

Exit codes: 0 ok, 1 refused or a mismatch (named), 2 did not run (a file missing or unreadable).
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
_V = r"(?P<v>[0-9]+\.[0-9]+\.[0-9]+)"

# (path relative to the root, name, pattern). The named group `v` is the version; whitespace
# matches \s+ so a reflowed paragraph still matches.
LINES: list[tuple[str, str, re.Pattern[str]]] = [
    ("README.md", "readme-status", re.compile(rf"Status:\s+{_V},\s+the\s+current\s+release")),
    ("docs/install.md", "install-tag-example", re.compile(rf"\(for\s+example\s+`v{_V}`\)")),
    ("docs/install.md", "install-current", re.compile(rf"The\s+current\s+release\s+is\s+{_V}\.")),
    ("docs/install.md", "install-version-example", re.compile(rf"for\s+example\s+`{_V}`\):")),
]


class DidNotRun(Exception):
    pass


def _read(root: Path, rel: str) -> str:
    try:
        return (root / rel).read_text(encoding="utf-8")
    except OSError as exc:
        raise DidNotRun(f"{rel}: unreadable ({type(exc).__name__})") from exc


def _texts(root: Path) -> dict[str, str]:
    return {rel: _read(root, rel) for rel in dict.fromkeys(rel for rel, _, _ in LINES)}


def _version_ok(v: str) -> bool:
    return VERSION_RE.fullmatch(v) is not None


def check(root: Path, version: str) -> list[str]:
    """Problems found, one per line that does not name `version` exactly once."""
    texts = _texts(root)
    problems = []
    for rel, name, pat in LINES:
        found = [m.group("v") for m in pat.finditer(texts[rel])]
        if len(found) != 1:
            problems.append(f"{name} ({rel}): {len(found)} matches, want 1")
        elif found[0] != version:
            problems.append(f"{name} ({rel}): names {found[0]}, want {version}")
    return problems


def bump(root: Path, old: str, new: str) -> list[str]:
    """Rewrite every line from old to new; on any problem write nothing and return them."""
    problems = check(root, old)
    if problems:
        return problems
    texts = _texts(root)
    for rel, _name, pat in LINES:

        def repl(m: re.Match[str]) -> str:
            s, e = m.span("v")
            base = m.start()
            g = m.group(0)
            return g[: s - base] + new + g[e - base :]

        texts[rel] = pat.sub(repl, texts[rel], count=1)
    for rel, text in texts.items():
        (root / rel).write_text(text, encoding="utf-8")
    after = check(root, new)
    return [f"after the write: {p}" for p in after]


def main(argv: list[str] | None = None) -> int:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
    ap = argparse.ArgumentParser(prog="python -m tools.release_lines")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", parents=[common])
    c.add_argument("version")
    b = sub.add_parser("bump", parents=[common])
    b.add_argument("old")
    b.add_argument("new")
    args = ap.parse_args(argv)
    root = Path(args.root)
    versions = [args.version] if args.cmd == "check" else [args.old, args.new]
    for v in versions:
        if not _version_ok(v):
            print(f"release_lines: refused: not a version: {v!r}", file=sys.stderr)
            return 1
    try:
        if args.cmd == "check":
            problems = check(root, args.version)
        else:
            problems = bump(root, args.old, args.new)
    except DidNotRun as exc:
        print(f"release_lines: did not run: {exc}", file=sys.stderr)
        return 2
    for p in problems:
        print(f"release_lines: {args.cmd}: {p}", file=sys.stderr)
    if problems:
        return 1
    done = args.version if args.cmd == "check" else args.new
    print(f"release_lines: {args.cmd}: {len(LINES)} lines name {done}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
