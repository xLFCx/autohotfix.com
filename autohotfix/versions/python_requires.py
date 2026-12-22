# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Does a release's `Requires-Python` admit an interpreter (decision 0001, amended 2026-12-22)?

Read as pip reads it: a specifier pip cannot parse is ignored, so it admits every Python. That is
safe: pip's own dry run still judges the version that is picked.
"""

from __future__ import annotations

import re

from autohotfix.versions.pep440 import InvalidVersion, Version

_CLAUSE = re.compile(r"(~=|===|==|!=|<=|>=|<|>)\s*(\S+)")
PYTHON_RE = re.compile(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}")  # sys.version_info[:3]


def admits(spec: str | None, python: str) -> bool:
    """``python`` is X.Y.Z; anything else raises ValueError."""
    if PYTHON_RE.fullmatch(python) is None:
        raise ValueError(f"not a Python version: {python!r}")
    have = Version.parse(python)
    ok = True
    for raw in (spec or "").split(","):
        if not (clause := raw.strip()):
            continue
        m = _CLAUSE.fullmatch(clause)
        verdict = None if m is None else _clause(m[1], m[2], have)
        if verdict is None:
            return True  # one unreadable clause: pip ignores the whole specifier
        ok = ok and verdict
    return ok


def _clause(op: str, text: str, have: Version) -> bool | None:
    if op == "===":
        return text.lower() == str(have)
    wild = text.endswith(".*")
    if wild and op not in ("==", "!="):
        return None
    try:
        want = Version.parse(text[:-2] if wild else text)
    except InvalidVersion:
        return None
    if want.local is not None and (wild or op not in ("==", "!=")):
        return None
    if op == "~=":
        if len(want.release) < 2:
            return None
        return have >= want and _starts(have, want.release[:-1])
    if op in ("==", "!="):
        same = _starts(have, want.release) if wild else have == want
        return same is (op == "==")
    if op in ("<", "<="):
        return have < want or (op == "<=" and have == want)
    return have > want or (op == ">=" and have == want)


def _starts(have: Version, prefix: tuple[int, ...]) -> bool:
    release = have.release + (0,) * (len(prefix) - len(have.release))
    return release[: len(prefix)] == prefix
