# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""npm lane: the dependency problems `npm ls --all --json` reports (decision 0020).

`baseline` is a read in the preview: a failure raises _Stop("did_not_run").
`dependency_check` runs after install and only records a step.
"""

from __future__ import annotations

import json

from autohotfix.lanes._common import _Lane, _short, _Stop
from autohotfix.lanes.npm._consts import _T_LS


def _ls_problems(
    lane: _Lane, name: str, home: str, extra: tuple[str, ...] = ()
) -> tuple[str, ...] | None:
    argv = ["npm", "ls", "--all", "--json", "--prefix", lane.tree.path, *extra]
    res = lane.call(name, argv, timeout=_T_LS, home=home)
    if res is None:
        return None
    if res.rc not in (0, 1):
        lane.miss(name, f"npm ls exited {res.rc}: {_short(res.stderr)}")
        return None
    try:
        doc = json.loads(res.stdout)
        if not isinstance(doc, dict):
            raise TypeError("not a JSON object")
        problems = doc.get("problems", [])
        if not isinstance(problems, list) or not all(isinstance(p, str) for p in problems):
            raise TypeError("problems is not a list of strings")
    except (ValueError, TypeError) as e:  # JSONDecodeError, UnicodeDecodeError included
        lane.miss(name, f"npm ls output unreadable: {e}"[:300])
        return None
    return tuple(problems)


def baseline(lane: _Lane, home: str, extra: tuple[str, ...] = ()) -> tuple[str, ...]:
    """0020: the problems `npm ls` reports before anything is installed. ``extra``: the
    preview's temp cache/logs flags (final review I3)."""
    found = _ls_problems(lane, "dependency_baseline", home, extra)
    if found is None:
        raise _Stop("did_not_run")
    n = len(found)
    lane.step("dependency_baseline", True, f"{n} existing problem{'s' * (n != 1)}" if n else "none")
    return found


def dependency_check(lane: _Lane, home: str, before: tuple[str, ...]) -> bool:
    """0020: any problem absent from the baseline fails the row. False also when the check
    could not run."""
    found = _ls_problems(lane, "dependency_check", home)
    if found is None:
        return False
    known = set(before)
    new = [p for p in found if p not in known]
    if new:
        lane.step("dependency_check", False, "new: " + "; ".join(new)[:500])
        return False
    old = f" ({len(found)} existing)" if found else ""
    lane.step("dependency_check", True, f"no new problems{old}")
    return True
