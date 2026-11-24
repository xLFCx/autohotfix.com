# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""pip lane: other packages' ranges (decision 0009) and `pip check` (decision 0020).

`blocked_by` and `baseline` are reads in the decide phase: a failure raises _Stop
("did_not_run"). `dependency_check` runs after install and only records a step.
"""

from __future__ import annotations

import json

from autohotfix.engine.decide import Change
from autohotfix.lanes._common import _Lane, _short, _Stop
from autohotfix.lanes._pipparse import parse_dependents, pip_check_lines, same_version
from autohotfix.lanes._snippets import DEPENDENTS_SNIPPET
from autohotfix.lanes.pip._consts import _T_FP


def real_changes(changes: tuple[Change, ...]) -> list[Change]:
    return [c for c in changes if c.old is None or not same_version(c.old, c.new)]


def blocked_by(
    lane: _Lane, py: str, changes: tuple[Change, ...], requires: dict[str, tuple[str, ...]]
) -> str | None:
    """0009: None, or "<dependent> <ver> requires <target><spec>" (+N more) for decide.

    A changed package that is itself installed is judged by its NEW requires_dist; a newly
    added one (old None) is a target only, never a dependent."""
    real = real_changes(changes)
    arg = {
        "targets": {c.name: c.new for c in real},
        "replaced": {c.name: list(requires.get(c.name, ())) for c in real if c.old is not None},
    }
    js = json.dumps(arg, sort_keys=True, separators=(",", ":"))
    res = lane.call("dependents", [py, "-I", "-B", "-c", DEPENDENTS_SNIPPET, js], timeout=_T_FP)
    if res is None:
        raise _Stop("did_not_run")
    if res.rc != 0:
        lane.miss("dependents", f"range check exited {res.rc}: {_short(res.stderr)}")
        raise _Stop("did_not_run")
    try:
        found = parse_dependents(res.stdout)
    except ValueError as e:
        lane.miss("dependents", f"range check unreadable: {e}")
        raise _Stop("did_not_run") from e
    if not found:
        lane.step("dependents", True, "no installed range excludes a target")
        return None
    target, dep, ver, spec = found[0]
    text = f"{dep} {ver} requires {target}{spec}"
    if len(found) > 1:
        text += f" (+{len(found) - 1} more)"
    lane.step("dependents", False, text)
    return text


def _pip_check(lane: _Lane, name: str, py: str) -> list[str] | None:
    argv = [py, "-I", "-B", "-m", "pip", "check", "--disable-pip-version-check"]
    res = lane.call(name, argv, timeout=_T_FP)
    if res is None:
        return None
    if res.rc not in (0, 1):
        lane.miss(name, f"pip check exited {res.rc}: {_short(res.stderr)}")
        return None
    return pip_check_lines(res.stdout) if res.rc == 1 else []


def baseline(lane: _Lane, py: str) -> tuple[str, ...]:
    """0020: the problems `pip check` reports before anything is installed."""
    lines = _pip_check(lane, "dependency_baseline", py)
    if lines is None:
        raise _Stop("did_not_run")
    n = len(lines)
    lane.step("dependency_baseline", True, f"{n} existing problem{'s' * (n != 1)}" if n else "none")
    return tuple(lines)


def dependency_check(lane: _Lane, py: str, before: tuple[str, ...]) -> bool:
    """0020: any `pip check` line absent from the baseline fails the row. False also when the
    check could not run; the caller then treats it like a failed re-read (no pin sync)."""
    lines = _pip_check(lane, "dependency_check", py)
    if lines is None:
        return False
    known = set(before)
    new = [ln for ln in lines if ln not in known]
    if new:
        lane.step("dependency_check", False, "new: " + "; ".join(new))
        return False
    old = f" ({len(lines)} existing)" if lines else ""
    lane.step("dependency_check", True, f"no new problems{old}")
    return True
