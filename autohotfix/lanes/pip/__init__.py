# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""pip lane: preview -> decide -> backup -> install as the owner -> re-read -> pin sync.

Category rule (decision 0021): until a write is SENT, any failure is did_not_run. From the
backup on, anything may have been written, so every failure is `failed` and never
did_not_run. `all_checks_ran` is True only when every check the path needed produced a
verdict. Package rollback is not done here: a failed run may leave the venv at new versions;
the caller runs `rollback_pip` (decision 0022, `_rollback`).

An unexpected exception never escapes: did_not_run before the backup is sent, failed
(all_checks_ran False, marker removal attempted) from then on.

Layout: `_lane` (shared run state, `call`, steps), `_preview` (venv, fingerprints, plan,
decide phase; writes nothing), `_write` (backup -> install -> verify -> dependency check ->
pin sync -> drift), `_deps` (the range check of decision 0009 and `pip check`, decision 0020).
"""

from __future__ import annotations

import re
from datetime import datetime

from autohotfix.config.model import Tree
from autohotfix.engine.decide import Change, Row, Waivers
from autohotfix.lanes._snippets import FINGERPRINT_SNIPPET
from autohotfix.lanes.pip._lane import _exc, _Lane, _Stop
from autohotfix.lanes.pip._preview import _decide_phase, plan
from autohotfix.lanes.pip._rollback import RollbackResult, rollback_pip
from autohotfix.lanes.pip._write import write
from autohotfix.lanes.result import LaneResult
from autohotfix.registry import Fetcher
from autohotfix.target.runner import Runner

__all__ = [
    "FINGERPRINT_SNIPPET",
    "PlanFailed",
    "RollbackResult",
    "apply_pip",
    "plan_pip",
    "preview_pip",
    "rollback_pip",
]

_TAG_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,40}")


class PlanFailed(Exception):
    """plan_pip could not produce a trustworthy plan; `.result` says why and how."""

    def __init__(self, result: LaneResult) -> None:
        super().__init__(result.steps[-1].detail if result.steps else result.outcome)
        self.result = result


def _check_args(tree: Tree, row: Row, tag: str | None, now: datetime | None) -> None:
    if tree.kind != "pip":
        raise ValueError(f"not a pip tree: {tree.path}")
    if row.tree != tree.path:
        raise ValueError(f"row is for {row.tree!r}, not {tree.path!r}")
    if tag is not None and (not isinstance(tag, str) or not _TAG_RE.fullmatch(tag)):
        raise ValueError(f"unsafe tag: {tag!r}")
    if now is not None and (now.tzinfo is None or now.utcoffset() is None):
        raise ValueError("now must be timezone-aware")


def plan_pip(runner: Runner, tree: Tree, row: Row) -> tuple[Change, ...]:
    """Preview only (0015). Raises PlanFailed (with a LaneResult) when no trustworthy plan."""
    _check_args(tree, row, None, None)
    lane = _Lane(runner, tree)
    if not lane.owner_ok():  # 0012: refused before any other command is sent
        raise PlanFailed(lane.result("did_not_run", False, None))
    try:
        return plan(lane, row).changes
    except _Stop as s:
        raise PlanFailed(lane.result(s.outcome, False, None)) from None
    except Exception as e:  # preview wrote nothing we asked for: did_not_run
        lane.miss("unexpected_error", _exc(e))
        raise PlanFailed(lane.result("did_not_run", False, None)) from e


def preview_pip(
    runner: Runner,
    tree: Tree,
    row: Row,
    fetcher: Fetcher,
    now: datetime,
    min_age_h: int,
    waivers: Waivers,
) -> LaneResult:
    """Everything apply_pip does before its first write, and nothing after: never writes.

    Outcome "passed" means the preview ran and the verdict is `apply`; a wait/refuse/hold is
    did_not_run with all_checks_ran True (as in apply_pip); the decision is always returned.
    """
    _check_args(tree, row, None, now)
    lane = _Lane(runner, tree)
    out = _decide_phase(lane, row, fetcher, now, min_age_h, waivers)
    if isinstance(out, LaneResult):
        return out
    return lane.result("passed", not lane.incomplete, out[1])


def apply_pip(
    runner: Runner,
    tree: Tree,
    row: Row,
    fetcher: Fetcher,
    now: datetime,
    min_age_h: int,
    waivers: Waivers,
    tag: str,
) -> LaneResult:
    _check_args(tree, row, tag, now)
    lane = _Lane(runner, tree)
    out = _decide_phase(lane, row, fetcher, now, min_age_h, waivers)
    if isinstance(out, LaneResult):
        return out
    return write(lane, out[0], out[1], now, tag)
