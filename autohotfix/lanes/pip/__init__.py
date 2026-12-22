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
The shared run state (`_Lane`) is `lanes._common`. `PIP_LANE` is this lane behind the lane
protocol (`lanes.protocol.Lane`) that `engine.change.run_change` drives.
"""

from __future__ import annotations

from datetime import datetime

from autohotfix.config.model import Tree
from autohotfix.engine.decide import Change, Decision, Row, Waivers
from autohotfix.lanes._common import TAG_RE, _exc, _Lane, _Stop
from autohotfix.lanes._snippets import FINGERPRINT_SNIPPET
from autohotfix.lanes.pip._deps import real_changes
from autohotfix.lanes.pip._inventory import direct_installed, installed_all, python_version
from autohotfix.lanes.pip._preview import _decide_phase, plan
from autohotfix.lanes.pip._rollback import rollback_pip
from autohotfix.lanes.pip._write import write
from autohotfix.lanes.protocol import Installed
from autohotfix.lanes.result import LaneResult, RollbackResult
from autohotfix.registry import Fetcher
from autohotfix.target.runner import Runner
from autohotfix.versions.scheme import PEP440, Scheme

__all__ = [
    "FINGERPRINT_SNIPPET",
    "PIP_LANE",
    "PlanFailed",
    "RollbackResult",
    "apply_pip",
    "plan_pip",
    "preview_pip",
    "rollback_pip",
]


class PlanFailed(Exception):
    """plan_pip could not produce a trustworthy plan; `.result` says why and how."""

    def __init__(self, result: LaneResult) -> None:
        failed = [s.detail for s in result.steps if not s.ok]
        super().__init__(failed[-1] if failed else result.outcome)
        self.result = result


def _check_args(tree: Tree, row: Row, tag: str | None, now: datetime | None) -> None:
    if tree.kind != "pip":
        raise ValueError(f"not a pip tree: {tree.path}")
    if row.tree != tree.path:
        raise ValueError(f"row is for {row.tree!r}, not {tree.path!r}")
    if tag is not None and (not isinstance(tag, str) or not TAG_RE.fullmatch(tag)):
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


class _PipLane:
    """The pip lane behind the lane protocol. Each method looks its function up in this
    module when called, so the module-level names stay the one place to find (or replace)
    them."""

    kind = "pip"
    osv_ecosystem = "PyPI"
    scheme: Scheme = PEP440

    def preview(
        self,
        runner: Runner,
        tree: Tree,
        row: Row,
        fetcher: Fetcher,
        now: datetime,
        min_age_h: int,
        waivers: Waivers,
    ) -> LaneResult:
        return preview_pip(runner, tree, row, fetcher, now, min_age_h, waivers)

    def apply(
        self,
        runner: Runner,
        tree: Tree,
        row: Row,
        fetcher: Fetcher,
        now: datetime,
        min_age_h: int,
        waivers: Waivers,
        tag: str,
    ) -> LaneResult:
        return apply_pip(runner, tree, row, fetcher, now, min_age_h, waivers, tag)

    def rollback(self, runner: Runner, tree: Tree, res: LaneResult) -> RollbackResult:
        return rollback_pip(runner, tree, res)

    def changed_names(self, decision: Decision | None) -> frozenset[str]:
        """PEP 503 names of the real (non-no-op) changes; a name that does not normalise is
        kept as written."""
        out: set[str] = set()
        for c in real_changes(decision.changes if decision is not None else ()):
            try:
                out.add(self.scheme.normalize_name(c.name))
            except ValueError:
                out.add(c.name)
        return frozenset(out)

    def direct_installed(self, runner: Runner, tree: Tree) -> dict[str, str]:
        """Manifest names that are installed, with the venv's versions (read-only)."""
        return direct_installed(runner, tree)

    def installed_all(self, runner: Runner, tree: Tree) -> tuple[Installed, ...]:
        """Every installed package, read-only (decision 0064 rule 1)."""
        return installed_all(runner, tree)

    def python_version(self, runner: Runner, tree: Tree) -> str:
        """The venv's Python, X.Y.Z (read-only): the target must support it (0001)."""
        return python_version(runner, tree)


PIP_LANE = _PipLane()
