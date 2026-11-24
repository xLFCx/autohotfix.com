# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""One change end-to-end through a lane (`lanes.protocol.Lane`): refusals -> preview ->
install -> pickup -> verify, and on any failure after the install: rollback + the same pickup
on the old code + verify again. `run_pip_change` is `run_change(PIP_LANE, ...)`.

Order before any write (decision 0024; each failure is did_not_run with `refused` set):
preflight of the verify tools, a probe of every unit of the tree (LoadState must be
`loaded`), `lane.preview` (verdict must be `apply`), and `plan_pickup` for every unit with the
lane's changed names (decision 0016: a restart without a precheck is refused here).

After `lane.apply`: lane did_not_run is returned as is; lane failed before the install needs
no rollback; lane failed after the install, a refused re-plan, or a pickup that is not ok
goes to the rollback path (decision 0022, `_rollback_flow`). That path always ends
`failed`; a rollback that is not proven sets `host_hold` (decision 0026).

Never raises, except a ValueError before any runner call when the tree is not of the lane's
kind (a caller error). An unexpected error before `lane.apply` returned is did_not_run (apply
catches everything from its first write on, so an exception from it means nothing was
written); after it returned with `install_sent`, the rollback path.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from autohotfix.config.access import health_for, units_for
from autohotfix.config.model import Config, Host, Tree, Unit
from autohotfix.engine._rollback_flow import Ctx, rollback_and_reverify
from autohotfix.engine.decide import Row, Waivers
from autohotfix.lanes.pip import PIP_LANE
from autohotfix.lanes.protocol import Lane
from autohotfix.lanes.result import LaneResult, Outcome, Step
from autohotfix.pickup.cmdsafety import check_root_cmd
from autohotfix.pickup.probe import ProbeFailed, UnitState, preflight, probe_unit
from autohotfix.pickup.run import PickupPlan, PickupRefused, PickupResult, plan_pickup, run_pickup
from autohotfix.registry import Fetcher
from autohotfix.target.runner import Runner

Rollback = Literal["not_needed", "ok", "failed"]


@dataclass(frozen=True)
class ChangeResult:
    outcome: Outcome
    all_checks_ran: bool
    lane: LaneResult | None
    pickups: tuple[PickupResult, ...]
    rollback: Rollback
    rollback_steps: tuple[Step, ...]
    refused: str | None
    host_hold: bool

    __hash__ = None  # type: ignore[assignment]  # holds a LaneResult (dicts)


def _exc(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:300]


def _refused(why: str, ran: bool, lane: LaneResult | None = None) -> ChangeResult:
    return ChangeResult("did_not_run", ran, lane, (), "not_needed", (), why, False)


@dataclass(frozen=True)
class _Ready:
    units: tuple[Unit, ...]
    states: tuple[UnitState, ...]


def _before_any_write(
    ctx: Ctx, row: Row, fetcher: Fetcher, now: datetime, waivers: Waivers
) -> _Ready | ChangeResult:
    r = ctx.runner
    try:
        missing = preflight(r)
    except ProbeFailed as e:
        return _refused(f"preflight could not run: {e.reason}", False)
    if missing:
        return _refused("missing tools on host: " + ", ".join(missing), True)
    units = units_for(ctx.cfg, ctx.host.id, ctx.tree.path)
    states: list[UnitState] = []
    for u in units:
        try:
            st = probe_unit(r, u.name)
        except ProbeFailed as e:
            return _refused(f"unit {u.name}: could not probe: {e.reason}", False)
        if st.load != "loaded":
            return _refused(f"unit {u.name} not found on host (LoadState={st.load})", True)
        states.append(st)
    min_age = ctx.cfg.global_.min_release_age_h
    pre = ctx.lane.preview(r, ctx.tree, row, fetcher, now, min_age, waivers)
    d = pre.decision
    if pre.outcome != "passed" or d is None or d.verdict != "apply":
        verdict = d.verdict if d is not None else "none"
        if pre.outcome == "failed":
            # decision 0015: the preview changed the target. A failure, not a refusal: the
            # lane's steps say what happened (final review M1).
            return ChangeResult(
                "failed", pre.all_checks_ran, pre, (), "not_needed", (), None, False
            )
        why = f"preview did not reach apply (verdict {verdict})"
        return ChangeResult(
            "did_not_run", pre.all_checks_ran, pre, (), "not_needed", (), why, False
        )
    changed = ctx.lane.changed_names(d)
    plans: list[PickupPlan] = []
    for u, st in zip(units, states, strict=True):
        try:
            plans.append(plan_pickup(u, st, changed))
        except PickupRefused as e:
            return _refused(f"unit {e.unit}: {e.reason}", True, pre)
    bad = _root_cmds(r, [p.cmd[0] for p in plans if p.action == "graceful" and p.cmd], pre)
    if bad is not None:
        return bad
    return _reprobe(r, units, states)


def _root_cmds(r: Runner, argv0s: list[str], lane: LaneResult) -> ChangeResult | None:
    """Commands that run as root (a graceful pickup; Task 10: web configtest/reload) must be
    root's alone. Unsafe: refused, all checks ran. Could not check: refused, they did not."""
    for argv0 in dict.fromkeys(argv0s):
        why = check_root_cmd(r, argv0)
        if why is not None:
            return _refused(why, not why.startswith("cannot check "), lane)
    return None


def _reprobe(r: Runner, units: list[Unit], states: list[UnitState]) -> _Ready | ChangeResult:
    """After the preview and before the first write: a unit whose ActiveState moved while
    the preview ran is a unit in motion (decision 0021: did_not_run, nothing written)."""
    for u, first in zip(units, states, strict=True):
        try:
            now = probe_unit(r, u.name)
        except ProbeFailed as e:
            return _refused(f"unit {u.name}: could not probe again: {e.reason}", False)
        if now.active != first.active:
            why = f"unit {u.name} changed state during the preview ({first.active} \u2192 {now.active})"
            return _refused(why, True)
    return _Ready(tuple(units), tuple(states))


def run_pip_change(
    runner: Runner,
    cfg: Config,
    host: Host,
    tree: Tree,
    row: Row,
    fetcher: Fetcher,
    now: datetime,
    waivers: Waivers,
    tag: str,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    on_write_start: Callable[[], None] | None = None,
) -> ChangeResult:
    """One pip change: `run_change(PIP_LANE, ...)`."""
    return run_change(
        PIP_LANE, runner, cfg, host, tree, row, fetcher, now, waivers, tag,
        sleep=sleep, clock=clock, on_write_start=on_write_start,
    )  # fmt: skip


def run_change(
    lane: Lane,
    runner: Runner,
    cfg: Config,
    host: Host,
    tree: Tree,
    row: Row,
    fetcher: Fetcher,
    now: datetime,
    waivers: Waivers,
    tag: str,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    on_write_start: Callable[[], None] | None = None,
) -> ChangeResult:
    """``on_write_start`` is called once, immediately before ``lane.apply`` (the first
    write). The CLI records a `change_started` row there, so a process that dies mid-change
    leaves a trace that holds the host (final review I5). If it raises, nothing is written:
    did_not_run. A tree of another kind than the lane's is a ValueError, before any runner
    call."""
    if tree.kind != lane.kind:
        raise ValueError(f"tree {tree.path} is of kind {tree.kind!r}, not {lane.kind!r}")
    ctx = Ctx(runner, cfg, host, tree, sleep, clock, lane)
    try:
        ready = _before_any_write(ctx, row, fetcher, now, waivers)
        if isinstance(ready, ChangeResult):
            return ready
    except Exception as e:  # noqa: BLE001 - nothing was written yet
        return _refused(f"unexpected error before any write: {_exc(e)}", False)
    if on_write_start is not None:
        try:
            on_write_start()
        except Exception as e:  # noqa: BLE001 - no trace of the start: do not write
            return _refused(f"could not record the change start: {_exc(e)}", False)
    try:
        min_age = cfg.global_.min_release_age_h
        res = lane.apply(runner, tree, row, fetcher, now, min_age, waivers, tag)
    except Exception as e:  # noqa: BLE001 - nothing was written yet
        return _refused(f"unexpected error before any write: {_exc(e)}", False)
    if res.outcome == "did_not_run":
        return ChangeResult(
            "did_not_run", res.all_checks_ran, res, (), "not_needed", (), None, False
        )
    if res.outcome == "failed" and not res.install_sent:
        return ChangeResult("failed", res.all_checks_ran, res, (), "not_needed", (), None, False)
    plans: list[PickupPlan] = []
    pickups: list[PickupResult] = []
    crashed = False
    try:
        cause = _forward(ctx, res, ready, plans, pickups)
    except Exception as e:  # noqa: BLE001 - after the install: roll back, never raise
        cause, crashed = f"unexpected error: {_exc(e)}", True
    if cause is None:
        ran = res.all_checks_ran and all(p.all_checks_ran for p in pickups)
        return ChangeResult("passed", ran, res, tuple(pickups), "not_needed", (), None, False)
    try:
        ok, ran, steps = rollback_and_reverify(
            ctx, res, ready.units, ready.states, plans, pickups, cause
        )
    except Exception as e:  # noqa: BLE001 - never raises; an unproven rollback holds (0026)
        ok, ran, steps = False, False, (Step("rollback", False, _exc(e)),)
    ran = ran and not crashed and res.all_checks_ran and all(p.all_checks_ran for p in pickups)
    return ChangeResult(
        "failed", ran, res, tuple(pickups), "ok" if ok else "failed", steps, None, not ok
    )


def _forward(
    ctx: Ctx, res: LaneResult, ready: _Ready, plans: list[PickupPlan], pickups: list[PickupResult]
) -> str | None:
    """Re-plan with the lane's own changes, then pick up each unit in config order, stopping
    at the first that is not ok. Appends to ``plans``/``pickups``. Returns why a rollback is
    needed, or None when everything passed."""
    if res.outcome != "passed":
        return "the lane failed after the install"
    changed = ctx.lane.changed_names(res.decision)
    for u, st in zip(ready.units, ready.states, strict=True):
        try:
            plans.append(plan_pickup(u, st, changed))
        except PickupRefused as e:
            return f"unit {e.unit}: {e.reason}"
    if not ready.units:
        pickups.append(
            PickupResult("", True, True, False, (Step("pickup", True, "no units configured"),))
        )
    for u, plan, st in zip(ready.units, plans, ready.states, strict=True):
        try:
            health = health_for(ctx.cfg, ctx.host.id, u.name)
            p = run_pickup(
                ctx.runner, plan, ctx.tree.owner, st, health, ctx.sleep, ctx.clock, ports=u.ports
            )
        except Exception as e:  # noqa: BLE001 - it may have acted: re-run on the old code
            why = f"unexpected error: {_exc(e)} (may have acted)"
            pickups.append(PickupResult(u.name, False, False, True, (Step("pickup", False, why),)))
            return f"pickup of {u.name} raised: {_exc(e)}"
        pickups.append(p)
        if not p.ok:
            return f"pickup of {u.name} not ok"
    return None
