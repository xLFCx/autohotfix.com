# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""One change end-to-end through a lane (`lanes.protocol.Lane`): refusals -> preview ->
install -> pickup -> verify, and on any failure after the install: rollback + the same pickup
on the old code + verify again. `run_pip_change` is `run_change(PIP_LANE, ...)`.

Before any write: the gates in `_prewrite` (decision 0024; each failure is did_not_run with
`refused` set): preflight, unit probes, `lane.preview`, `plan_pickup` and `plan_web`, the
root-run command check, every web plan's configtest (decision 0017), a re-probe.

After `lane.apply`: lane did_not_run is returned as is; lane failed before the install needs
no rollback, unless a manifest write may have happened and its restore is not proven
(`write_sent`, `manifest_restored` not True: final review I1), which takes the rollback path; lane
failed after the install, a refused re-plan, or a pickup that is not ok goes to the rollback path
(decision 0022, `_rollback_flow`). That path always ends `failed`; a rollback that is not proven
sets `host_hold` (decision 0026). After the unit pickups pass, each web plan runs in config order
(`run_web`: configtest, graceful reload, vhost health); one that is not ok also goes to the rollback
path.

Never raises, except a ValueError before any runner call when the tree is not of the lane's
kind (a caller error). An unexpected error before `lane.apply` returned is did_not_run (apply
catches everything from its first write on, so an exception from it means nothing was
written); after it returned with `install_sent`, the rollback path.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from autohotfix.config.access import health_for
from autohotfix.config.model import Config, Host, Tree
from autohotfix.engine._prewrite import Ready, Stop, before_any_write
from autohotfix.engine._rollback_flow import Ctx, rollback_and_reverify
from autohotfix.engine.decide import Row, Waivers
from autohotfix.lanes.pip import PIP_LANE
from autohotfix.lanes.protocol import Lane
from autohotfix.lanes.result import LaneResult, Outcome, Step
from autohotfix.pickup.run import PickupPlan, PickupRefused, PickupResult, plan_pickup, run_pickup
from autohotfix.pickup.web import run_web
from autohotfix.registry import Fetcher
from autohotfix.state import bad_releases as br
from autohotfix.state.pkg_holds import NOT_READ, Key, PkgHold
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
    # Decision 0047: failed, but proven to have sent nothing (a precheck refusal). The row
    # carries `refused_before_write: true`; the breaker does not count it.
    refused_before_write: bool = False
    # Decision 0049 rule 7 (ruling O): a did_not_run that a person must act on (the row is
    # needs_you, not a self-closing refusal). `refused` carries the same text.
    needs_you: str | None = None
    # Decision 0082: the facts that make a rollback evidence against the new version.
    # installed_ok: the install itself passed its own checks (then something after it failed).
    # restored: the package rollback alone proved the old versions back (None: no rollback,
    # or not known), so a failure that remains is on the old version too.
    installed_ok: bool = False
    restored: bool | None = None

    __hash__ = None  # type: ignore[assignment]  # holds a LaneResult (dicts)


def _exc(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:300]


def _refused(why: str, ran: bool, lane: LaneResult | None = None) -> ChangeResult:
    return ChangeResult("did_not_run", ran, lane, (), "not_needed", (), why, False)


def _stopped(st: Stop) -> ChangeResult:
    return ChangeResult(
        st.outcome, st.all_checks_ran, st.lane, (), "not_needed", (), st.refused, False
    )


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
    may_disrupt: bool = True,
    pkg_holds: Mapping[Key, PkgHold] | None = None,
    bad_releases: Mapping[br.Key, br.BadRelease] | None = None,
) -> ChangeResult:
    """One pip change: `run_change(PIP_LANE, ...)`."""
    return run_change(
        PIP_LANE, runner, cfg, host, tree, row, fetcher, now, waivers, tag,
        sleep=sleep, clock=clock, on_write_start=on_write_start, may_disrupt=may_disrupt,
        pkg_holds=pkg_holds, bad_releases=bad_releases,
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
    may_disrupt: bool = True,
    pkg_holds: Mapping[Key, PkgHold] | None = None,
    bad_releases: Mapping[br.Key, br.BadRelease] | None = None,
) -> ChangeResult:
    """``pkg_holds``: the open package holds (decision 0081 r4); None (not read) refuses
    before any runner call, and a change set that contains a held package is refused before
    any write. ``bad_releases`` (decision 0082) the same: None refuses, and a change set that
    would install one is refused before any write. ``may_disrupt`` False refuses, before any write, a change whose fresh pickup plan
    would restart or drain a unit (decision 0029; `run` passes it, `lane` keeps True).
    ``on_write_start`` is called once, immediately before ``lane.apply`` (the first
    write). The CLI records a `change_started` row there, so a process that dies mid-change
    leaves a trace that holds the host (final review I5). If it raises, nothing is written:
    did_not_run. A tree of another kind than the lane's is a ValueError, before any runner
    call."""
    if tree.kind != lane.kind:
        raise ValueError(f"tree {tree.path} is of kind {tree.kind!r}, not {lane.kind!r}")
    if pkg_holds is None:  # never "nothing is held" (decision 0021)
        return _refused(NOT_READ, False)
    if bad_releases is None:
        return _refused(br.NOT_READ, False)
    ctx = Ctx(runner, cfg, host, tree, sleep, clock, lane)
    try:
        # plan_pickup is looked up here, at call time (tests replace it on this module).
        ready = before_any_write(ctx, row, fetcher, now, waivers, plan_pickup, may_disrupt,
                                 pkg_holds, bad_releases)  # fmt: skip
        if isinstance(ready, Stop):
            return _stopped(ready)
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
    if res.outcome == "failed" and not res.install_sent and not _unrestored_write(res):
        return ChangeResult("failed", res.all_checks_ran, res, (), "not_needed", (), None, False)
    plans: list[PickupPlan] = []
    pickups: list[PickupResult] = []
    webs: list[PickupResult] = []
    crashed = False
    try:
        cause = _forward(ctx, res, ready, plans, pickups, webs)
    except Exception as e:  # noqa: BLE001 - after the install: roll back, never raise
        cause, crashed = f"unexpected error: {_exc(e)}", True
    if cause is None:
        ran = res.all_checks_ran and all(p.all_checks_ran for p in pickups)
        return ChangeResult("passed", ran, res, tuple(pickups), "not_needed", (), None, False)
    restored: list[bool] = []
    try:
        ok, ran, steps = rollback_and_reverify(
            ctx, res, ready.units, ready.states, plans, pickups, cause, ready.web, webs,
            restored=restored,
        )  # fmt: skip
    except Exception as e:  # noqa: BLE001 - never raises; an unproven rollback holds (0026)
        ok, ran, steps = False, False, (Step("rollback", False, _exc(e)),)
    ran = ran and not crashed and res.all_checks_ran and all(p.all_checks_ran for p in pickups)
    return ChangeResult(
        "failed", ran, res, tuple(pickups), "ok" if ok else "failed", steps, None, not ok,
        installed_ok=res.outcome == "passed", restored=restored[0] if restored else None,
    )  # fmt: skip


def _unrestored_write(res: LaneResult) -> bool:
    """A manifest write may have happened and the lane did not prove it undone (I1)."""
    return res.write_sent and res.manifest_restored is not True


def _forward(
    ctx: Ctx,
    res: LaneResult,
    ready: Ready,
    plans: list[PickupPlan],
    pickups: list[PickupResult],
    webs: list[PickupResult],
) -> str | None:
    """Re-plan with the lane's own changes, then pick up each unit in config order, then
    each web plan in config order (decision 0017), stopping at the first that is not ok.
    Appends to ``plans``/``pickups`` (web results also to ``webs``). Returns why a rollback
    is needed, or None when everything passed."""
    if res.outcome != "passed":
        if not res.install_sent:
            return "the lane failed after a manifest write it did not prove undone"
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
    for w in ready.web:
        p = run_web(ctx.runner, w, ctx.sleep, ctx.clock)  # never raises
        pickups.append(p)
        webs.append(p)
        if not p.ok:
            return f"pickup of {p.unit} not ok"
    return None
