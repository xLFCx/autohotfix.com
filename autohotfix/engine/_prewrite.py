# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Everything `run_change` checks before its first write (decision 0024). Each problem is a
`Stop`: did_not_run with `refused` set, except a preview that changed the target (failed).

Order: preflight of the verify tools; a probe of every unit of the tree (LoadState must be
`loaded`); `lane.preview` (verdict must be `apply`); `plan_pickup` for every unit with the
lane's changed names (decision 0016; a change set with a package-held name is refused,
decision 0081 r4; with ``may_disrupt`` False a plan that would restart
or drain is refused here, decision 0029) and `plan_web` for the tree (decisions 0017, 0043);
every root-run command (graceful pickups, each web plan's configtest and reload) checked by
`check_root_argvs` (argv0 and every absolute-path argument; env, shells and inline
interpreter code refused); every web plan's configtest (decision 0017: a config already broken is
never blamed on the update, and a rollback never runs for it); then a re-probe of every unit
(a unit in motion is refused). Nothing here writes.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime

from autohotfix.config.access import units_for
from autohotfix.config.model import Unit
from autohotfix.engine._rollback_flow import Ctx
from autohotfix.engine.decide import Row, Waivers
from autohotfix.lanes.result import LaneResult, Outcome
from autohotfix.pickup.cmdsafety import check_root_argvs
from autohotfix.pickup.probe import ProbeFailed, UnitState, ports_unknown, preflight, probe_unit
from autohotfix.pickup.run import PickupPlan, PickupRefused
from autohotfix.pickup.web import WebPlan, plan_web, run_configtest
from autohotfix.registry import Fetcher
from autohotfix.state import bad_releases as br
from autohotfix.state.pkg_holds import Key, PkgHold, pulled_in
from autohotfix.target.runner import Runner

Planner = Callable[[Unit, UnitState, frozenset[str]], PickupPlan]

DISRUPTIVE = frozenset({"restart", "drain"})  # decision 0029
OUTSIDE_WINDOW = "outside the deploy window (decision 0029)"


@dataclass(frozen=True)
class Ready:
    units: tuple[Unit, ...]
    states: tuple[UnitState, ...]
    web: tuple[WebPlan, ...] = ()


@dataclass(frozen=True)
class Stop:
    """Why the change stops before any write."""

    outcome: Outcome
    all_checks_ran: bool
    lane: LaneResult | None
    refused: str | None

    __hash__ = None  # type: ignore[assignment]  # holds a LaneResult (dicts)


def refused(why: str, ran: bool, lane: LaneResult | None = None) -> Stop:
    return Stop("did_not_run", ran, lane, why)


def before_any_write(
    ctx: Ctx,
    row: Row,
    fetcher: Fetcher,
    now: datetime,
    waivers: Waivers,
    plan: Planner,
    may_disrupt: bool = True,
    pkg_holds: Mapping[Key, PkgHold] | None = None,
    bad_releases: Mapping[br.Key, br.BadRelease] | None = None,
) -> Ready | Stop:
    """``plan`` is `plan_pickup`, passed by the caller. ``may_disrupt`` False (a `run` row
    outside its deploy window at change time, final review I1): a fresh pickup plan that
    would restart or drain a unit refuses the change here (decision 0029). ``pkg_holds``
    (decision 0081 r4): a change set (the re-preview's changed names and the row's own) with
    a held package is refused here, whatever the waivers; None checks nothing (run_change
    refuses None before it calls this). ``bad_releases`` (decision 0082): a change set that
    would install a bad release (the re-preview's changes and the row's own targets) is
    refused here the same way; None checks nothing (run_change refuses None)."""
    r = ctx.runner
    try:
        missing = preflight(r)
    except ProbeFailed as e:
        return refused(f"preflight could not run: {e.reason}", False)
    if missing:
        return refused("missing tools on host: " + ", ".join(missing), True)
    units = units_for(ctx.cfg, ctx.host.id, ctx.tree.path)
    states: list[UnitState] = []
    for u in units:
        try:
            st = probe_unit(r, u.name)
        except ProbeFailed as e:
            return refused(f"unit {u.name}: could not probe: {e.reason}", False)
        if st.load != "loaded":
            return refused(f"unit {u.name} not found on host (LoadState={st.load})", True)
        states.append(st)
    min_age = ctx.cfg.global_.min_release_age_h
    pre = ctx.lane.preview(r, ctx.tree, row, fetcher, now, min_age, waivers)
    d = pre.decision
    if pre.outcome != "passed" or d is None or d.verdict != "apply":
        if pre.outcome == "failed":
            # decision 0015: the preview changed the target. A failure, not a refusal: the
            # lane's steps say what happened (final review M1).
            return Stop("failed", pre.all_checks_ran, pre, None)
        verdict = d.verdict if d is not None else "none"
        return Stop(
            "did_not_run",
            pre.all_checks_ran,
            pre,
            f"preview did not reach apply (verdict {verdict})",
        )
    changed = ctx.lane.changed_names(d)
    if pkg_holds is not None:
        names = set(changed) | {n for n, _ in row.named}
        why = pulled_in(pkg_holds, ctx.host.id, ctx.tree.path, ctx.lane.kind, names)
        if why is not None:
            return refused(why, True, pre)
    if bad_releases is not None:
        why = br.pulled_in(bad_releases, ctx.lane.kind, (*d.changes, *row.named))
        if why is not None:
            return refused(why, True, pre)
    plans: list[PickupPlan] = []
    for u, st in zip(units, states, strict=True):
        try:
            plans.append(plan(u, st, changed))
        except PickupRefused as e:
            return refused(f"unit {e.unit}: {e.reason}", True, pre)
        if plans[-1].action != "none" and (why := ports_unknown(st, u.ports)) is not None:
            return refused(f"unit {u.name}: {why}", False, pre)  # its verify could not run
    if not may_disrupt:
        for p in plans:
            if p.action in DISRUPTIVE:
                return refused(f"would {p.action} {p.unit} {OUTSIDE_WINDOW}", True, pre)
    try:
        web = plan_web(ctx.host, ctx.tree)
    except PickupRefused as e:
        return refused(f"{e.unit}: {e.reason}", True, pre)
    argvs = [list(p.cmd) for p in plans if p.action == "graceful" and p.cmd]
    argvs += [list(c) for w in web for c in (w.configtest, w.reload)]
    bad = root_cmds(r, argvs, pre) or _configtests(r, web, pre)
    if bad is not None:
        return bad
    return _reprobe(r, units, states, web, pre)


def root_cmds(r: Runner, argvs: list[list[str]], lane: LaneResult) -> Stop | None:
    """Commands that run as root (a graceful pickup, a web configtest/reload) must be root's
    alone. Unsafe: refused, all checks ran. Could not check: refused, they did not."""
    why = check_root_argvs(r, argvs)
    if why is not None:
        return refused(why, not why.startswith("cannot check "), lane)
    return None


def _configtests(r: Runner, web: tuple[WebPlan, ...], lane: LaneResult) -> Stop | None:
    """Every web plan's configtest must pass before the change (Review Focus 4)."""
    for w in web:
        step, ran = run_configtest(r, w)
        if not ran:
            why = f"web:{w.server} configtest could not run before the change: {step.detail}"
            return refused(why, False, lane)
        if not step.ok:
            return refused(
                f"web:{w.server} configtest fails before the change: {step.detail}", True, lane
            )
    return None


def _reprobe(
    r: Runner,
    units: list[Unit],
    states: list[UnitState],
    web: tuple[WebPlan, ...],
    pre: LaneResult,
) -> Ready | Stop:
    """After the preview and before the first write: a unit whose ActiveState moved while
    the preview ran is a unit in motion (decision 0021: did_not_run, nothing written). A
    refusal carries the preview ``pre`` (its steps stay in the payload)."""
    for u, first in zip(units, states, strict=True):
        try:
            now = probe_unit(r, u.name)
        except ProbeFailed as e:
            return refused(f"unit {u.name}: could not probe again: {e.reason}", False, pre)
        if now.active != first.active:
            why = (f"unit {u.name} changed state during the preview "
                   f"({first.active} → {now.active})")  # fmt: skip
            return refused(why, True, pre)
    return Ready(tuple(units), tuple(states), web)
