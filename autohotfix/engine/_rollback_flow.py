# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The rollback path of one change (decision 0022): old version and manifest back, then the
SAME pickup on the old code for every unit whose pickup acted (precheck included; before a
restart or drain, `systemctl reset-failed` clears the start limit), and a
verify-only check for every unit that did not act. Then each web plan: one that acted runs
again on the old code (configtest + reload + health, decision 0017); one that did not act
gets its health check only. Proven only when all of it is ok (decision 0026).

What the old code must restore comes from the PRE-CHANGE probe (final review I3): the
listeners it had, and whether it was active. The re-pickup's `before` is a fresh probe
(MainPID and start time, so a new process can be told apart) with the pre-change ports; a
forward pickup that left the unit down must not shrink what the rollback has to prove.

Never raises. Each unit's steps are recorded as ``<unit>: <step>``; the first step,
``cause``, says why the rollback ran.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace

from autohotfix.config.access import health_for
from autohotfix.config.model import Config, Host, Tree, Unit
from autohotfix.lanes.protocol import Lane
from autohotfix.lanes.result import LaneResult, RollbackResult, Step
from autohotfix.pickup.probe import ProbeFailed, UnitState, probe_unit
from autohotfix.pickup.run import PickupPlan, PickupResult, run_pickup
from autohotfix.pickup.web import WebPlan, run_web
from autohotfix.target.runner import Runner, TargetUnreachable

CAUSE = "cause"
RESET = "reset-failed"


@dataclass(frozen=True)
class Ctx:
    runner: Runner
    cfg: Config
    host: Host
    tree: Tree
    sleep: Callable[[float], None]
    clock: Callable[[], float]
    lane: Lane


def _exc(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:300]


def rollback_and_reverify(
    ctx: Ctx,
    res: LaneResult,
    units: tuple[Unit, ...],
    states: tuple[UnitState, ...],
    plans: list[PickupPlan],
    pickups: list[PickupResult],
    cause: str,
    web: tuple[WebPlan, ...] = (),
    webs: list[PickupResult] | None = None,
    restored: list[bool] | None = None,
) -> tuple[bool, bool, tuple[Step, ...]]:
    """Returns (proven ok, all checks ran, steps). ``webs``: the forward results of ``web``,
    in order (a plan with no result never ran). ``restored`` (decision 0082), when given, gets
    one value appended: whether the lane's own rollback proved the old versions back, before
    any unit was checked on the old code."""
    steps = [Step(CAUSE, False, cause)]
    try:
        rb = ctx.lane.rollback(ctx.runner, ctx.tree, res)
    except Exception as e:  # noqa: BLE001 - a lane rollback never raises; belt and braces
        rb = RollbackResult(False, False, (Step("rollback", False, _exc(e)),))
    steps += rb.steps
    ok, ran = rb.ok, rb.all_checks_ran
    if restored is not None:
        restored.append(rb.ok is True and rb.all_checks_ran is True)
    for i, u in enumerate(units):
        acted = i < len(pickups) and pickups[i].acted and i < len(plans)
        try:
            p = _repickup(ctx, u, plans[i], states[i]) if acted else _verify_only(ctx, u, states[i])
        except Exception as e:  # noqa: BLE001 - recorded as a check that could not run
            p = PickupResult(u.name, False, False, False, (Step("verify", False, _exc(e)),))
        steps += [Step(f"{u.name}: {s.name}", s.ok, s.detail) for s in p.steps]
        ok = ok and p.ok
        ran = ran and p.all_checks_ran
    done = webs or []
    for i, w in enumerate(web):
        again = w if i < len(done) and done[i].acted else replace(w, reload_needed=False)
        p = run_web(ctx.runner, again, ctx.sleep, ctx.clock)  # never raises
        steps += [Step(f"{p.unit}: {s.name}", s.ok, s.detail) for s in p.steps]
        ok = ok and p.ok
        ran = ran and p.all_checks_ran
    return ok, ran, tuple(steps)


def _repickup(ctx: Ctx, u: Unit, plan: PickupPlan, pre: UnitState) -> PickupResult:
    try:
        fresh = probe_unit(ctx.runner, u.name)
    except ProbeFailed as e:
        return PickupResult(
            u.name, False, False, False, (Step("probe", False, f"could not probe: {e.reason}"),)
        )
    before = replace(fresh, ports=pre.ports, ports_known=pre.ports_known)
    health = health_for(ctx.cfg, ctx.host.id, u.name)
    reset = (_reset_failed(ctx.runner, u.name),) if plan.action in ("restart", "drain") else ()
    p = run_pickup(
        ctx.runner, plan, ctx.tree.owner, before, health, ctx.sleep, ctx.clock, ports=u.ports
    )
    return replace(p, steps=(*reset, *p.steps))


def _reset_failed(runner: Runner, unit: str) -> Step:
    """Clear the unit's start counter: a new version that crash-looped into systemd's start
    limit would make systemd refuse the start of the good old code too. Best effort, sent
    once: the step is never a failure, the restart after it is the verdict."""
    try:
        res = runner.run(["systemctl", "reset-failed", "--", unit], timeout=30)
    except TargetUnreachable:
        return Step(RESET, True, "best effort, not proven: unreachable")
    except Exception as e:  # noqa: BLE001 - never stops the rollback
        return Step(RESET, True, f"best effort, not proven: {type(e).__name__}")
    if res.timed_out or res.rc != 0:
        why = "timed out" if res.timed_out else f"rc {res.rc}"
        return Step(RESET, True, f"best effort, not proven: {why}")
    return Step(RESET, True, "rc 0")


def _verify_only(ctx: Ctx, u: Unit, before: UnitState) -> PickupResult:
    """Nothing was restarted for this unit: if it was active before the change, it must be
    active, listening on its pre-change ports (or its `ports` allowlist), and pass its health
    checks."""
    plan = PickupPlan(u.name, "none", None, None, None, "verify on the old code")
    health = health_for(ctx.cfg, ctx.host.id, u.name)
    return run_pickup(
        ctx.runner,
        plan,
        ctx.tree.owner,
        before,
        health,
        ctx.sleep,
        ctx.clock,
        check_ports=True,
        ports=u.ports,
    )


def hold_reason(steps: tuple[Step, ...]) -> str:
    """One line: why the rollback is not proven (the first failed step after the cause)."""
    for s in steps:
        if s.name != CAUSE and not s.ok:
            text = f"rollback not proven: {s.name}: {s.detail}"
            return " ".join(text.split())[:300]
    return "rollback not proven"
