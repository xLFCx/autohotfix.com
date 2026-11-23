# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The rollback path of one change (decision 0022): old version and manifest back, then the
SAME pickup on the old code for every unit whose pickup acted (precheck included, with a
fresh probe as `before`), and a verify-only check (active if it was active + health) for
every unit that did not act. Proven only when all of it is ok (decision 0026).

Never raises. Each unit's steps are recorded as ``<unit>: <step>``; the first step,
``cause``, says why the rollback ran.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from autohotfix.config.access import health_for
from autohotfix.config.model import Config, Host, Tree, Unit
from autohotfix.lanes.pip import RollbackResult, rollback_pip
from autohotfix.lanes.result import LaneResult, Step
from autohotfix.pickup.probe import ProbeFailed, UnitState, probe_unit
from autohotfix.pickup.run import PickupPlan, PickupResult, run_pickup
from autohotfix.target.runner import Runner

CAUSE = "cause"


@dataclass(frozen=True)
class Ctx:
    runner: Runner
    cfg: Config
    host: Host
    tree: Tree
    sleep: Callable[[float], None]
    clock: Callable[[], float]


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
) -> tuple[bool, bool, tuple[Step, ...]]:
    """Returns (proven ok, all checks ran, steps)."""
    steps = [Step(CAUSE, False, cause)]
    try:
        rb = rollback_pip(ctx.runner, ctx.tree, res)
    except Exception as e:  # noqa: BLE001 - rollback_pip never raises; belt and braces
        rb = RollbackResult(False, False, (Step("rollback", False, _exc(e)),))
    steps += rb.steps
    ok, ran = rb.ok, rb.all_checks_ran
    for i, u in enumerate(units):
        acted = i < len(pickups) and pickups[i].acted and i < len(plans)
        try:
            p = _repickup(ctx, u, plans[i]) if acted else _verify_only(ctx, u, states[i])
        except Exception as e:  # noqa: BLE001 - recorded as a check that could not run
            p = PickupResult(False, False, False, (Step("verify", False, _exc(e)),))
        steps += [Step(f"{u.name}: {s.name}", s.ok, s.detail) for s in p.steps]
        ok = ok and p.ok
        ran = ran and p.all_checks_ran
    return ok, ran, tuple(steps)


def _repickup(ctx: Ctx, u: Unit, plan: PickupPlan) -> PickupResult:
    try:
        fresh = probe_unit(ctx.runner, u.name)
    except ProbeFailed as e:
        return PickupResult(
            False, False, False, (Step("probe", False, f"could not probe: {e.reason}"),)
        )
    health = health_for(ctx.cfg, ctx.host.id, u.name)
    return run_pickup(ctx.runner, plan, ctx.tree.owner, fresh, health, ctx.sleep, ctx.clock)


def _verify_only(ctx: Ctx, u: Unit, before: UnitState) -> PickupResult:
    """Nothing was restarted for this unit: active (if it was before the change) + health."""
    plan = PickupPlan(u.name, "none", None, None, None, "verify on the old code")
    health = health_for(ctx.cfg, ctx.host.id, u.name)
    return run_pickup(ctx.runner, plan, ctx.tree.owner, before, health, ctx.sleep, ctx.clock)


def hold_reason(steps: tuple[Step, ...]) -> str:
    """One line: why the rollback is not proven (the first failed step after the cause)."""
    for s in steps:
        if s.name != CAUSE and not s.ok:
            text = f"rollback not proven: {s.name}: {s.detail}"
            return " ".join(text.split())[:300]
    return "rollback not proven"
