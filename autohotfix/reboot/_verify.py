# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""What the reboot change checks before and after a reboot (decisions 0019, 0031, 0049).

`units_before` probes, before any write, every unit the host's config names and every unit
the pending packages ship (no template unit files): a probe that cannot run raises.
`verify_boot`, after the host came back:
- the running kernel is the expected one;
- (`full`) `/var/run/reboot-required` is gone;
- every unit active before is active again: a configured unit through the pickup verify
  (action none, its listeners and health, as `_run_apt_verify` does), any other by probe;
- (`full`) no core unit and not pid 1 still holds a deleted library (`stale_units`).
The fallback's verify is `full=False`: that kernel and the units (rule 6).
A check that could not run is never a pass (decision 0021), and never a determinate failure:
`Verified.determinate` is True only when a check that ran found something wrong (ruling N).
"""

from __future__ import annotations

from dataclasses import dataclass, replace

from autohotfix.config.model import Config, Host
from autohotfix.engine._run_apt_verify import health_for, shipped
from autohotfix.engine._run_reboot_plan import RebootNeed
from autohotfix.lanes.result import Step
from autohotfix.pickup.probe import UnitState, ports_unknown
from autohotfix.pickup.run import PickupPlan, PickupResult
from autohotfix.reboot.facts import BootFacts
from autohotfix.stale.classify import classify_unit


@dataclass(frozen=True)
class Verified:
    ok: bool
    ran: bool
    steps: tuple[Step, ...]
    pickups: tuple[PickupResult, ...]
    # Ruling N: a check that RAN found a determinate failure (wrong kernel, a unit whose
    # ActiveState is not active, reboot-required present, a stale core unit). Only this
    # starts the fallback; a unit active but not serving fails without it.
    determinate: bool = False
    cause: str | None = None  # the first determinate failure, "name: detail"


def _exc(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:300]


def units_before(fns, runner, host: Host, need: RebootNeed) -> dict[str, UnitState]:
    """unit -> UnitState before any write; raises RuntimeError naming the unit, also for a
    configured unit whose port check could not run after the reboot."""
    conf = {u.name: u for u in host.units}
    names = [u.name for u in host.units]
    names += [u for u in shipped(list(need.packages)) if u not in names]
    out = {}
    for u in names:
        try:
            out[u] = fns.probe(runner, u)
        except Exception as e:  # ProbeFailed or worse: nothing was sent
            why = getattr(e, "reason", None) or _exc(e)
            raise RuntimeError(f"unit {u}: could not probe before the reboot: {why}") from e
        if u in conf and (why := ports_unknown(out[u], conf[u].ports)) is not None:
            raise RuntimeError(f"unit {u}: {why}")
    return out


def _unit(fns, cfg, host, runner, unit, before, sleep, clock):
    """(steps, pickup or None, ran, bad): bad = the determinate failure step, or None.
    Ruling N (round 2): only a unit whose ActiveState is not active after the verify window
    is determinate. A configured unit that is active but not serving (a listener missing, a
    health URL failing) fails, but is not determinate: it is probed once to tell them apart."""
    conf = next((x for x in host.units if x.name == unit), None)
    if conf is not None:
        plan = PickupPlan(unit, "none", None, None, None, "reboot")
        res = fns.pickup(runner, plan, host.ssh_user, before, health_for(cfg, host, unit),
                         sleep=sleep, clock=clock, check_ports=True,
                         ports=conf.ports)  # fmt: skip
        steps = [replace(s, name=f"{unit}: {s.name}") for s in res.steps]
        if not res.steps or (not res.ok and all(s.ok for s in res.steps)):
            steps.append(Step(f"{unit}: verify", res.ok, "" if res.ok else "not verified"))
        if res.ok or not res.all_checks_ran:
            return steps, res, res.all_checks_ran, None
        got, ran, bad = _active(fns, runner, unit)
        return [*steps, got], res, ran, bad
    if before.active != "active":
        return [Step(f"{unit}: active", True, f"was {before.active} before")], None, True, None
    got, ran, bad = _active(fns, runner, unit)
    return [got], None, ran, bad


def _active(fns, runner, unit) -> tuple[Step, bool, Step | None]:
    """(the step, ran, the determinate failure step or None)."""
    try:
        now = fns.probe(runner, unit)
    except Exception as e:  # noqa: BLE001 - a check that could not run is never a pass
        why = getattr(e, "reason", None) or _exc(e)
        return Step(f"{unit}: active", False, f"could not probe: {why}"), False, None
    ok = now.active == "active"
    step = Step(f"{unit}: active", ok, "" if ok else f"ActiveState={now.active}")
    return step, True, None if ok else step


def _stale(fns, runner, host: Host) -> tuple[Step, bool]:
    try:
        scan = fns.scan(runner)
    except Exception as e:  # noqa: BLE001 - StaleProbeFailed or worse: could not look
        why = getattr(e, "reason", None) or _exc(e)
        return Step("stale core units", False, f"could not run: {why}"), False
    cfg_units = {u.name: u for u in host.units}
    core = [u for u in scan.units if classify_unit(u, cfg_units, False) == "reboot_work"]
    if any(pid == 1 for pid, _ in scan.orphans):
        core.append("pid 1")
    return Step("stale core units", not core, ", ".join(core)), True


def verify_boot(fns, runner, cfg: Config, host: Host, got: BootFacts, want_kernel: str,
                before: dict[str, UnitState], sleep, clock, full: bool = True,
                settled: bool = True) -> Verified:  # fmt: skip
    """``settled`` False (ruling N): only the kernel (and reboot-required) are conclusive;
    the unit and stale checks are not run and all_checks_ran is False."""
    steps = [Step("kernel", got.running == want_kernel,
                  f"running {got.running}, expected {want_kernel}")]  # fmt: skip
    if full:
        steps.append(Step("reboot-required", not got.reboot_required,
                          "still present" if got.reboot_required else "gone"))  # fmt: skip
    bad = next((s for s in steps if not s.ok), None)  # kernel, reboot-required: determinate
    ran = settled
    pickups: list[PickupResult] = []
    for unit, state in before.items() if settled else ():
        try:
            st, p, r, b = _unit(fns, cfg, host, runner, unit, state, sleep, clock)
        except Exception as e:  # noqa: BLE001 - never escape after a write
            st, p, r, b = ([Step(f"{unit}: verify", False, f"could not run: {_exc(e)}")],
                           None, False, None)  # fmt: skip
        steps += st
        pickups += [p] if p is not None else []
        ran, bad = ran and r, bad or b
    if full and settled:
        step, r = _stale(fns, runner, host)
        steps.append(step)
        ran, bad = ran and r, bad or (step if r and not step.ok else None)
    ok = ran and all(s.ok for s in steps) and all(p.ok for p in pickups)
    cause = None if bad is None else f"{bad.name}: {bad.detail}"
    return Verified(ok, ran, tuple(steps), tuple(pickups), bad is not None, cause)
