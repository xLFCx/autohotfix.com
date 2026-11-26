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
A check that could not run is never a pass (decision 0021).
"""

from __future__ import annotations

from dataclasses import dataclass, replace

from autohotfix.config.model import Config, Host
from autohotfix.engine._run_apt_verify import _health, shipped
from autohotfix.engine._run_reboot_plan import RebootNeed
from autohotfix.lanes.result import Step
from autohotfix.pickup.probe import UnitState
from autohotfix.pickup.run import PickupPlan, PickupResult
from autohotfix.reboot.facts import BootFacts
from autohotfix.stale.classify import classify_unit


@dataclass(frozen=True)
class Verified:
    ok: bool
    ran: bool
    steps: tuple[Step, ...]
    pickups: tuple[PickupResult, ...]


def _exc(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:300]


def units_before(fns, runner, host: Host, need: RebootNeed) -> dict[str, UnitState]:
    """unit -> UnitState before any write; raises RuntimeError naming the unit."""
    names = [u.name for u in host.units]
    names += [u for u in shipped(list(need.packages)) if u not in names]
    out = {}
    for u in names:
        try:
            out[u] = fns.probe(runner, u)
        except Exception as e:  # ProbeFailed or worse: nothing was sent
            why = getattr(e, "reason", None) or _exc(e)
            raise RuntimeError(f"unit {u}: could not probe before the reboot: {why}") from e
    return out


def _unit(fns, cfg, host, runner, unit, before, sleep, clock):
    """(steps, pickup or None, ran) for one unit."""
    conf = next((x for x in host.units if x.name == unit), None)
    if conf is not None:
        plan = PickupPlan(unit, "none", None, None, None, "reboot")
        res = fns.pickup(runner, plan, host.ssh_user, before, _health(cfg, host, unit),
                         sleep=sleep, clock=clock, check_ports=True,
                         ports=conf.ports)  # fmt: skip
        steps = [replace(s, name=f"{unit}: {s.name}") for s in res.steps]
        if not res.steps or (not res.ok and all(s.ok for s in res.steps)):
            steps.append(Step(f"{unit}: verify", res.ok, "" if res.ok else "not verified"))
        return steps, res, res.all_checks_ran
    if before.active != "active":
        return [Step(f"{unit}: active", True, f"was {before.active} before")], None, True
    try:
        now = fns.probe(runner, unit)
    except Exception as e:  # noqa: BLE001 - a check that could not run is never a pass
        why = getattr(e, "reason", None) or _exc(e)
        return [Step(f"{unit}: active", False, f"could not probe: {why}")], None, False
    ok = now.active == "active"
    return [Step(f"{unit}: active", ok, "" if ok else f"ActiveState={now.active}")], None, True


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
                before: dict[str, UnitState], sleep, clock, full: bool = True) -> Verified:  # fmt: skip
    steps = [Step("kernel", got.running == want_kernel,
                  f"running {got.running}, expected {want_kernel}")]  # fmt: skip
    if full:
        steps.append(Step("reboot-required", not got.reboot_required,
                          "still present" if got.reboot_required else "gone"))  # fmt: skip
    ran = True
    pickups: list[PickupResult] = []
    for unit, state in before.items():
        try:
            s, p, r = _unit(fns, cfg, host, runner, unit, state, sleep, clock)
        except Exception as e:  # noqa: BLE001 - never escape after a write
            s, p, r = [Step(f"{unit}: verify", False, f"could not run: {_exc(e)}")], None, False
        steps += s
        pickups += [p] if p is not None else []
        ran = ran and r
    if full:
        step, r = _stale(fns, runner, host)
        steps.append(step)
        ran = ran and r
    ok = ran and all(s.ok for s in steps) and all(p.ok for p in pickups)
    return Verified(ok, ran, tuple(steps), tuple(pickups))
