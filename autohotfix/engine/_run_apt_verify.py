# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Verify the services a risky apt change set ships (decisions 0019, 0020, 0021; spec §7).

`units_before` probes every unit the set's packages ship (`AptRow.units`, from the plan's
`dpkg -L`; template unit files skipped, R1) BEFORE the change: a probe that cannot run
raises, and the change does not start.
`verify_units`, after the install's own checks passed:
- a unit in the host's config goes through the pickup verify (`run_pickup`, action none,
  listeners required, its health from `health_for`; for the web server's own unit, every
  vhost health URL too);
- a unit not in config must be `active` after the change if it was before.
Any failure makes the change `failed` (and so rolled back); a check that could not run is
`failed` with all_checks_ran False (decision 0021).
`reverify_units` runs the same checks again after a proven rollback (launch review r3).
"""

from __future__ import annotations

from dataclasses import replace

from autohotfix.apt.parse import is_template_unit
from autohotfix.apt.preview import AptRow
from autohotfix.config.access import health_for as unit_health
from autohotfix.config.model import Health, Host
from autohotfix.lanes.result import LaneResult, Step
from autohotfix.pickup.probe import ports_unknown
from autohotfix.pickup.run import PickupPlan

AFTER_ROLLBACK = "after rollback: "
WEB_UNITS = {"apache": "apache2.service", "nginx": "nginx.service"}


def _exc(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:300]


def shipped(rows: list[AptRow]) -> tuple[str, ...]:
    """Every unit the set ships, but no template unit file (`sshd@.service`, final review
    R1): a template has no state, so `systemctl show` would fail every run. Its running
    instances are not shipped files. A set shipping only templates verifies nothing extra."""
    return tuple(sorted({u for a in rows for u in a.units if not is_template_unit(u)}))


def units_before(ctx, host: Host, runner, units: tuple[str, ...]) -> dict:
    """unit -> UnitState before the change; raises RuntimeError naming the unit, also for a
    configured unit whose port check could not run after it (nothing was sent)."""
    conf = {u.name: u for u in host.units}
    out = {}
    for u in units:
        try:
            out[u] = ctx.probe(runner, u)
        except Exception as e:  # ProbeFailed or worse: nothing was sent
            why = getattr(e, "reason", None) or _exc(e)
            raise RuntimeError(f"unit {u}: could not probe before the change: {why}") from e
        if u in conf and (why := ports_unknown(out[u], conf[u].ports)) is not None:
            raise RuntimeError(f"unit {u}: {why}")
    return out


def health_for(cfg, host: Host, unit: str) -> tuple[Health, ...]:
    """The unit's health (config) plus, for the web server's own unit, every vhost URL."""
    out = list(unit_health(cfg, host.id, unit))
    for web in host.web:
        if WEB_UNITS.get(web.server) == unit:
            out += [Health(url=v.health, expect=200) for v in web.vhosts]
    seen: set[str] = set()
    return tuple(h for h in out if not (h.url in seen or seen.add(h.url)))


def _configured(ctx, cfg, host, runner, unit, before) -> tuple[list[Step], bool]:
    u = next(x for x in host.units if x.name == unit)
    plan = PickupPlan(unit, "none", None, None, None, "apt upgrade")
    res = ctx.apt.pickup(runner, plan, host.ssh_user, before, health_for(cfg, host, unit),
                         sleep=ctx.sleep, clock=ctx.clock, check_ports=True,
                         ports=u.ports)  # fmt: skip
    steps = [replace(s, name=f"{unit}: {s.name}") for s in res.steps]
    if not res.steps or (not res.ok and all(s.ok for s in res.steps)):
        steps.append(Step(f"{unit}: verify", res.ok, "" if res.ok else "not verified"))
    return steps, res.all_checks_ran


def _unconfigured(ctx, runner, unit, before) -> tuple[list[Step], bool]:
    if before.active != "active":
        return [Step(f"{unit}: active", True, f"was {before.active} before: not required")], True
    try:
        now = ctx.probe(runner, unit)
    except Exception as e:  # noqa: BLE001 - a check that could not run is never a pass
        why = getattr(e, "reason", None) or _exc(e)
        return [Step(f"{unit}: active", False, f"could not probe: {why}")], False
    ok = now.active == "active"
    return [Step(f"{unit}: active", ok, "" if ok else f"ActiveState={now.active}")], True


def _check(ctx, cfg, host: Host, runner, before: dict) -> tuple[list[Step], bool]:
    """Every unit of ``before`` checked now: (steps, all checks ran). Never raises."""
    names = {u.name for u in host.units}
    steps: list[Step] = []
    ran = True
    for unit, state in before.items():
        try:
            if unit in names:
                got, r = _configured(ctx, cfg, host, runner, unit, state)
            else:
                got, r = _unconfigured(ctx, runner, unit, state)
        except Exception as e:  # noqa: BLE001 - never escape after a write
            got, r = [Step(f"{unit}: verify", False, f"could not run: {_exc(e)}")], False
        steps += got
        ran = ran and r
    return steps, ran


def verify_units(ctx, cfg, host: Host, runner, before: dict, res: LaneResult) -> LaneResult:
    """The apply's passed result, failed when any shipped unit does not verify."""
    if res.outcome != "passed" or not before:
        return res
    steps, ran = _check(ctx, cfg, host, runner, before)
    ok = ran and all(s.ok for s in steps)
    return replace(res, outcome="passed" if ok else "failed",
                   all_checks_ran=res.all_checks_ran and ran,
                   steps=(*res.steps, *steps))  # fmt: skip


def reverify_units(ctx, cfg, host: Host, runner, before: dict) -> tuple[bool, bool, tuple]:
    """Launch review r3 (decision 0022 "...then verify again"): after a proven apt rollback,
    the same checks as `verify_units` on the old packages, against the PRE-CHANGE states (a
    unit active before must be active again, with its listeners and health). Returns (ok, all
    checks ran, steps named ``after rollback: <unit>: <step>``). Never raises; a check that
    could not run is never ok (0021), so the caller holds the host (0026)."""
    steps, ran = _check(ctx, cfg, host, runner, before)
    out = tuple(replace(s, name=f"{AFTER_ROLLBACK}{s.name}") for s in steps)
    return ran and all(s.ok for s in steps), ran, out
