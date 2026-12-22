# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""One stale-library restart in `run` (decisions 0037, 0016, 0019, 0020, 0026, 0047); the
rows and the plan are `_run_stale`.

The unit is probed (could not, or not active: did_not_run, nothing written), then
`change_started`, `run_pickup` with action restart (precheck as the owner of the tree that
lists the unit, else the SSH user, 0016; verify, 0019), then for ssh/sshd a fresh `true`
over SSH within 30 s (Review Focus 4), then a re-scan proving the unit maps no deleted
library (0020). There is no package rollback: failed is needs-human (a precheck refusal is
marked as before any write, which the breaker does not count, 0047); a unit left down, or
no new SSH connection, also holds the host (0026). Rows are written by `settle`
(`change_restart`, tree "stale").
"""

from __future__ import annotations

from dataclasses import replace

from autohotfix.config.access import health_for
from autohotfix.config.model import Host
from autohotfix.engine._run_change import WAIVERS, RunState, next_tag, settle
from autohotfix.engine._run_stale import STALE, _exc, _libs, _precheck
from autohotfix.engine.change import ChangeResult
from autohotfix.engine.decide import Decision
from autohotfix.engine.record import record_start
from autohotfix.lanes.result import LaneResult, Step
from autohotfix.pickup.probe import ports_unknown
from autohotfix.pickup.run import PickupPlan, PickupResult
from autohotfix.target.runner import TargetUnreachable

SSH_UNITS = frozenset({"ssh.service", "sshd.service"})
RECONNECT_S = 30.0


def run_stale(ctx, cfg, host: Host, store, st: RunState, runner, plan, group):
    """One stale restart: (rows, outcome, tag or None when not started, hold why)."""
    r = group[0]
    unit = next(u for u in host.units if u.name == r.name)
    try:
        before = ctx.probe(runner, unit.name)
    except Exception as e:  # noqa: BLE001 - ProbeFailed or worse: nothing was sent
        why = f"unit {unit.name}: could not probe: {getattr(e, 'reason', None) or _exc(e)}"
        return [replace(r, status="did_not_run", why=why, when=None)], "", None, None
    if before.active != "active":
        why = f"unit {unit.name} is {before.active}: not restarted"
        return [replace(r, status="did_not_run", why=why, when=None)], "", None, None
    if (unknown := ports_unknown(before, unit.ports)) is not None:  # its verify could not run
        why = f"unit {unit.name}: {unknown}"
        return [replace(r, status="did_not_run", why=why, when=None)], "", None, None
    pre = _precheck(unit)
    owner = next((t.owner for t in host.trees if unit.name in t.units), host.ssh_user)
    tag = next_tag(st)
    wrote: list[bool] = []
    held: list[str] = []

    def change() -> ChangeResult:
        record_start(store, host.id, tag, STALE, STALE, WAIVERS)
        wrote.append(True)
        plan_ = PickupPlan(unit.name, "restart", None, None,
                           None if isinstance(pre, str) else pre, "stale libraries")  # fmt: skip
        res = ctx.stale.pickup(runner, plan_, owner, before, health_for(cfg, host.id, unit.name),
                               sleep=ctx.sleep, clock=ctx.clock, ports=unit.ports)  # fmt: skip
        return _verify(ctx, runner, unit.name, res, held)

    outcome, p, hold = settle(ctx, store, st, host.id, "change_restart", STALE, r.name, tag,
                              change, wrote,
                              hold_why=lambda: held[0] if held else None)  # fmt: skip
    if outcome == "did_not_run":
        why = f"change {tag} did not run: {p.get('refused') or 'see the change row'}"
        return [replace(r, status="did_not_run", why=why, when=None)], outcome, tag, None
    return [replace(r, why=f"{r.why}; change {tag} {outcome}")], outcome, tag, hold


def _verify(ctx, runner, unit: str, res: PickupResult, held: list[str]) -> ChangeResult:
    """The pickup's result plus the SSH reconnect (ssh/sshd), the unit's state after a
    failed restart, and the re-scan of a passed one (0020). ``held`` gets the hold reason."""
    steps: list[Step] = []
    ran = res.all_checks_ran
    if res.acted and unit in SSH_UNITS:
        steps.append(_reconnect(ctx, runner))
        if not steps[-1].ok:
            held.append(f"no new SSH connection within {RECONNECT_S:g} s after restarting "
                        f"{unit}")  # fmt: skip
    if res.acted and not res.ok and not held:
        try:
            if (now := ctx.probe(runner, unit)).active != "active":
                held.append(f"unit {unit} is down after a stale-library restart")
                steps.append(Step("unit after", False, f"ActiveState={now.active}"))
        except Exception as e:  # noqa: BLE001 - unknown state of a restarted unit: hold
            held.append(f"unit {unit}: state unknown after a stale-library restart")
            steps.append(Step("unit after", False, f"could not probe: {_exc(e)}"))
            ran = False
    if res.ok and not held:
        try:
            left = ctx.stale.scan(runner).units.get(unit)
        except Exception as e:  # noqa: BLE001 - a check that could not run is never a pass
            steps.append(Step("re-scan", False, f"could not run: {getattr(e, 'reason', e)}"))
            ran = False
        else:
            bad = left and f"still maps deleted libraries after restart: {_libs(left)}"
            steps.append(Step("re-scan", not bad, bad or "no deleted library mapped"))
    if not res.acted and not res.all_checks_ran:  # the precheck could not run: nothing sent
        why = next((f"{s.name}: {s.detail}" for s in res.steps if not s.ok), "not run")
        outcome, refused = "did_not_run", why
    else:
        outcome = "passed" if res.ok and all(s.ok for s in steps) else "failed"
        refused = None
    # decision 0047: the precheck ran and refused, so the restart was never sent: failed and
    # needs-human, but marked so the breaker does not count it.
    before = outcome == "failed" and not res.acted and res.all_checks_ran and not held
    lane = LaneResult(outcome, ran, Decision("apply", "stale libraries", None, ()),
                      tuple(steps), (), ())  # fmt: skip
    return ChangeResult(outcome, ran, lane, (res,), "not_needed", (), refused, bool(held),
                        before)  # fmt: skip


def _reconnect(ctx, runner) -> Step:
    """A fresh SSH connection (every `run` is one: ControlMaster=no) must run `true`."""
    t0 = ctx.clock()
    last = "not tried"
    for _ in range(int(RECONNECT_S)):  # bounded even with a clock that does not move
        try:
            res = runner.run(["true"], timeout=10)
            if res.rc == 0 and not res.timed_out:
                return Step("ssh reconnect", True, "a new connection ran `true`")
            last = "timed out" if res.timed_out else f"rc {res.rc}"
        except TargetUnreachable:
            last = "unreachable"
        except Exception as e:  # noqa: BLE001
            last = _exc(e)
        if ctx.clock() - t0 + 1.0 > RECONNECT_S:
            break
        ctx.sleep(1.0)
    return Step("ssh reconnect", False, f"no new connection within {RECONNECT_S:g} s: {last}")
