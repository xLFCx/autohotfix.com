# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""One apt change in `run` (through `_run_os`, after the pip/npm changes); the plan rows are
`_run_apt`.

The apply_now batch, then the window row with the deploy window read again right before it
(`_run_os`). Each change writes exactly the rows `lane` writes (`settle`): `change_started`
immediately before the first write, the hold row first when the rollback is not proven
(0026), then `change_apt`. A failed apply is rolled back from the saved packages
(`rollback_apt`, decision 0028). A risky window change also verifies the services its
packages ship (`_run_apt_verify`, decision 0019): a failure there is rolled back too, and
after a proven rollback the same units are verified again on the old packages; a failure or a
check that could not run holds the host (0022, 0026; launch review r3).
A risky window change takes the host's safety net first (`_run_net.take_and_record`, 0048):
the `safety_net` row comes before `change_started`; a failed take sends nothing and is
did_not_run with `refused_before_write` (0024, 0047). After the net the window, the kill
switch, the breaker and the pause are read again (`_run_recheck`).
"""

from __future__ import annotations

from dataclasses import replace
from functools import partial

from autohotfix.apt.preview import AptPlan, AptRow
from autohotfix.config.model import Host
from autohotfix.engine import _bad_release
from autohotfix.engine._run_apt import APT, BUSY, _exc
from autohotfix.engine._run_apt_verify import reverify_units, shipped, units_before, verify_units
from autohotfix.engine._run_change import WAIVERS, RunState, next_tag, settle
from autohotfix.engine._run_net import take_and_record
from autohotfix.engine._run_recheck import recheck
from autohotfix.engine.change import ChangeResult
from autohotfix.engine.decide import Change, Decision
from autohotfix.engine.record import record_start
from autohotfix.engine.schedule import RowPlan
from autohotfix.lanes.result import LaneResult, RollbackResult, Step
from autohotfix.state.store import Store

NET_STEP = "safety net"  # apply_apt's step when on_write_start raised WriteRefused


def batch_rows(apt: AptPlan, group: list[RowPlan]) -> list[AptRow]:
    """The plan rows of a change; every row of the any-hour batch must be `auto` in the plan
    (M5): anything else raises, before any write (decisions 0029, 0036)."""
    by_name = {a.up.qualified: a for a in apt.rows}
    rows = [by_name[n] for r in group for n in r.name.split()]
    if group and group[0].status == "apply_now":
        bad = [a.up.qualified for a in rows if a.status != "auto"]
        if bad:
            raise ValueError(f"not auto in the plan, refused in the batch: {', '.join(bad)}")
    return rows


def run_apt_group(ctx, cfg, host: Host, store: Store, st: RunState, runner, plan, group):
    """One apt change (the window was read again by `_run_os.run_os_group`):
    (rows, outcome, tag, hold why)."""
    rows: list[AptRow] = []
    tag = next_tag(st)
    wrote: list[bool] = []

    def on_start() -> None:
        if group[0].status == "apply_in_window":  # a risky change: its net first (0048)
            take_and_record(ctx, store, host, plan, tag)  # raises WriteRefused: nothing sent
            recheck(ctx, store, cfg, host, st, "deploy")  # the net may have taken an hour
        record_start(store, host.id, tag, APT, APT, WAIVERS)
        wrote.append(True)

    def change() -> ChangeResult:
        rows.extend(batch_rows(plan.apt, group))  # raises before any write (M5)
        window = group[0].status == "apply_in_window"
        before = units_before(ctx, host, runner, shipped(rows) if window else ())  # raises: not run
        res = ctx.apt.apply(runner, rows, tag, on_start)
        again = partial(reverify_units, ctx, cfg, host, runner, before)  # after a rollback
        checked = verify_units(ctx, cfg, host, runner, before, res)
        return _change(ctx, runner, checked, rows, again, installed_ok=res.outcome == "passed")

    name = " ".join(r.name for r in group)
    outcome, p, hold = settle(ctx, store, st, host.id, "change_apt", APT, name, tag, change, wrote)
    if outcome == "did_not_run":
        why = f"change {tag} did not run: {p.get('refused') or 'see the change row'}"
        return (
            [replace(r, status="did_not_run", why=why, when=None) for r in group],
            outcome,
            tag,
            None,
        )
    tail = f"; change {tag} {outcome}{_bad_release.row_note(p)}"
    return [replace(r, why=f"{r.why}{tail}") for r in group], outcome, tag, hold


def _change(ctx, runner, res: LaneResult, rows: list[AptRow], reverify=None,
            installed_ok: bool = False) -> ChangeResult:  # fmt: skip
    """The apply's LaneResult as a change; a failed write is rolled back (0028, 0026).
    Ruling R1: apt has no lane decision, so one is built from the rows. ``reverify()`` ->
    (ok, ran, steps): after a PROVEN package rollback, the units checked again on the old
    packages (launch review r3, decision 0022); not ok or not run holds the host (0026).
    ``installed_ok``: the apply itself passed, before the shipped units were verified; with
    the proven package state (`restored`) it says whether the new versions are the evidenced
    cause (decision 0082)."""
    changes = tuple(Change(a.up.qualified, a.up.old, a.up.new) for a in rows)
    lane = replace(res, decision=Decision("apply", "apt", None, changes))
    if res.outcome == "did_not_run":
        bad = next((s for s in res.steps if not s.ok), Step("apply", False, "no reason given"))
        why = BUSY if "lock is held" in bad.detail else f"{bad.name}: {bad.detail}"
        net = bad.name == NET_STEP and not (res.install_sent or res.write_sent)  # 0047
        return ChangeResult("did_not_run", res.all_checks_ran, lane, (), "not_needed", (), why,
                            False, refused_before_write=net)  # fmt: skip
    if res.outcome == "passed" or not (res.install_sent or res.write_sent):
        return ChangeResult(res.outcome, res.all_checks_ran, lane, (), "not_needed", (), None,
                            False)  # fmt: skip
    cause = next((f"{s.name}: {s.detail}" for s in res.steps if not s.ok), "apply failed")
    try:
        rb = ctx.apt.rollback(runner, res)  # the in-memory result: it holds the snapshot
    except Exception as e:  # noqa: BLE001 - never raises; an unproven rollback holds (0026)
        rb = RollbackResult(False, False, (Step("rollback", False, _exc(e)),))
    steps = (Step("cause", True, cause), *rb.steps)
    ran = res.all_checks_ran and rb.all_checks_ran
    ok = rb.ok
    if ok and reverify is not None:  # an unknown package state is never probed again (0046)
        try:
            ok, again_ran, again = reverify()
        except Exception as e:  # noqa: BLE001 - never raises after a write; holds (0026)
            ok, again_ran, again = False, False, (Step("after rollback: verify", False, _exc(e)),)
        steps, ran = (*steps, *again), ran and again_ran
    return ChangeResult("failed", ran, lane, (), "ok" if ok else "failed", steps, None,
                        not ok, installed_ok=installed_ok,
                        restored=rb.ok is True and rb.all_checks_ran is True)  # fmt: skip
