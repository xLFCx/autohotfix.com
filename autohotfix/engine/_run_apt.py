# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""apt in `run` (engine/run.py): the plan rows of one host and its apt changes.

`plan_apt` (inside the host lock, after the pip/npm plan): the index refresh, simulate and
classification of `apt.preview.apt_plan`, mapped to run rows (tree ``"apt"``, name the
package as apt printed it). `AptBusy` / `AptProbeFailed` (or any error) are one did_not_run
row for apt on the host. Candidates (auto, risky) are keyed for `mark_seen`; the admissible
ones go into the host's ONE `place()` call (ruling R2), so a risky row shares the
one-disruptive-change-per-run cap with pip/npm restarts (decisions 0029, 0030):
- auto: admissible, not disruptive; all of them are ONE change (one `change_apt` row);
- risky (0036): admissible and disruptive only with `hypervisor.pre_risky: "none"` and a
  rollback copy (0028); otherwise needs_you with why;
- reboot_work (0035), refused (excluded, origin switched off), needs_you (held back, new or
  removed packages), wait (phased update): final rows.
An open needs-human result on (host, "apt") makes the candidates needs_human (0023).

`run_os_group` (from `_run_change.run_changes`, after the pip/npm changes): the apply_now
batch, then the window row with the deploy window read again right before it. Each change
writes exactly the rows `lane` writes (`settle`): `change_started` immediately before the
first write, the hold row first when the rollback is not proven (0026), then `change_apt`.
A failed apply is rolled back from the saved packages (`rollback_apt`, decision 0028).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime

from autohotfix.apt.apply import apply_apt
from autohotfix.apt.preview import AptPlan, AptRow, apt_plan
from autohotfix.apt.probe import AptBusy, AptProbeFailed
from autohotfix.apt.rollback import rollback_apt
from autohotfix.config.model import Config, Host
from autohotfix.config.window import in_window, next_window_start
from autohotfix.engine._run_change import WAIVERS, RunState, next_tag, settle
from autohotfix.engine.change import ChangeResult
from autohotfix.engine.decide import Change, Decision
from autohotfix.engine.record import record_start
from autohotfix.engine.schedule import RowPlan, Status
from autohotfix.lanes.result import LaneResult, RollbackResult, Step
from autohotfix.state.needs_human import open_needs_human
from autohotfix.state.store import Store

APT = "apt"
OS_TREES = (APT, "stale")  # halt on failure covers both (scope note); stale joins in Task 7
BUSY = "apt is busy (another package manager is running)"
NO_NET = "risky apt change needs a safety net; set hypervisor.pre_risky"


@dataclass(frozen=True)
class AptFns:
    """The apt functions `run` calls (`RunCtx.apt`); tests inject fakes."""

    plan: Callable[..., AptPlan] = apt_plan
    apply: Callable[..., LaneResult] = apply_apt
    rollback: Callable[..., RollbackResult] = rollback_apt


def _exc(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:300]


def _iso(dt: datetime | None) -> str | None:
    return None if dt is None else dt.astimezone(UTC).isoformat(timespec="seconds")


def _host_row(host: str, status: Status, why: str) -> RowPlan:
    return RowPlan(host, APT, "", None, None, status, why, None)


def _row(host: str, a: AptRow, status: Status, why: str) -> RowPlan:
    return RowPlan(host, APT, a.up.qualified, a.up.old or None, a.up.new or None, status, why,
                   None)  # fmt: skip


def _risky(host: Host, a: AptRow) -> tuple[Status, str]:
    """(apply_in_window, why) when risky work may be automatic, else (needs_you, why)."""
    hv = host.hypervisor
    if hv is None:
        return "needs_you", f"{a.why}; {NO_NET} (decision 0036)"
    if hv.pre_risky != "none":
        return "needs_you", f"{a.why}; safety net {hv.pre_risky} is not built yet (plan 7)"
    if not a.rollback_deb:
        return "needs_you", f"{a.why}; no way back without a rollback copy (decision 0028)"
    return "apply_in_window", a.why


def plan_apt(
    ctx, cfg: Config, host: Host, store: Store, st: RunState, runner, now: datetime
) -> tuple[list[RowPlan], list[tuple[RowPlan, bool]], AptPlan | None]:
    """(final rows, admissible (row, disruptive) pairs for `place`, the plan or None)."""
    if not host.apt.enabled:
        return [], [], None
    try:
        nh = [n for n in open_needs_human(store) if n.host == host.id and n.tree == APT]
    except Exception as e:  # noqa: BLE001 - cannot prove nothing is open: no more writes
        st.stop = ("did_not_run", f"cannot read the needs-human list: {_exc(e)}")
        return [_host_row(host.id, *st.stop)], [], None
    try:
        plan: AptPlan = ctx.apt.plan(runner, host)
    except AptBusy:
        return [_host_row(host.id, "did_not_run", BUSY)], [], None
    except AptProbeFailed as e:
        return [_host_row(host.id, "did_not_run", f"apt probe failed: {e.reason}")], [], None
    except Exception as e:  # noqa: BLE001 - a read that did not complete: did_not_run
        return [_host_row(host.id, "did_not_run", f"apt plan failed: {_exc(e)}")], [], None
    blocked = (
        f"open needs-human result {nh[-1].tag} since {nh[-1].at}: ack it first (decision 0023)"
        if nh
        else None
    )
    rows: list[RowPlan] = []
    admissible: list[tuple[RowPlan, bool]] = []
    for a in plan.rows:
        if a.status in ("auto", "risky") and blocked:
            rows.append(_row(host.id, a, "needs_human", blocked))
        elif a.status == "auto":
            admissible.append((_row(host.id, a, "apply_now", "no restart needed"), False))
        elif a.status == "risky":
            status, why = _risky(host, a)
            if status == "apply_in_window":
                admissible.append((_row(host.id, a, status, why), True))
            else:
                rows.append(_row(host.id, a, status, why))
        elif a.status == "reboot_work":
            rows.append(_row(host.id, a, "reboot_work", f"{a.why} (decision 0035)"))
        elif a.status in ("excluded", "origin_off"):
            rows.append(_row(host.id, a, "refused", a.why))
        elif a.status == "deferred":
            rows.append(_row(host.id, a, "wait", "phased update not offered to this host yet"))
        else:  # held_back, new: apt would not do it on its own; a person decides
            rows.append(_row(host.id, a, "needs_you", a.why))
    return rows, admissible, plan


def plan_into(ctx, cfg: Config, host: Host, store: Store, st: RunState, runner, now, plan):
    """Add the host's apt rows to its `HostPlan` (`_run_host._locked`, before `place`)."""
    if not host.apt.enabled:
        return
    if plan.failed:  # the host's state is suspect: not even the index refresh (0015)
        why = "not read: an earlier preview on this host changed the target (decision 0015)"
        plan.rows.append(_host_row(host.id, "did_not_run", why))
        plan.carry_trees.add(APT)
        return
    rows, admissible, plan.apt = plan_apt(ctx, cfg, host, store, st, runner, now)
    plan.rows += rows
    plan.admissible += admissible
    if plan.apt is None:  # did not run: keep the waiting-since of every apt key (0030)
        plan.carry_trees.add(APT)
        return
    cands = [r for r in rows if r.status == "needs_human"] + [r for r, _ in admissible]
    plan.keys += [(host.id, APT, r.name) for r in cands]
    step = asdict(plan.apt.refreshed)
    plan.evidence.append(("apt_index_refresh", {"tree": APT, "step": step,
                                                "pve_node": plan.apt.pve_node}))  # fmt: skip


def os_groups(placed: list[RowPlan]) -> list[list[RowPlan]]:
    """The apt changes in run order: the apply_now batch (one change), then the window row."""
    now_rows = [r for r in placed if r.tree == APT and r.status == "apply_now"]
    window = [[r] for r in placed if r.tree == APT and r.status == "apply_in_window"]
    return ([now_rows] if now_rows else []) + window


def run_os_group(ctx, cfg, host: Host, store: Store, st: RunState, runner, plan, group):
    """One apt change: (rows, outcome, tag or None when not started, hold why)."""
    if group[0].status == "apply_in_window" and not in_window(host.windows, "deploy", ctx.now()):
        when = _iso(next_window_start(host.windows, "deploy", ctx.now()))
        why = "the deploy window closed before this change (decision 0029)"
        return (
            [replace(r, status="outside_window", why=why, when=when) for r in group],
            "",
            None,
            None,
        )
    by_name = {a.up.qualified: a for a in plan.apt.rows}
    rows = [by_name[r.name] for r in group]
    tag = next_tag(st)
    wrote: list[bool] = []

    def on_start() -> None:
        record_start(store, host.id, tag, APT, APT, WAIVERS)
        wrote.append(True)

    def change() -> ChangeResult:
        return _change(ctx, runner, ctx.apt.apply(runner, rows, tag, on_start), rows)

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
    return [replace(r, why=f"{r.why}; change {tag} {outcome}") for r in group], outcome, tag, hold


def _change(ctx, runner, res: LaneResult, rows: list[AptRow]) -> ChangeResult:
    """The apply's LaneResult as a change; a failed write is rolled back (0028, 0026).
    Ruling R1: apt has no lane decision, so one is built from the rows."""
    changes = tuple(Change(a.up.qualified, a.up.old, a.up.new) for a in rows)
    lane = replace(res, decision=Decision("apply", "apt", None, changes))
    if res.outcome == "did_not_run":
        bad = next((s for s in res.steps if not s.ok), Step("apply", False, "no reason given"))
        why = BUSY if "lock is held" in bad.detail else f"{bad.name}: {bad.detail}"
        return ChangeResult("did_not_run", res.all_checks_ran, lane, (), "not_needed", (), why,
                            False)  # fmt: skip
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
    return ChangeResult("failed", ran, lane, (), "ok" if rb.ok else "failed", steps, None,
                        not rb.ok)  # fmt: skip
