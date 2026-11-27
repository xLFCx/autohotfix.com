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
- risky (0036): admissible and disruptive only with a rollback copy (0028) and either
  `hypervisor.pre_risky: "none"` or a net that can be taken (0048, `_run_net`); otherwise
  needs_you with why (did_not_run when the hypervisor or its credentials cannot be read).
  A risky change set (`AptRow.group`, rows apt upgrades together, C1) is ONE row (names
  space-joined) and ONE slot, and every member needs a rollback copy;
- reboot_work (0035), refused (excluded, origin switched off), needs_you (held back, new or
  removed packages, a change set pulling in a non-candidate: pulls_in), wait (phased
  update): final rows.
An open needs-human result on (host, "apt") makes the candidates needs_human (0023).
apt plans at most every 3 h per host (I4), and once per deploy-window opening (R3).

The changes themselves (the apply_now batch, then the window row): `_run_apt_change`.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta

from autohotfix.apt.apply import apply_apt
from autohotfix.apt.preview import AptPlan, AptRow, apt_plan
from autohotfix.apt.probe import AptBusy, AptProbeFailed
from autohotfix.apt.rollback import rollback_apt
from autohotfix.config.model import Config, Host
from autohotfix.config.window import next_window_start, window_opened
from autohotfix.engine._run_change import RunState
from autohotfix.engine._run_net import net_plan_for
from autohotfix.engine.schedule import RowPlan, Status
from autohotfix.lanes.result import LaneResult, RollbackResult
from autohotfix.pickup.run import PickupResult, run_pickup
from autohotfix.state.needs_human import open_needs_human
from autohotfix.state.store import Store

APT = "apt"
BUSY = "apt is busy (another package manager is running)"
NO_NET = "risky apt change needs a safety net; set hypervisor.pre_risky"
EVERY = timedelta(hours=3)  # spec section 7: apt every 3 h (stale detection stays hourly)
REFRESH = "apt_index_refresh"


@dataclass(frozen=True)
class AptFns:
    """The apt functions `run` calls (`RunCtx.apt`); tests inject fakes."""

    plan: Callable[..., AptPlan] = apt_plan
    apply: Callable[..., LaneResult] = apply_apt
    rollback: Callable[..., RollbackResult] = rollback_apt
    pickup: Callable[..., PickupResult] = run_pickup  # the unit verify of a risky change (I1)


def _exc(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:300]


def _host_row(host: str, status: Status, why: str) -> RowPlan:
    return RowPlan(host, APT, "", None, None, status, why, None)


def _row(host: str, a: AptRow, status: Status, why: str) -> RowPlan:
    return RowPlan(host, APT, a.up.qualified, a.up.old or None, a.up.new or None, status, why,
                   None)  # fmt: skip


def _set_row(host: str, members: list[AptRow], status: Status, why: str) -> RowPlan:
    """One row for a change set (C1): the names, installed and target versions space-joined."""
    if len(members) == 1:
        return _row(host, members[0], status, why)
    return RowPlan(host, APT, " ".join(a.up.qualified for a in members),
                   " ".join(a.up.old for a in members), " ".join(a.up.new for a in members),
                   status, why, None)  # fmt: skip


def _risky(ctx, cfg: Config, host: Host, runner, hp, members: list[AptRow], store: Store):
    """(apply_in_window, why) when risky work may be automatic, else (needs_you or
    did_not_run, why). A net (0048) is planned once per host pass (`_run_net`)."""
    hv = host.hypervisor
    why = "; ".join(dict.fromkeys(a.why for a in members))[:300]
    if hv is None:
        return "needs_you", f"{why}; {NO_NET} (decision 0036)"
    if bare := [a.up.qualified for a in members if not a.rollback_deb]:
        return "needs_you", (f"{why}; no way back without a rollback copy of "
                             f"{', '.join(bare)} (decision 0028)")  # fmt: skip
    if hv.pre_risky != "none":
        net = net_plan_for(ctx, cfg, host, runner, hp, store)
        if isinstance(net, tuple):
            return net[0], f"{why}; {net[1]}"
        if not net.ok:
            return "needs_you", f"{why}; safety net {net.kind}: {net.why} (decision 0048)"
    return "apply_in_window", why


def last_refresh(store: Store, host_id: str) -> datetime | None:
    """The run time of the host's last recorded index refresh (its payload ``at``, else the
    row's own time), or None when there is none. Raises when it cannot be read."""
    for row in reversed(store.ledger(host_id)):
        if row.kind == REFRESH:
            at = datetime.fromisoformat(row.payload.get("at") or row.at)
            if at.tzinfo is None:
                raise ValueError(f"{REFRESH} row {row.id}: time without a zone")
            return at
    return None


def _cadence(store: Store, host: Host, now: datetime) -> RowPlan | None:
    """A row when apt must not plan this run (I4), else None. R3: inside a deploy window
    with no index refresh since it opened, apt plans whatever the 3 h say, so a window
    shorter than 3 h still gets a (risky) plan once per opening. Fails closed."""
    try:
        last = last_refresh(store, host.id)
        opened = window_opened(host.windows, "deploy", now)
        nxt_window = next_window_start(host.windows, "deploy", now)
    except Exception as e:  # noqa: BLE001 - cannot tell when apt last ran: do not plan
        return _host_row(host.id, "did_not_run", f"cannot read the last apt index refresh: "
                         f"{_exc(e)} (decision 0021)")  # fmt: skip
    if last is None or now >= last + EVERY or (opened is not None and last < opened):
        return None
    nxt = last + EVERY
    if nxt_window is not None and nxt_window < nxt:  # the next opening plans (R3)
        nxt = nxt_window
    why = (f"apt runs every 3 h and once per deploy window; last index refresh "
           f"{last.astimezone(UTC).isoformat(timespec='seconds')}")  # fmt: skip
    when = nxt.astimezone(UTC).isoformat(timespec="seconds")
    return RowPlan(host.id, APT, "", None, None, "wait", why, when)


def plan_apt(
    ctx, cfg: Config, host: Host, store: Store, st: RunState, runner, now: datetime, hp
) -> tuple[list[RowPlan], list[tuple[RowPlan, bool]], AptPlan | None]:
    """(final rows, admissible (row, disruptive) pairs for `place`, the plan or None)."""
    if not host.apt.enabled:
        return [], [], None
    try:
        nh = [n for n in open_needs_human(store) if n.host == host.id and n.tree == APT]
    except Exception as e:  # noqa: BLE001 - cannot prove nothing is open: no more writes
        st.stop = ("did_not_run", f"cannot read the needs-human list: {_exc(e)}")
        return [_host_row(host.id, *st.stop)], [], None
    if (gated := _cadence(store, host, now)) is not None:
        return [gated], [], None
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
    by_tok = {a.up.qualified: a for a in plan.rows}
    done: set[tuple[str, ...]] = set()
    for a in plan.rows:
        if a.status in ("auto", "risky") and blocked:
            rows.append(_row(host.id, a, "needs_human", blocked))
        elif a.status == "auto":
            admissible.append((_row(host.id, a, "apply_now", "no restart needed"), False))
        elif a.status == "risky":  # a change set (C1) is ONE row and ONE disruptive slot
            if a.group:
                if a.group in done:
                    continue
                done.add(a.group)
            members = [by_tok[t] for t in a.group] if a.group else [a]
            status, why = _risky(ctx, cfg, host, runner, hp, members, store)
            if status == "apply_in_window":
                admissible.append((_set_row(host.id, members, status, why), True))
            else:
                rows.append(_set_row(host.id, members, status, why))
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
    rows, admissible, plan.apt = plan_apt(ctx, cfg, host, store, st, runner, now, plan)
    plan.rows += rows
    plan.admissible += admissible
    if plan.apt is None:  # did not run: keep the waiting-since of every apt key (0030)
        plan.carry_trees.add(APT)
        return
    cands = [r for r in rows if r.status == "needs_human"] + [r for r, _ in admissible]
    plan.carry_keys |= {(host.id, APT, r.name) for r in rows if r.status == "did_not_run"}
    plan.keys += [(host.id, APT, r.name) for r in cands]
    step = asdict(plan.apt.refreshed)
    at = now.astimezone(UTC).isoformat(timespec="seconds")  # the cadence clock (I4)
    plan.evidence.append((REFRESH, {"tree": APT, "step": step, "at": at,
                                    "pve_node": plan.apt.pve_node}))  # fmt: skip


def apt_groups(placed: list[RowPlan]) -> list[list[RowPlan]]:
    """The apt changes in run order: the apply_now batch (one change), then the window row."""
    now_rows = [r for r in placed if r.tree == APT and r.status == "apply_now"]
    window = [[r] for r in placed if r.tree == APT and r.status == "apply_in_window"]
    return ([now_rows] if now_rows else []) + window
