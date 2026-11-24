# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Stale-library restarts in `run` (decisions 0037, 0018, 0019): plan rows and the change.

Plan (`plan_stale`, inside the host lock, after the apt plan and before ANY write): one
read-only scan (`stale.detect.stale_units`), each unit classified (`stale.classify`) into
rows of tree ``"stale"``, name the unit, why naming at most 3 deleted libraries:
- restart: admissible and ALWAYS disruptive (a graceful reload keeps the old libraries,
  0018), key (host, "stale", unit); a unit with no precheck is refused (0016);
- reboot_work (core and Proxmox services) and refused (pickup never) are final rows;
- not in config, and a process outside any service: needs_you.
`StaleProbeFailed` (or any error) is one did_not_run row; its keys keep their first-seen
time (0030). An open needs-human result on (host, "stale") makes candidates needs_human.

Two scans, because placement comes before execution: `place()` gives out the host's ONE
disruptive slot from the plan scan, taken before this run's apt batch. When that batch runs
and passes, `rescan_rows` scans again right after it: a unit newly stale from it gets a row
for the NEXT run (`queued` in the window, else `outside_window`), never this run's slot. A
placed stale row runs after the apt window row (`_run_os.os_groups`).

The change itself is `_run_stale_change.run_stale`.
"""

from __future__ import annotations

import shlex
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime

from autohotfix.apt.probe import pve_node
from autohotfix.config.model import Host, Unit
from autohotfix.config.window import in_window, next_window_start
from autohotfix.engine._run_change import RunState
from autohotfix.engine.schedule import QUEUE_RETRY, RowPlan, Status
from autohotfix.pickup.run import PickupResult, run_pickup
from autohotfix.stale.classify import classify_unit
from autohotfix.stale.detect import StaleProbeFailed, StaleScan, stale_units
from autohotfix.state.needs_human import open_needs_human

STALE = "stale"


@dataclass(frozen=True)
class StaleFns:
    """The stale functions `run` calls (`RunCtx.stale`); tests inject fakes."""

    scan: Callable[..., StaleScan] = stale_units
    pickup: Callable[..., PickupResult] = run_pickup
    pve_node: Callable[..., bool] = pve_node


@dataclass(frozen=True)
class StaleSeen:
    """What the plan scan saw, for the re-scan after the apt batch."""

    pve_node: bool
    blocked: str | None
    units: frozenset[str]
    orphans: frozenset[tuple[int, str]]


def _exc(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:300]


def _iso(dt: datetime | None) -> str | None:
    return None if dt is None else dt.astimezone(UTC).isoformat(timespec="seconds")


def _row(host: str, name: str, status: Status, why: str, when=None) -> RowPlan:
    return RowPlan(host, STALE, name, None, None, status, why, when)


def _libs(paths: tuple[str, ...]) -> str:
    more = f" +{len(paths) - 3} more" if len(paths) > 3 else ""
    return "holds deleted " + ", ".join(paths[:3]) + more


def _precheck(u: Unit) -> tuple[str, ...] | str:
    """The unit's precheck split as the pickup code splits it, or why it cannot be used."""
    if u.precheck is None:
        return f"{u.name} has no precheck (decision 0016)"
    try:
        argv = tuple(shlex.split(u.precheck))
    except ValueError as e:
        return f"{u.name}: precheck does not split: {e}"
    return argv or f"{u.name}: precheck is empty"


def _classify(host: Host, scan: StaleScan, seen: StaleSeen):
    """(final rows, admissible rows) for every unit and orphan not already in ``seen``."""
    units = {u.name: u for u in host.units}
    rows: list[RowPlan] = []
    adm: list[RowPlan] = []
    for unit, paths in scan.units.items():
        if unit in seen.units:
            continue
        libs = _libs(paths)
        c = classify_unit(unit, units, seen.pve_node)
        if c == "reboot_work":
            rows.append(_row(host.id, unit, c, f"core service: needs a reboot; {libs} "
                                               "(decision 0037)"))  # fmt: skip
        elif c == "never":
            rows.append(_row(host.id, unit, "refused", f"pickup is never; {libs}"))
        elif c == "not_in_config":
            why = f"unit not in config: add it with a pickup to have it restarted; {libs}"
            rows.append(_row(host.id, unit, "needs_you", why))
        elif seen.blocked:
            rows.append(_row(host.id, unit, "needs_human", seen.blocked))
        elif isinstance(pre := _precheck(units[unit]), str):
            rows.append(_row(host.id, unit, "refused", f"{pre}; {libs}"))
        else:
            adm.append(_row(host.id, unit, "apply_in_window", libs))
    for pid, comm in scan.orphans:
        if (pid, comm) in seen.orphans:
            continue
        if pid == 1:
            why = "pid 1 holds a deleted library: needs systemctl daemon-reexec or a reboot"
            rows.append(_row(host.id, comm, "reboot_work", f"{why} (decision 0037)"))
        else:
            why = f"process {comm} ({pid}) is not in a service; restart or stop it by hand"
            rows.append(_row(host.id, comm, "needs_you", why))
    return rows, adm


def plan_stale(ctx, host: Host, store, st: RunState, runner, plan) -> None:
    """Add the host's stale rows to its `HostPlan` (before `place`)."""

    def not_run(why: str) -> None:
        plan.rows.append(_row(host.id, "", "did_not_run", why))
        plan.carry_trees.add(STALE)  # keep the waiting-since of every stale key (0030)

    if st.stop is not None:
        return not_run(st.stop[1])
    if plan.failed:
        return not_run("not read: an earlier preview on this host changed the target "
                       "(decision 0015)")  # fmt: skip
    try:
        nh = [n for n in open_needs_human(store) if n.host == host.id and n.tree == STALE]
    except Exception as e:  # noqa: BLE001 - cannot prove nothing is open: no more writes
        st.stop = ("did_not_run", f"cannot read the needs-human list: {_exc(e)}")
        return not_run(st.stop[1])
    blocked = (
        f"open needs-human result {nh[-1].tag} since {nh[-1].at}: ack it first (decision 0023)"
        if nh
        else None
    )
    try:
        pve = plan.apt.pve_node if plan.apt is not None else ctx.stale.pve_node(runner)
    except Exception as e:  # noqa: BLE001 - AptProbeFailed or worse: core list unknown
        return not_run(f"cannot tell whether this is a Proxmox node: {_exc(e)}")
    try:
        scan = ctx.stale.scan(runner)
    except StaleProbeFailed as e:
        return not_run(f"stale-library probe failed: {e.reason} (decision 0021)")
    except Exception as e:  # noqa: BLE001 - a read that did not complete: did_not_run
        return not_run(f"stale-library probe failed: {_exc(e)} (decision 0021)")
    plan.stale = StaleSeen(pve, blocked, frozenset(scan.units), frozenset(scan.orphans))
    rows, adm = _classify(host, scan, StaleSeen(pve, blocked, frozenset(), frozenset()))
    plan.rows += rows
    plan.admissible += [(r, True) for r in adm]  # a restart is always disruptive (0018)
    for r in adm:
        plan.notes[(host.id, STALE, r.name)] = r.why  # place() rewrites why: keep the libs
    plan.keys += [(host.id, STALE, r.name) for r in [*rows, *adm]
                  if r.status in ("needs_human", "apply_in_window")]  # fmt: skip
    return None


def rescan_rows(ctx, host: Host, runner, plan) -> list[RowPlan]:
    """After a passed apt batch: rows for units the batch made stale, for the NEXT run."""
    if plan.stale is None:
        return []
    try:
        scan = ctx.stale.scan(runner)
    except Exception as e:  # noqa: BLE001 - StaleProbeFailed or worse
        why = getattr(e, "reason", None) or _exc(e)
        return [_row(host.id, "", "did_not_run", f"re-scan after the apt batch failed: {why}; "
                     "the next run scans again (decision 0021)")]  # fmt: skip
    rows, adm = _classify(host, scan, plan.stale)
    now = ctx.now()
    nxt = "one disruptive change per host per run, the slot is taken (decision 0030)"
    for r in adm:
        why = f"{r.why}; stale after this run's apt batch; {nxt}"
        if in_window(host.windows, "deploy", now):
            rows.append(replace(r, status="queued", why=why, when=_iso(now + QUEUE_RETRY)))
        else:
            when = _iso(next_window_start(host.windows, "deploy", now))
            rows.append(replace(r, status="outside_window", why=why, when=when))
    return rows
