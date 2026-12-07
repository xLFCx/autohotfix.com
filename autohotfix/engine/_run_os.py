# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The OS trees of one host in `run`: apt (`_run_apt`) and stale restarts (`_run_stale`).

`plan_into` adds both to the host's plan before its ONE `place()` call (`_run_host`): apt
first, then the stale scan (read-only, before any write). `OS` is handed to
`_run_change.run_changes`, which runs the OS groups after the pip/npm rows, in this order:
the apt batch (apply_now), the apt window row, the stale window row; at most one of the
last two exists, as `place()` gives out one disruptive slot per host (decision 0030). Every
window row reads the deploy window again right before it starts (0029). After an apt batch
that passed with every check, the stale scan runs again (`_run_stale.rescan_rows`). The
stale change itself is `_run_stale_change.run_stale`.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC

from autohotfix.config.window import in_window, next_window_start
from autohotfix.engine import _run_progress
from autohotfix.engine._run_apt import APT, apt_groups
from autohotfix.engine._run_apt import plan_into as plan_apt_into
from autohotfix.engine._run_apt_change import run_apt_group
from autohotfix.engine._run_reboot_plan import plan_reboot
from autohotfix.engine._run_stale import STALE, plan_stale, rescan_rows
from autohotfix.engine._run_stale_change import run_stale
from autohotfix.engine._run_watch import rescanned
from autohotfix.engine.schedule import RowPlan

OS_TREES = (APT, STALE)


def plan_into(ctx, cfg, host, store, st, runner, now, plan) -> None:
    _run_progress.note(ctx, host.id, "apt")  # decision 0081 r1
    plan_apt_into(ctx, cfg, host, store, st, runner, now, plan)
    _run_progress.note(ctx, host.id, "os")
    plan_stale(ctx, host, store, st, runner, plan)
    plan_reboot(
        ctx, cfg, host, store, st, runner, plan, now
    )  # reasons: apt + stale reboot_work, facts


def os_groups(placed: list[RowPlan]) -> list[list[RowPlan]]:
    """apt batch, apt window row, then the stale window row."""
    return apt_groups(placed) + [
        [r] for r in placed if r.tree == STALE and r.status == "apply_in_window"
    ]


def run_os_group(ctx, cfg, host, store, st, runner, plan, group):
    """One OS change: (rows, outcome, tag or None when not started, hold why)."""
    now = ctx.now()
    if group[0].status == "apply_in_window" and not in_window(host.windows, "deploy", now):
        nxt = next_window_start(host.windows, "deploy", now)
        when = None if nxt is None else nxt.astimezone(UTC).isoformat(timespec="seconds")
        why = "the deploy window closed before this change (decision 0029)"
        return (
            [replace(r, status="outside_window", why=why, when=when) for r in group],
            "",
            None,
            None,
        )
    if group[0].tree == STALE:
        return run_stale(ctx, cfg, host, store, st, runner, plan, group)
    rows, outcome, tag, hold = run_apt_group(ctx, cfg, host, store, st, runner, plan, group)
    batch = group[0].status == "apply_now"
    if batch and outcome == "passed" and st.changes and st.changes[-1].all_checks_ran:
        rows = rows + rescanned(host, rescan_rows(ctx, host, runner, plan))  # 0058: watch
    return rows, outcome, tag, hold


@dataclass(frozen=True)
class OsOps:
    """What `run_changes` needs of the OS trees (handed in: no import cycle)."""

    trees: tuple[str, ...]
    groups: Callable[[list[RowPlan]], list[list[RowPlan]]]
    run: Callable


OS = OsOps(OS_TREES, os_groups, run_os_group)
