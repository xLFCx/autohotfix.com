# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The pure run planner: row statuses, the deploy-window gate and the fair queue.

Decisions 0029 (disruptive work only in the approved window), 0030 (one disruptive pickup
per host per run, oldest first, 72 h waiters first), 0039 (every row says why and when).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Literal

from autohotfix.config.model import Host
from autohotfix.config.window import in_window, next_window_start

Status = Literal[
    "apply_now",
    "apply_in_window",
    "queued",
    "outside_window",
    "wait",
    "major",
    "refused",
    "held",
    "held_upstream",  # waits on upstream: a pin, or no fixed release yet (decision 0081)
    "paused",
    "needs_human",
    "needs_you",  # a person must act; why says what (neither of these two is did_not_run)
    "reboot_work",  # left for the reboot plan (decision 0035)
    "watch",  # a host under watch: waits for sign-off (decision 0058); never did_not_run
    "apt_watch",  # unattended-upgrades or config owns apt installs (0080 r3); never admissible
    "apt_busy",  # the host's package system was busy: a quiet skip (0080 r4); in no board list
    "lock_busy",
    "kill_switch",
    "breaker",
    "did_not_run",
]

STARVED = timedelta(hours=72)
QUEUE_RETRY = timedelta(hours=1)


@dataclass(frozen=True)
class RowPlan:
    host: str
    tree: str
    name: str
    installed: str | None
    target: str | None
    status: Status
    why: str
    when: str | None  # ISO UTC of the next eligible instant, or None
    vulns: tuple[str, ...] = ()  # sorted vulnerability labels (decision 0065 r1)
    unfixed: tuple[str, ...] = ()  # sorted labels of those with no fixed release (0081)


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat(timespec="seconds")


def order_disruptive(rows: Sequence[tuple[RowPlan, datetime]], now: datetime) -> list[RowPlan]:
    """Rows waiting 72 h or more first (oldest first), then the rest oldest first."""
    cutoff = now - STARVED

    def key(item: tuple[RowPlan, datetime]):
        row, seen = item
        return (seen > cutoff, seen, row.tree, row.name)

    return [r for r, _ in sorted(rows, key=key)]


def place(
    host: Host, admissible: Sequence[tuple[RowPlan, bool, datetime]], now: datetime
) -> list[RowPlan]:
    """Give each admissible row its status. Disruptive = needs a restart/reload (decision 0029)."""
    out: list[RowPlan] = []
    disruptive: list[tuple[RowPlan, datetime]] = []
    for row, is_disruptive, seen in admissible:
        if is_disruptive:
            disruptive.append((row, seen))
        else:
            out.append(replace(row, status="apply_now", why="no restart needed", when=None))
    if not disruptive:
        return out
    if in_window(host.windows, "deploy", now):
        first, *rest = order_disruptive(disruptive, now)
        out.append(
            replace(first, status="apply_in_window", why="inside the deploy window", when=None)
        )
        retry = _iso(now + QUEUE_RETRY)
        out.extend(
            replace(
                r,
                status="queued",
                why="one disruptive pickup per host per run (decision 0030)",
                when=retry,
            )
            for r in rest
        )
        return out
    nxt = next_window_start(host.windows, "deploy", now)
    why = (
        "no deploy window configured (decision 0029)"
        if nxt is None
        else "outside the deploy window (decision 0029)"
    )
    when = None if nxt is None else _iso(nxt)
    out.extend(replace(r, status="outside_window", why=why, when=when) for r, _ in disruptive)
    return out
