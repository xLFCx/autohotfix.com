# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""When each pending apt update (host, package, candidate version) was first seen in watch
mode, and the rule that says unattended-upgrades has had its chance (decision 0080 r3).

Separate from `row_seen` (the 0030 fair-queue clock): nothing here touches it."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime, timedelta

from autohotfix.apt.mode import AptMode
from autohotfix.state.store import Store

Pair = tuple[str, str]
SLACK = timedelta(hours=1)  # the timer's random delay
NO_TIMER = timedelta(hours=48)  # the timer value cannot be read


def _iso(dt: datetime) -> str:
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    return dt.astimezone(UTC).isoformat(timespec="microseconds")


def touch(store: Store, host_id: str, rows: Iterable[Pair], now: datetime) -> dict[Pair, datetime]:
    """Record `rows` ((name, candidate version) pairs of `host_id`) as pending; return each
    pair's first_seen. Missing pairs get `now`; the host's stored pairs not in `rows` are
    deleted, so a new candidate version starts a fresh clock. One transaction."""
    pairs = list(dict.fromkeys(rows))
    stamp = _iso(now)
    with store.transaction() as c:
        for name, version in pairs:
            c.execute(
                "INSERT OR IGNORE INTO apt_seen (host_id, name, version, first_seen) "
                "VALUES (?, ?, ?, ?)",
                (host_id, name, version, stamp),
            )
        keep = set(pairs)
        for name, version in c.execute(
            "SELECT name, version FROM apt_seen WHERE host_id = ?", (host_id,)
        ).fetchall():
            if (name, version) not in keep:
                c.execute(
                    "DELETE FROM apt_seen WHERE host_id = ? AND name = ? AND version = ?",
                    (host_id, name, version),
                )
        return {
            (n, v): datetime.fromisoformat(f)
            for n, v, f in c.execute(
                "SELECT name, version, first_seen FROM apt_seen WHERE host_id = ?", (host_id,)
            )
        }


def overdue(first: datetime, mode: AptMode, now: datetime) -> bool:
    """unattended-upgrades has had its chance: its timer ran after `first` + 1 h, or the
    timer cannot be read and `first` is more than 48 h old."""
    if mode.last_run is not None:
        return mode.last_run > first + SLACK
    return now - first > NO_TIMER


def recorded(store: Store, host_id: str) -> dict[Pair, datetime]:
    """The host's recorded (name, candidate version) -> first_seen. A plain read, no
    transaction, so it works on a read-only store (`notify` derives alerts on one)."""
    rows = store._conn.execute(
        "SELECT name, version, first_seen FROM apt_seen WHERE host_id = ?", (host_id,)
    ).fetchall()
    return {(n, v): datetime.fromisoformat(f) for n, v, f in rows}
