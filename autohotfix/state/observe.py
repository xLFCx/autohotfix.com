# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Observation state: hourly aggregates, cursors, per-host sampling state (decision 0056)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from autohotfix._time import utc_now_iso
from autohotfix.observe import Sample
from autohotfix.observe.fold import add
from autohotfix.state.store import Store

RETENTION = timedelta(days=35)
DEFAULT_HOURS = 48


@dataclass(frozen=True)
class HostObs:
    host_id: str
    period_start: datetime | None
    period_hours: int
    last_slot: int | None
    last_at: datetime | None
    last_error: str | None


def _iso(t: datetime) -> str:
    if t.tzinfo is None or t.utcoffset() is None:
        raise ValueError("time must be timezone-aware")
    return t.astimezone(UTC).isoformat(timespec="seconds")


def _parse(s: str | None) -> datetime | None:
    return None if s is None else datetime.fromisoformat(s)


def slot_of(at: datetime) -> int:
    return int(at.timestamp()) // 300


def _hour_key(at: datetime) -> str:
    return _iso(at.astimezone(UTC).replace(minute=0, second=0, microsecond=0))


def host_state(store: Store, host_id: str) -> HostObs | None:
    with store.transaction() as c:
        r = c.execute(
            "SELECT period_start, period_hours, last_slot, last_at, last_error "
            "FROM observe_hosts WHERE host_id = ?",
            (host_id,),
        ).fetchone()
    if r is None:
        return None
    return HostObs(host_id, _parse(r[0]), r[1], r[2], _parse(r[3]), r[4])


def start(store: Store, host_id: str, hours: int, now: datetime, by: str) -> None:
    if not 1 <= hours <= 720:
        raise ValueError("hours must be 1-720")
    at = _iso(now)
    with store.transaction() as c:
        c.execute(
            "INSERT INTO observe_hosts (host_id, period_start, period_hours) VALUES (?, ?, ?) "
            "ON CONFLICT(host_id) DO UPDATE SET period_start = excluded.period_start, "
            "period_hours = excluded.period_hours",
            (host_id, at, hours),
        )
        payload = json.dumps({"by": by, "hours": hours, "period_start": at}, sort_keys=True)
        c.execute(
            "INSERT INTO ledger (at, kind, host_id, payload) VALUES (?, ?, ?, ?)",
            (utc_now_iso(), "observe_started", host_id, payload),
        )


class _Any:
    """`expect_last_at` not given: record without the compare-and-set."""


ANY = _Any()


def _last_at_is(c, host_id: str, expect: datetime | None | _Any) -> bool:
    if isinstance(expect, _Any):
        return True
    r = c.execute("SELECT last_at FROM observe_hosts WHERE host_id = ?", (host_id,)).fetchone()
    have = None if r is None else r[0]
    return have == (None if expect is None else _iso(expect))


def record(
    store: Store,
    sample: Sample,
    slot: int,
    cursors: dict[str, tuple[int, int]],
    error: str | None = None,
    *,
    expect_last_at: datetime | None | _Any = ANY,
) -> bool:
    """Fold a sample, replace the cursors, update the host row, apply retention: one transaction.

    With an error nothing is folded (did_not_run): only last_error changes.
    With ``expect_last_at`` (the host's ``last_at`` as the caller read it, None for none), the
    write is a compare-and-set inside the same transaction: when another pass has recorded the
    host since, nothing is written and False is returned (no slot or log line folds twice).
    """
    if error is not None:
        return record_error(store, sample.host_id, sample.at, error, expect_last_at=expect_last_at)
    host, at = sample.host_id, _iso(sample.at)
    hour = _hour_key(sample.at)
    cutoff = _iso(sample.at - RETENTION)
    with store.transaction() as c:
        if not _last_at_is(c, host, expect_last_at):
            return False
        row = c.execute(
            "SELECT doc FROM observe_hours WHERE host_id = ? AND hour = ?", (host, hour)
        ).fetchone()
        doc = add(None if row is None else json.loads(row[0]), sample)
        c.execute(
            "INSERT OR REPLACE INTO observe_hours (host_id, hour, doc) VALUES (?, ?, ?)",
            (host, hour, json.dumps(doc, sort_keys=True)),
        )
        c.execute("DELETE FROM observe_cursors WHERE host_id = ?", (host,))
        for name, (inode, offset) in cursors.items():
            c.execute(
                "INSERT INTO observe_cursors (host_id, basename, inode, offset) VALUES (?,?,?,?)",
                (host, name, inode, offset),
            )
        c.execute(
            "INSERT INTO observe_hosts (host_id, period_start, period_hours, last_slot, last_at) "
            "VALUES (?, ?, ?, ?, ?) ON CONFLICT(host_id) DO UPDATE SET "
            "period_start = COALESCE(period_start, excluded.period_start), "
            "last_slot = excluded.last_slot, last_at = excluded.last_at, last_error = NULL",
            (host, at, DEFAULT_HOURS, slot, at),
        )
        c.execute("DELETE FROM observe_hours WHERE host_id = ? AND hour < ?", (host, cutoff))
    return True


def record_error(
    store: Store,
    host_id: str,
    at: datetime,
    error: str,
    *,
    expect_last_at: datetime | None | _Any = ANY,
) -> bool:
    """A did_not_run sample: nothing folded, last_error set (period and last good sample kept).

    ``expect_last_at``: the same compare-and-set as ``record``.
    """
    with store.transaction() as c:
        if not _last_at_is(c, host_id, expect_last_at):
            return False
        c.execute(
            "INSERT INTO observe_hosts (host_id, last_error) VALUES (?, ?) "
            "ON CONFLICT(host_id) DO UPDATE SET last_error = excluded.last_error",
            (host_id, error),
        )
    return True


def cursors(store: Store, host_id: str) -> dict[str, tuple[int, int]]:
    with store.transaction() as c:
        rows = c.execute(
            "SELECT basename, inode, offset FROM observe_cursors WHERE host_id = ?", (host_id,)
        ).fetchall()
    return {r[0]: (r[1], r[2]) for r in rows}


def hours(store: Store, host_id: str, since: datetime) -> list[tuple[datetime, dict]]:
    with store.transaction() as c:
        rows = c.execute(
            "SELECT hour, doc FROM observe_hours WHERE host_id = ? AND hour >= ? ORDER BY hour",
            (host_id, _hour_key(since)),
        ).fetchall()
    return [(datetime.fromisoformat(h), json.loads(d)) for h, d in rows]
