# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Host status storage: the latest snapshot and units per host, a 24 h restart ring (0079 r5).

`record` writes one sample in one transaction: the host row (CPU % against the previous
sample), the unit rows (a unit absent from the sample is deleted, with its ring entries), the
restart increments and the busy counter, then prunes ring entries older than RESTART_WINDOW.
When the units or show section is missing, the stored units and their ring are left untouched
(the unit list is unknown, not empty); a truncated sample updates the units present and deletes
none. Rows of hosts removed from the config are kept; consumers filter by configured host ids.
`record_failure` keeps the last data and marks the host not ok with its reason. `latest` reads
everything back for the pages; it writes nothing, so it works on a read-only store.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from autohotfix.observe.hoststat import HostStat, UnitStat
from autohotfix.state.store import Store

RESTART_WINDOW = timedelta(hours=24)
_EPOCH = datetime.fromtimestamp(0, tz=UTC)  # units without a host row (cannot happen in record)
_BUSY = frozenset({"activating", "reloading"})  # decision 0079 r4: the "stuck" states
UNITS_UNKNOWN = frozenset({"units", "show"})  # sections whose loss leaves units unknown


@dataclass(frozen=True)
class HostSnap:
    host_id: str
    at: datetime  # when this row was written: the sample, or the failed try
    ok: bool
    why: str  # "" when ok
    cpu_pct: float | None
    ram_pct: float | None
    ram_used: int | None  # bytes
    ram_total: int | None
    load_per_core: float | None
    uptime_s: float | None
    kernel: str | None
    distro: str | None
    virt: str | None
    reboot_required: bool
    truncated: bool  # "units: truncated" (0079 r1)
    missing: tuple[str, ...]  # sections that were unknown in the last good sample


@dataclass(frozen=True)
class UnitSnap:
    host_id: str
    name: str
    kind: str
    active: str
    sub: str
    result: str
    unit_file: str
    restarts_24h: int
    memory: int | None
    since_s: float | None  # seconds in the current state, as of the sample
    last: datetime | None  # timers
    next: datetime | None
    triggered: bool
    count: int
    busy_samples: int  # consecutive samples in activating/reloading
    sampled_at: datetime  # the host snapshot's `at`: what a timer's overdue is judged against


def _iso(t: datetime) -> str:
    if t.tzinfo is None or t.utcoffset() is None:
        raise ValueError("time must be timezone-aware")
    return t.astimezone(UTC).isoformat(timespec="microseconds")


def _from_us(us: int | None) -> datetime | None:
    if us is None:
        return None
    return datetime.fromtimestamp(us / 1_000_000, tz=UTC)


def _cpu_pct(prev: tuple | None, busy: int | None, total: int | None) -> float | None:
    """The busy share of the /proc/stat delta; None on a first sample, a missing field or a
    delta that is not positive (a reboot resets the counters)."""
    if prev is None or busy is None or total is None or prev[0] is None or prev[1] is None:
        return None
    d_total = total - prev[1]
    d_busy = busy - prev[0]
    if d_total <= 0 or d_busy < 0:
        return None
    return min(100.0, 100.0 * d_busy / d_total)


def _since_s(uptime_s: float | None, mono_us: int | None) -> float | None:
    if uptime_s is None or not mono_us:
        return None
    s = uptime_s - mono_us / 1_000_000
    return s if s >= 0 else None


def _restart_delta(u: UnitStat, prev: tuple | None) -> int:
    """decision 0079 r4: the increase of NRestarts; 0 on a first sample, an unknown counter, a
    drop (reset) or a change in a template's instance count (churn is not restarts)."""
    if prev is None or u.restarts is None or prev[0] is None:
        return 0
    if prev[1] != u.count:
        return 0
    return max(0, u.restarts - prev[0])


def _write_unit(
    c: sqlite3.Connection, host_id: str, at: str, u: UnitStat, prev: tuple | None, uptime
) -> None:
    """Upsert one unit row and its ring increment; ``prev`` = (restarts, count, busy)."""
    n = _restart_delta(u, prev)
    busy = ((prev[2] if prev else 0) + 1) if u.active in _BUSY else 0
    c.execute(
        "INSERT OR REPLACE INTO hoststat_units (host_id, name, kind, active, sub, result, "
        "unit_file, restarts, memory, since_s, last_us, next_us, triggered, count, "
        "busy_samples) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            host_id,
            u.name,
            u.kind,
            u.active,
            u.sub,
            u.result,
            u.unit_file,
            u.restarts,
            u.memory,
            _since_s(uptime, u.since_mono_us),
            u.last_us,
            u.next_us,
            int(u.triggered),
            u.count,
            busy,
        ),
    )
    if n > 0:
        c.execute(
            "INSERT INTO hoststat_restarts (host_id, name, at, n) VALUES (?, ?, ?, ?)",
            (host_id, u.name, at, n),
        )


def record(store: Store, host_id: str, at: datetime, stat: HostStat) -> None:
    """Store one good sample of ``host_id`` taken at ``at`` (one transaction, 0079 r5)."""
    when = _iso(at)
    cutoff = _iso(at - RESTART_WINDOW)
    names = [u.name for u in stat.units]
    if len(set(names)) != len(names):
        raise ValueError("duplicate unit name in a sample")
    with store.transaction() as c:
        prev_host = c.execute(
            "SELECT cpu_busy, cpu_total FROM hoststat_hosts WHERE host_id = ?", (host_id,)
        ).fetchone()
        prev_units = {
            r[0]: (r[1], r[2], r[3])
            for r in c.execute(
                "SELECT name, restarts, count, busy_samples FROM hoststat_units WHERE host_id = ?",
                (host_id,),
            )
        }
        c.execute(
            "INSERT OR REPLACE INTO hoststat_hosts (host_id, at, ok, why, cpu_busy, cpu_total, "
            "cpu_pct, mem_total, mem_available, load1, cores, uptime_s, kernel, distro, virt, "
            "reboot_required, truncated, missing) "
            "VALUES (?, ?, 1, '', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                host_id,
                when,
                stat.cpu_busy,
                stat.cpu_total,
                _cpu_pct(prev_host, stat.cpu_busy, stat.cpu_total),
                stat.mem_total,
                stat.mem_available,
                stat.load1,
                stat.cores,
                stat.uptime_s,
                stat.kernel,
                stat.distro,
                stat.virt,
                int(stat.reboot_required),
                int(stat.truncated),
                json.dumps(list(stat.missing)),
            ),
        )
        if not UNITS_UNKNOWN & set(stat.missing):  # else: the stored units stay as they are
            # absent: deleted, and it comes back fresh; past a truncated cap it is unknown
            gone = set() if stat.truncated else set(prev_units) - set(names)
            for name in sorted(gone):
                c.execute(
                    "DELETE FROM hoststat_units WHERE host_id = ? AND name = ?", (host_id, name)
                )
                c.execute(
                    "DELETE FROM hoststat_restarts WHERE host_id = ? AND name = ?", (host_id, name)
                )
            for u in stat.units:
                _write_unit(c, host_id, when, u, prev_units.get(u.name), stat.uptime_s)
        c.execute("DELETE FROM hoststat_restarts WHERE at < ?", (cutoff,))


def record_failure(store: Store, host_id: str, at: datetime, why: str) -> None:
    """A failed read: the last data and units stay, the host is not ok with ``why``. A host
    never sampled gets a row with every metric unknown (0079 r4)."""
    when = _iso(at)
    with store.transaction() as c:
        c.execute(
            "INSERT INTO hoststat_hosts (host_id, at, ok, why) VALUES (?, ?, 0, ?) "
            "ON CONFLICT(host_id) DO UPDATE SET at = excluded.at, ok = 0, why = excluded.why",
            (host_id, when, why),
        )


def _host_snap(r: tuple) -> HostSnap:
    (host_id, at, ok, why, cpu_pct, total, avail, load1, cores, uptime, kernel, distro, virt,
     reboot, truncated, missing) = r  # fmt: skip
    ram_used = ram_pct = None
    if total and avail is not None:  # None or 0 total: unknown (0079 r5)
        ram_used = max(0, total - avail)
        ram_pct = 100.0 * ram_used / total
    load_per_core = load1 / cores if load1 is not None and cores else None
    return HostSnap(
        host_id=host_id,
        at=datetime.fromisoformat(at),
        ok=bool(ok),
        why=why,
        cpu_pct=cpu_pct,
        ram_pct=ram_pct,
        ram_used=ram_used,
        ram_total=total or None,
        load_per_core=load_per_core,
        uptime_s=uptime,
        kernel=kernel,
        distro=distro,
        virt=virt,
        reboot_required=bool(reboot),
        truncated=bool(truncated),
        missing=tuple(json.loads(missing)),
    )


def latest(store: Store) -> tuple[dict[str, HostSnap], dict[str, list[UnitSnap]]]:
    """Every host's latest snapshot, and its units (by name) with restarts in the 24 h before
    that host's snapshot. Writes nothing."""
    with store.transaction() as c:
        hrows = c.execute(
            "SELECT host_id, at, ok, why, cpu_pct, mem_total, mem_available, load1, cores, "
            "uptime_s, kernel, distro, virt, reboot_required, truncated, missing "
            "FROM hoststat_hosts ORDER BY host_id"
        ).fetchall()
        hosts = {r[0]: _host_snap(r) for r in hrows}
        restarts: dict[tuple[str, str], int] = {}
        for host_id, snap in hosts.items():
            since = _iso(snap.at - RESTART_WINDOW)
            for name, n in c.execute(
                "SELECT name, sum(n) FROM hoststat_restarts WHERE host_id = ? AND at >= ? "
                "GROUP BY name",
                (host_id, since),
            ):
                restarts[(host_id, name)] = n
        urows = c.execute(
            "SELECT host_id, name, kind, active, sub, result, unit_file, memory, since_s, "
            "last_us, next_us, triggered, count, busy_samples FROM hoststat_units "
            "ORDER BY host_id, name"
        ).fetchall()
    units: dict[str, list[UnitSnap]] = {}
    for r in urows:
        (host_id, name, kind, active, sub, result, unit_file, memory, since_s, last_us, next_us,
         triggered, count, busy) = r  # fmt: skip
        units.setdefault(host_id, []).append(
            UnitSnap(
                host_id=host_id,
                name=name,
                kind=kind,
                active=active,
                sub=sub,
                result=result,
                unit_file=unit_file,
                restarts_24h=restarts.get((host_id, name), 0),
                memory=memory,
                since_s=since_s,
                last=_from_us(last_us),
                next=_from_us(next_us),
                triggered=bool(triggered),
                count=count,
                busy_samples=busy,
                sampled_at=hosts[host_id].at if host_id in hosts else _EPOCH,
            )
        )
    return hosts, units
