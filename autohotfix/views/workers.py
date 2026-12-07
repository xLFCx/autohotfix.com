# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Pure judgement of workers and hosts (decision 0079 r3, r4, r6, r7).

No I/O and no clock of its own: every function takes `now`. A host that was not sampled is a
host-level state (`host_sampled`); `judge` never returns "not_sampled".
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from datetime import datetime, timedelta
from typing import Literal

from autohotfix.state.hoststat import HostSnap, UnitSnap
from autohotfix.views.held import held_vulnerable

STALE = timedelta(minutes=15)
OVERDUE_RESTARTS = 3
BUSY_LIMIT = 3

WorkerState = Literal["ok", "warning", "failed", "idle", "not_sampled"]
Dot = Literal["red", "amber", "green", "grey"]

# One severity order everywhere (decision 0079 r4): worst first.
SEVERITY: tuple[WorkerState, ...] = ("failed", "not_sampled", "warning", "idle", "ok")

COLUMNS: tuple[str, ...] = (
    "apply_now",
    "needs_you",
    "needs_human",
    "major",
    "refused",
    "held_upstream",  # decision 0081 r3
    "watch",
    "reboot_work",
    "did_not_run",
    "other",
)

# A column's header where it is not the status name itself (decision 0081 r3).
_HEADER = {"held_upstream": "Held upstream"}
HELD_VULN = "held_upstream with a known vulnerability"


def header(column: str) -> str:
    """The Hosts overview header of a column."""
    return _HEADER.get(column, column)


_RED_ROWS = frozenset({"needs_human", "did_not_run", "kill_switch", "breaker"})
_AMBER_ROWS = frozenset({"needs_you", "major", "refused"})

# The System list of decision 0079 r3; `*` is a trailing wildcard, matched on the unit name
# without its .service/.timer suffix.
_SYSTEM = (
    "systemd-*", "dbus*", "getty@*", "serial-getty@*", "user@*", "user-runtime-dir@*",
    "modprobe@*", "ssh", "sshd", "cron", "rsyslog", "polkit", "udisks2", "unattended-upgrades",
    "apt-daily*", "apt-daily-upgrade*", "e2scrub*", "fstrim", "logrotate", "man-db",
    "dpkg-db-backup", "getty-static", "networking", "ifupdown*", "chrony*", "qemu-guest-agent",
    "console-setup", "keyboard-setup", "kmod*", "plymouth*", "blk-availability", "lvm2-*",
)  # fmt: skip


def _bare(name: str) -> str:
    for suffix in (".service", ".timer"):
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


def is_system(name: str) -> bool:
    """Distro plumbing (decision 0079 r3), shown in the per-host System group."""
    bare = _bare(name)
    for pat in _SYSTEM:
        if pat.endswith("*"):
            if bare.startswith(pat[:-1]):
                return True
        elif bare == pat:
            return True
    return False


def overdue(u: UnitSnap) -> bool:
    """A timer past its next run by more than its interval (next - last) at the time it was
    sampled, never at the page's clock: a stored next run is only as fresh as its sample.
    Needs both known and next > last."""
    if u.last is None or u.next is None or u.next <= u.last:
        return False
    return u.sampled_at > u.next + (u.next - u.last)


def judge(u: UnitSnap, now: datetime) -> WorkerState:
    """failed, then warning, then idle, then ok; the first match wins (decision 0079 r4).
    `now` is not used by the overdue test, which reads the unit's sample time (`overdue`)."""
    if u.active == "failed" or (u.kind == "timer" and u.result and u.result != "success"):
        return "failed"
    if u.restarts_24h >= OVERDUE_RESTARTS or u.busy_samples >= BUSY_LIMIT:
        return "warning"
    if overdue(u):
        return "warning"
    if u.unit_file == "enabled" and u.active == "inactive" and not u.triggered:
        return "idle"
    return "ok"


def worst(states: Iterable[WorkerState]) -> WorkerState | None:
    """The worst state by SEVERITY; None for no states."""
    seen = set(states)
    for s in SEVERITY:
        if s in seen:
            return s
    return None


def compact(seconds: float) -> str:
    """A duration in its two largest units: `3d 2h`, `2h 3m`, `20m`, `59s`."""
    s = max(0, int(seconds))
    d, rem = divmod(s, 86400)
    h, rem = divmod(rem, 3600)
    m, sec = divmod(rem, 60)
    if d:
        return f"{d}d {h}h" if h else f"{d}d"
    if h:
        return f"{h}h {m}m" if m else f"{h}h"
    if m:
        return f"{m}m"
    return f"{sec}s"


def host_sampled(h: HostSnap | None, now: datetime) -> tuple[bool, str]:
    """(sampled, reason). Checks `ok` first: a failed try keeps its why (decision 0079 r4)."""
    if h is None:
        return False, "never sampled"
    if not h.ok:
        return False, h.why
    age = now - h.at
    if age > STALE:
        return False, f"stale (last sample {compact(age.total_seconds())} ago)"
    return True, ""


# Statuses counted in another status's column: apt_watch (decision 0080 r3) is watched work.
_ALIAS = {"apt_watch": "watch"}


def column_of(status: str) -> str:
    """The Hosts column a row status counts in; every other status is "other"."""
    status = _ALIAS.get(status, status)
    return status if status in COLUMNS[:-1] else "other"


# Not-sampled reasons shown as they are (decision 0079 r4); any other why is a failed sample.
_PLAIN_WHY = frozenset({"unreachable", "paused", "held", "no key", "never sampled"})


def not_sampled_text(why: str) -> str:
    """`not sampled: <reason>`; a why outside the fixed words is `sample failed: <why>`."""
    if why in _PLAIN_WHY or why.startswith("stale"):
        return f"not sampled: {why}"
    return f"not sampled: sample failed: {why}"


def plural(n: int, word: str) -> str:
    """`1 worker`, `2 workers`."""
    return f"{n} {word}" + ("" if n == 1 else "s")


def host_dot(
    host_id: str,
    h: HostSnap | None,
    units: Sequence[UnitSnap],
    rows: Iterable[dict],
    now: datetime,
) -> tuple[Dot, str]:
    """The status dot and its reason, decided in the order of decision 0079 r6; `rows` may
    span hosts."""
    rows = [r for r in rows if r["host"] == host_id]
    statuses = sorted({r["status"] for r in rows})
    # held_upstream waits on upstream: amber only while it carries a known vulnerability,
    # fixable or not (0081 r3; the same test as the Held upstream mark)
    held_vuln = any(held_vulnerable(r) for r in rows)
    sampled, why = host_sampled(h, now)
    red_rows = [s for s in statuses if s in _RED_ROWS]
    if red_rows:
        reason = ", ".join(red_rows) + " in the newest run"
        return "red", reason if sampled else f"{reason}; {not_sampled_text(why)}"
    if not sampled:
        return "grey", not_sampled_text(why)
    states = [judge(u, now) for u in units]
    if (n := states.count("failed")) > 0:
        return "red", plural(n, "failed worker")
    amber = []
    if (n := states.count("warning")) > 0:
        amber.append(plural(n, "warning worker"))
    amber += [s for s in statuses if s in _AMBER_ROWS]
    if held_vuln:
        amber.append(HELD_VULN)
    if h is not None and h.reboot_required:
        amber.append("reboot needed")
    if amber:
        return "amber", ", ".join(amber)
    return "green", "ok"


def level(pct: float | None) -> Literal["ok", "amber", "red", "none"]:
    """Bar colour: amber from 80 %, red from 95 % (decision 0079 r6)."""
    if pct is None:
        return "none"
    if pct >= 95:
        return "red"
    if pct >= 80:
        return "amber"
    return "ok"


_UNITS = (("GiB", 1024**3), ("MiB", 1024**2))


def _unit_of(n: int) -> tuple[str, int]:
    for unit, scale in _UNITS:
        if n >= scale:
            return unit, scale
    return _UNITS[-1]


def size(n: int) -> str:
    """A memory amount in binary units (MiB, GiB), one decimal."""
    unit, scale = _unit_of(n)
    return f"{n / scale:.1f} {unit}"


def size_pair(used: int, total: int) -> str:
    """`used/total` in the unit of `total`: `3.2/4.0 GiB`, or whole MiB below 1 GiB."""
    unit, scale = _unit_of(total)
    digits = 1 if unit == "GiB" else 0
    return f"{used / scale:.{digits}f}/{total / scale:.{digits}f} {unit}"


def detail(u: UnitSnap, now: datetime) -> str:
    """One detail line for a tile or table row (decision 0079 r7)."""
    if u.kind == "timer":
        if u.last is None:
            return "never ran"
        text = f"last ran {compact((now - u.last).total_seconds())} ago"
        if u.next is not None:
            if overdue(u):
                text += ", next run overdue"
            elif u.next >= now:
                text += f", next in {compact((u.next - now).total_seconds())}"
            else:  # past by the page's clock, not overdue at the sample: never negative
                text += ", next due"
        return text
    if u.active == "failed":
        head = "failed"
    elif u.unit_file == "enabled" and u.active == "inactive" and not u.triggered:
        return "idle"
    else:
        head = "running" if u.active == "active" else u.active
    parts = [head]
    if u.since_s is not None:
        parts.append(compact(u.since_s))
    if u.memory is not None and u.active != "failed":
        parts.append(size(u.memory))
    return " · ".join(parts)
