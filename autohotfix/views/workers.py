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
    "watch",
    "reboot_work",
    "did_not_run",
    "other",
)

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


def judge(u: UnitSnap, now: datetime) -> WorkerState:
    """failed, then warning, then idle, then ok; the first match wins (decision 0079 r4)."""
    if u.active == "failed" or (u.kind == "timer" and u.result and u.result != "success"):
        return "failed"
    if u.restarts_24h >= OVERDUE_RESTARTS or u.busy_samples >= BUSY_LIMIT:
        return "warning"
    if u.last is not None and u.next is not None and now > u.next + (u.next - u.last):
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


def _compact(seconds: float) -> str:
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
        return False, f"stale (last sample {_compact(age.total_seconds())} ago)"
    return True, ""


def column_of(status: str) -> str:
    """The Hosts column a row status counts in; every other status is "other"."""
    return status if status in COLUMNS[:-1] else "other"


def host_dot(
    host_id: str,
    h: HostSnap | None,
    units: Sequence[UnitSnap],
    rows: Iterable[dict],
    now: datetime,
) -> Dot:
    """The status dot, decided in the order of decision 0079 r6; `rows` may span hosts."""
    statuses = {r["status"] for r in rows if r["host"] == host_id}
    if statuses & _RED_ROWS:
        return "red"
    if not host_sampled(h, now)[0]:
        return "grey"
    states = {judge(u, now) for u in units}
    if "failed" in states:
        return "red"
    if "warning" in states or statuses & _AMBER_ROWS or (h is not None and h.reboot_required):
        return "amber"
    return "green"


def level(pct: float | None) -> Literal["ok", "amber", "red", "none"]:
    """Bar colour: amber from 80 %, red from 95 % (decision 0079 r6)."""
    if pct is None:
        return "none"
    if pct >= 95:
        return "red"
    if pct >= 80:
        return "amber"
    return "ok"


def _bytes(n: int) -> str:
    """Binary units (MiB, GiB), one decimal."""
    for unit, size in (("GiB", 1024**3), ("MiB", 1024**2)):
        if n >= size:
            return f"{n / size:.1f} {unit}"
    return f"{n / 1024**2:.1f} MiB"


def detail(u: UnitSnap, now: datetime) -> str:
    """One detail line for a tile or table row (decision 0079 r7)."""
    if u.kind == "timer":
        if u.last is None:
            return "never ran"
        text = f"last ran {_compact((now - u.last).total_seconds())} ago"
        if u.next is not None:
            if u.next < now:
                text += ", next run overdue"
            else:
                text += f", next in {_compact((u.next - now).total_seconds())}"
        return text
    if u.active == "failed":
        head = "failed"
    elif u.unit_file == "enabled" and u.active == "inactive" and not u.triggered:
        return "idle"
    else:
        head = "running" if u.active == "active" else u.active
    parts = [head]
    if u.since_s is not None:
        parts.append(_compact(u.since_s))
    if u.memory is not None and u.active != "failed":
        parts.append(_bytes(u.memory))
    return " · ".join(parts)
