# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Timer and cron job starts and seconds since the previous sample (decision 0056 r3).

Only counts and seconds leave this module. A cron line is read for its time, its PID and
whether it says opened or closed; the text after ``]:`` is never kept or quoted.
"""

from __future__ import annotations

import re
from datetime import datetime

from autohotfix.inventory.info import TIMERS, timer_units
from autohotfix.inventory.probes import Section, run_ok
from autohotfix.observe.hoststat import _stamp
from autohotfix.target.runner import Runner, TargetUnreachable

_TIMEOUT = 20.0  # 0056 r8
_UNIT = re.compile(r"[A-Za-z0-9@._:-]{1,256}")
_PER_CALL = 100
# WHEN a job started is its wall-clock stamp against the host's own clock: in a container
# /proc/uptime is the container's, while the Monotonic stamps count from the node's boot. How
# LONG it ran is the difference of two Monotonic stamps, which is right anywhere.
_SHOW = [
    "env",
    "TZ=UTC0",
    "LC_ALL=C",
    "systemctl",
    "show",
    "-p",
    "Id,ExecMainStartTimestamp,ExecMainStartTimestampMonotonic,ExecMainExitTimestampMonotonic",
]
_CLOCK = ["date", "+%s"]
_CRON_LINE = re.compile(r"(\d{1,12}(?:\.\d+)?) \S+ CRON\[(\d{1,10})\]:(.*)", re.DOTALL)
_NO_ENTRIES = "-- No entries --"


def _show_blocks(text: str) -> list[dict[str, str]]:
    blocks: list[dict[str, str]] = []
    cur: dict[str, str] = {}
    for line in [*text.splitlines(), ""]:
        if not line.strip():
            if cur:
                blocks.append(cur)
            cur = {}
            continue
        key, sep, val = line.partition("=")
        if sep:
            cur[key] = val
    return blocks


def _timers(runner: Runner, gap: float) -> tuple[tuple[int, float] | None, str]:
    res, why = run_ok(runner, TIMERS, "list-timers", timeout=_TIMEOUT)
    if res is None:
        return None, why
    units = [
        u
        for u in timer_units(res.stdout.decode("utf-8", "replace"))
        if _UNIT.fullmatch(u) and not u.startswith("-")
    ]
    clock, why = run_ok(runner, _CLOCK, "clock", timeout=_TIMEOUT)
    if clock is None:
        return None, why
    try:
        host_now = int(clock.stdout.decode("ascii", "replace").strip())
    except ValueError:
        return None, "clock: unparseable output"
    lo = host_now - gap
    starts, seconds = 0, 0.0
    for i in range(0, len(units), _PER_CALL):
        chunk = units[i : i + _PER_CALL]
        shown, why = run_ok(runner, [*_SHOW, *chunk], "systemctl show", timeout=_TIMEOUT)
        if shown is None:
            return None, why
        for blk in _show_blocks(shown.stdout.decode("utf-8", "replace")):
            if blk.get("Id") not in chunk:
                continue
            try:
                start = int(blk["ExecMainStartTimestampMonotonic"]) / 1e6
                end = int(blk["ExecMainExitTimestampMonotonic"]) / 1e6
            except (KeyError, ValueError):
                return None, "systemctl show: unparseable output"
            if start <= 0:  # never started
                continue
            stamp = _stamp(blk.get("ExecMainStartTimestamp", "").strip())
            if stamp is None:
                return None, "systemctl show: unparseable start time"
            at = stamp / 1e6
            if lo < at <= host_now:
                starts += 1
                seconds += end - start if end >= start else host_now - at
    return (starts, seconds), ""


def _cron(runner: Runner, prev_at: datetime, now: datetime) -> tuple[tuple[int, float] | None, str]:
    argv = [
        "journalctl",
        "-q",
        "--no-pager",
        "-o",
        "short-unix",
        f"--since=@{int(prev_at.timestamp())}",
        "--grep=session (opened|closed)",
        "SYSLOG_IDENTIFIER=CRON",
    ]
    try:
        res = runner.run(argv, timeout=_TIMEOUT)
    except TargetUnreachable:
        return None, "cron: unreachable"
    if res.timed_out:
        return None, "cron: timed out"
    if res.overflow:
        return None, "cron: output larger than the cap"
    lines = [x for x in res.stdout.decode("utf-8", "replace").splitlines() if x.strip()]
    err = res.stderr.decode("utf-8", "replace").strip()
    if res.rc == 1 and err in ("", _NO_ENTRIES) and all(x.strip() == _NO_ENTRIES for x in lines):
        return (0, 0.0), ""
    if res.rc != 0:
        return None, f"cron: rc {res.rc}"
    end = now.timestamp()
    begin = prev_at.timestamp()
    opened: dict[str, list[float]] = {}
    starts, seconds = 0, 0.0
    for line in lines:
        m = _CRON_LINE.fullmatch(line)
        if m is None:
            continue
        ts, pid, rest = float(m.group(1)), m.group(2), m.group(3)
        if "session opened" in rest:
            if not begin < ts <= end:
                continue
            opened.setdefault(pid, []).append(ts)
            starts += 1
        elif "session closed" in rest and opened.get(pid):
            seconds += max(0.0, min(ts, end) - opened[pid].pop(0))
    seconds += sum(max(0.0, end - t) for ts_list in opened.values() for t in ts_list)
    return (starts, seconds), ""


def read(runner: Runner, prev_at: datetime, now: datetime) -> Section:
    """(starts, seconds) of timer and cron jobs in ``(prev_at, now]``; either half failing fails."""
    gap = (now - prev_at).total_seconds()
    timers, why_t = _timers(runner, gap)
    cron, why_c = _cron(runner, prev_at, now)
    if timers is None or cron is None:
        return Section(False, None, "; ".join(w for w in (why_t, why_c) if w))
    return Section(True, (timers[0] + cron[0], timers[1] + cron[1]))
