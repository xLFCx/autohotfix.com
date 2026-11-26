# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Maintenance-window math, evaluated on the window's local WALL CLOCK.

A window is ``("HH:MM", "HH:MM")``: start inclusive, end exclusive. start > end
crosses midnight. An empty window list for a kind means "never".

DST semantics (deliberate, the engine's once-per-window logic keys on the
local date):
* Fall-back: the repeated hour is inside a wall-clock window for BOTH
  occurrences (``in_window`` is True at 01:30 PDT and at 01:30 PST), and
  ``next_window_start`` yields ONE start, the first occurrence.
* Spring-forward: a window wholly inside the skipped hour (02:00-03:00 on the
  night 02:xx does not exist) is SKIPPED that night, not shifted.
  ``next_window_start`` returns the instant the nonexistent start maps to
  (03:00 PDT), but ``in_window`` is False there, so nothing runs. A start
  inside the gap maps to the transition instant (see next_window_start).
"""

from __future__ import annotations

from datetime import UTC, datetime, time, timedelta
from typing import Literal
from zoneinfo import ZoneInfo

from autohotfix.config.model import Windows


def _check(windows: Windows, kind: str, now: datetime) -> list[tuple[time, time]]:
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    if kind not in ("deploy", "reboot"):
        raise ValueError(f"unknown window kind {kind!r}")
    spans = windows.deploy if kind == "deploy" else windows.reboot
    return [(time.fromisoformat(s), time.fromisoformat(e)) for s, e in spans]


def in_window(windows: Windows, kind: Literal["deploy", "reboot"], now: datetime) -> bool:
    """True if ``now`` falls inside any window of ``kind``. ``now`` must be tz-aware."""
    spans = _check(windows, kind, now)
    t = now.astimezone(ZoneInfo(windows.tz)).time().replace(tzinfo=None)
    for start, end in spans:
        if start < end:
            if start <= t < end:
                return True
        elif t >= start or t < end:  # crosses midnight (start == end is rejected by the loader)
            return True
    return False


def _start_instant(day, start: time, tz: ZoneInfo) -> datetime:
    """UTC instant of local wall time ``start`` on ``day``.

    Repeated wall time (fall-back): the first occurrence. Nonexistent wall time
    (spring-forward gap): the transition instant, i.e. the first real instant
    after the gap.
    """
    naive = datetime.combine(day, start)
    aware = naive.replace(tzinfo=tz)  # fold=0
    utc = aware.astimezone(UTC)
    if utc.astimezone(tz).replace(tzinfo=None) == naive:
        return utc
    # In a gap: fold=0 used the pre-transition offset, so utc is after the
    # transition. Bisect (whole seconds) for the instant the offset changes.
    lo, hi = utc - timedelta(days=1), utc
    old = lo.astimezone(tz).utcoffset()
    while (hi - lo) > timedelta(seconds=1):
        mid = lo + (hi - lo) / 2
        mid = mid.replace(microsecond=0)
        if mid.astimezone(tz).utcoffset() == old:
            lo = mid
        else:
            hi = mid
    return hi


def next_window_start(
    windows: Windows, kind: Literal["deploy", "reboot"], now: datetime
) -> datetime | None:
    """Earliest window start strictly after ``now`` (compared as instants), in the window's tz.

    None when the kind has no windows (never). DST: fall-back yields the first
    occurrence only; a start inside the spring-forward gap maps to the
    transition instant (wall clock = end of the gap), so a window that still
    overlaps the post-gap time starts there and ``in_window`` is True, while a
    window wholly inside the gap (02:00-03:00) is already over there and
    ``in_window`` is False (skipped that night, not shifted).

    Once-per-window logic: a cross-midnight window belongs to its START date
    (at 01:00 inside ["22:00","04:00"] it is yesterday's window). Do ``nxt -
    now`` arithmetic in UTC: same-tzinfo datetime subtraction ignores fold/offset.
    """
    spans = _check(windows, kind, now)
    if not spans:
        return None
    tz = ZoneInfo(windows.tz)
    now_utc = now.astimezone(UTC)
    today = now.astimezone(tz).date()
    best: datetime | None = None
    for start, _ in spans:
        for off in range(-1, 3):
            cand = _start_instant(today + timedelta(days=off), start, tz)
            if cand > now_utc and (best is None or cand < best):
                best = cand
    return best.astimezone(tz) if best is not None else None


def window_opened(
    windows: Windows, kind: Literal["deploy", "reboot"], now: datetime
) -> datetime | None:
    """The instant the window of ``kind`` that ``now`` is inside opened (UTC), None when
    ``now`` is in none. Inside several (overlapping), the LATEST opening: each opening
    counts. A cross-midnight window belongs to its start date, as in `next_window_start`;
    a start in the spring-forward gap opened at the transition instant."""
    spans = _check(windows, kind, now)
    tz = ZoneInfo(windows.tz)
    t = now.astimezone(tz).time().replace(tzinfo=None)
    today = now.astimezone(tz).date()
    best: datetime | None = None
    for start, end in spans:
        if start < end:
            day = today if start <= t < end else None
        elif t >= start:
            day = today
        else:
            day = today - timedelta(days=1) if t < end else None
        if day is not None:
            cand = _start_instant(day, start, tz)
            best = cand if best is None or cand > best else best
    return best
