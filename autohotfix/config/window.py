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
  (03:00 PDT), but ``in_window`` is False there, so nothing runs.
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


def next_window_start(
    windows: Windows, kind: Literal["deploy", "reboot"], now: datetime
) -> datetime | None:
    """Earliest window start strictly after ``now``, tz-aware in the window's tz.

    None when the kind has no windows (never). See the module docstring for DST:
    fall-back yields the first occurrence only; a spring-forward start in the
    skipped hour maps to the first real instant after the gap, where
    ``in_window`` is False (that night's window is skipped, not shifted).
    """
    spans = _check(windows, kind, now)
    if not spans:
        return None
    tz = ZoneInfo(windows.tz)
    today = now.astimezone(tz).date()
    best: datetime | None = None
    for start, _ in spans:
        for off in range(-1, 3):
            naive = datetime.combine(today + timedelta(days=off), start, tzinfo=tz)
            cand = naive.astimezone(UTC).astimezone(tz)  # fold=0; gap maps forward
            if cand > now and (best is None or cand < best):
                best = cand
    return best
