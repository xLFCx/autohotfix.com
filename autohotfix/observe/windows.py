# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Quietest-hours choice from hourly aggregates (decision 0057 r1-r4). Pure: no store, no clock.

`buckets` folds hourly rows into 24 local hour-of-day buckets; `scores` turns them into a
0..5 busyness score each (None when the bucket has under 12 samples, or no good sample of a
section); `choose` picks the quietest block of 5 covered buckets and derives the deploy and
reboot windows. A per-sample mean divides by that section's good samples (`samples` minus the
section's `missing` count), so a section that failed in busy hours never reads as quiet.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from zoneinfo import ZoneInfo

MIN_SAMPLES = 12
BLOCK = 5
_SUMS = ("samples", "load_per_core_sum", "conns_sum", "sessions_sum", "requests_total",
         "requests_samples", "job_seconds")  # fmt: skip


@dataclass(frozen=True)
class Choice:
    deploy: tuple[str, str]
    reboot: tuple[str, str]
    block_start: int


@dataclass(frozen=True)
class Refusal:
    why: str


def buckets(rows: list[tuple[datetime, dict]], tz: str) -> list[dict | None]:
    """24 merged docs by the local hour of each UTC hour (a DST repeat lands in one bucket
    twice); None where no row fell. `hours` counts the rows merged into the bucket."""
    zone = ZoneInfo(tz)
    out: list[dict | None] = [None] * 24
    for at, doc in rows:
        i = at.astimezone(zone).hour
        b = out[i]
        if b is None:
            b = out[i] = {k: 0 for k in _SUMS} | {"hours": 0, "missing": {}}
        for k in _SUMS:
            b[k] += doc.get(k, 0)
        for k, v in (doc.get("missing") or {}).items():
            b["missing"][k] = b["missing"].get(k, 0) + v
        b["hours"] += 1
    return out


_SECTIONS = ("requests", "conns", "load", "sessions")  # the `missing` keys of the means


def _means(b: dict) -> tuple[float, ...] | None:
    """The five means, or None when a section has no good sample in the bucket."""
    good = {k: b["samples"] - b.get("missing", {}).get(k, 0) for k in _SECTIONS}
    if min(good.values()) <= 0:
        return None
    rs = b["requests_samples"]
    return (
        b["requests_total"] / rs if rs else 0.0,
        b["conns_sum"] / good["conns"],
        b["load_per_core_sum"] / good["load"],
        b["sessions_sum"] / good["sessions"],
        b["job_seconds"] / b["hours"],
    )


def scores(bks: list[dict | None]) -> list[float | None]:
    """Per covered bucket the sum of five means, each divided by its maximum over the covered
    buckets (0 when that maximum is 0); None for an uncovered bucket."""
    got = {i: _means(b) for i, b in enumerate(bks) if b is not None and b["samples"] >= MIN_SAMPLES}
    means = {i: m for i, m in got.items() if m is not None}
    top = [max((m[k] for m in means.values()), default=0.0) for k in range(5)]
    return [
        None if i not in means
        else sum(m / t if t else 0.0 for m, t in zip(means[i], top, strict=True))
        for i in range(len(bks))
    ]  # fmt: skip


def _hhmm(hour: int, minute: int) -> str:
    return f"{hour % 24:02d}:{minute:02d}"


def choose(sc: list[float | None]) -> Choice | Refusal:
    """The block of 5 consecutive (wrapping) covered buckets with the lowest maximum score,
    then lowest sum, then earliest start; deploy is its middle 4 hours with a 30-minute margin
    each end, reboot the quietest of its buckets 1-3 (earliest in block order on a tie)."""
    best: tuple[float, float, int] | None = None
    for s in range(24):
        vals = [sc[(s + i) % 24] for i in range(BLOCK)]
        if any(v is None for v in vals):
            continue
        key = (round(max(vals), 9), round(sum(vals), 9), s)  # type: ignore[type-var]
        if best is None or key < best:
            best = key
    if best is None:
        bare = ", ".join(f"{i:02d}" for i, v in enumerate(sc) if v is None)
        return Refusal(f"not enough data: buckets {bare} have under {MIN_SAMPLES} samples")
    s = best[2]
    mid = min(range(1, 4), key=lambda i: (round(sc[(s + i) % 24], 9), i))  # type: ignore[type-var]
    b = s + mid
    return Choice(
        deploy=(_hhmm(s, 30), _hhmm(s + 4, 30)),
        reboot=(_hhmm(b, 0), _hhmm(b + 1, 30)),
        block_start=s,
    )
