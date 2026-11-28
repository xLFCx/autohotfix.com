# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Quietest-hours choice from hourly aggregates (decision 0057 r1-r5). Pure: no store, no clock.

`buckets` folds hourly rows into 24 local hour-of-day buckets; `scores` turns them into a
0..5 busyness score each (None when `uncovered` names a reason: under 12 samples, no good
sample of a section, or no request counted); `choose` picks the quietest block of 5 covered
buckets and derives the deploy and reboot windows. A per-sample mean divides by that
section's good samples (`samples` minus the section's `missing` count), so a section that
failed in busy hours never reads as quiet. Jobs seconds scale by samples / good jobs
samples, where a good jobs sample is a read interval counted at fold time (`jobs_samples`;
legacy rows without it fall back to `samples` minus `missing["jobs"]`).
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
            b = out[i] = {k: 0 for k in _SUMS} | {"hours": 0, "jobs_samples": 0, "missing": {}}
        for k in _SUMS:
            b[k] += doc.get(k, 0)
        gj = doc.get("jobs_samples")  # legacy rows: the missing-based count
        b["jobs_samples"] += (
            gj if gj is not None else doc["samples"] - (doc.get("missing") or {}).get("jobs", 0)
        )
        for k, v in (doc.get("missing") or {}).items():
            b["missing"][k] = b["missing"].get(k, 0) + v
        b["hours"] += 1
    return out


_SECTIONS = ("requests", "conns", "load", "sessions", "jobs")  # the `missing` keys


def _good(b: dict) -> dict[str, int]:
    good = {k: b["samples"] - b.get("missing", {}).get(k, 0) for k in _SECTIONS}
    return good | {"jobs": b["jobs_samples"]}


def _why(b: dict | None) -> str | None:
    """Why a bucket is uncovered (decision 0057 r1, r2, r5), or None when it is covered."""
    if b is None or b["samples"] < MIN_SAMPLES:
        return f"under {MIN_SAMPLES} samples"
    for k, n in _good(b).items():
        if n <= 0:
            return f"no good {k} sample"
    if b["requests_samples"] <= 0:
        return "no request counted"
    return None


def uncovered(bks: list[dict | None]) -> dict[int, str]:
    """Bucket index -> the reason it has no score."""
    return {i: w for i, b in enumerate(bks) if (w := _why(b)) is not None}


def _means(b: dict) -> tuple[float, ...]:
    """The five means of a covered bucket; each divides by its section's good samples."""
    good = _good(b)
    return (
        b["requests_total"] / b["requests_samples"],
        b["conns_sum"] / good["conns"],
        b["load_per_core_sum"] / good["load"],
        b["sessions_sum"] / good["sessions"],
        b["job_seconds"] * b["samples"] / good["jobs"] / b["hours"],
    )


def scores(bks: list[dict | None]) -> list[float | None]:
    """Per covered bucket the sum of five means, each divided by its maximum over the covered
    buckets (0 when that maximum is 0); None exactly for the buckets of `uncovered`."""
    bad = uncovered(bks)
    means = {i: _means(b) for i, b in enumerate(bks) if b is not None and i not in bad}
    top = [max((m[k] for m in means.values()), default=0.0) for k in range(5)]
    return [
        None if i not in means
        else sum(m / t if t else 0.0 for m, t in zip(means[i], top, strict=True))
        for i in range(len(bks))
    ]  # fmt: skip


def _hhmm(hour: int, minute: int) -> str:
    return f"{hour % 24:02d}:{minute:02d}"


def choose(sc: list[float | None], why: dict[int, str] | None = None) -> Choice | Refusal:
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
        why = why or {}
        bare = "; ".join(
            f"{i:02d} {why.get(i, f'under {MIN_SAMPLES} samples')}"
            for i, v in enumerate(sc)
            if v is None
        )
        return Refusal(f"not enough data: {bare}")
    s = best[2]
    mid = min(range(1, 4), key=lambda i: (round(sc[(s + i) % 24], 9), i))  # type: ignore[type-var]
    b = s + mid
    return Choice(
        deploy=(_hhmm(s, 30), _hhmm(s + 4, 30)),
        reboot=(_hhmm(b, 0), _hhmm(b + 1, 30)),
        block_start=s,
    )
