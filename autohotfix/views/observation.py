# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""What the board's observation page shows (decision 0071 r2-r5; scoring is 0057).

`host_status` is the `observe status` row (moved from `_cli_observe`, unchanged). `strip` is
the 24-hour busyness strip and the window preview; it reads the same rows and makes the same
`windows` calls in the same order as `observe.propose._decide`, so the two cannot disagree.
Every failure raises (a bad stored row: "cannot tell"); nothing here writes.
"""

from __future__ import annotations

import math
from datetime import UTC, datetime, timedelta

from autohotfix.config.model import Host
from autohotfix.observe import windows
from autohotfix.observe.propose import LEDGER_KIND
from autohotfix.state import observe
from autohotfix.state.store import Store

PROPOSE_KIND = LEDGER_KIND  # the ledger kind `observe propose` writes
SLOT = timedelta(minutes=5)
_FLOATS = ("load_per_core_sum", "job_seconds")  # fold keeps these as float sums
MAX_INT = 2**53  # a stored count or integer sum above this is not a real reading
HOURS = range(1, 721)  # a period's length, as `observe.start` takes it


def _iso(t: datetime | None) -> str | None:
    return None if t is None else t.astimezone(UTC).isoformat(timespec="seconds")


def _refusal(store: Store, host_id: str) -> str | None:
    for row in reversed(store.ledger(host_id)):
        p = row.payload if isinstance(row.payload, dict) else {}
        if row.kind == PROPOSE_KIND and p.get("outcome") == "refused":
            why = p.get("why")
            return why if isinstance(why, str) else ""
    return None


def check_period_hours(hours: object) -> None:
    """ValueError/TypeError unless `hours` is an int of 1-720 (safe to build a timedelta from)."""
    if isinstance(hours, bool) or not isinstance(hours, int):
        raise TypeError(f"observe period_hours is {type(hours).__name__}")
    if hours not in HOURS:
        raise ValueError("observe period_hours is not 1-720")


def host_status(store: Store, host_id: str, now: datetime) -> dict:
    st = observe.host_state(store, host_id)
    if st is not None:
        check_period_hours(st.period_hours)
    start = st.period_start if st else None
    hours = st.period_hours if st else observe.DEFAULT_HOURS
    end = start + timedelta(hours=hours) if start else None
    got = expected = 0
    if start is not None and end is not None:
        upto = min(now, end)
        expected = max(0, min(int((upto - start) / SLOT), hours * 12))
        got = sum(d.get("samples", 0) for h, d in observe.hours(store, host_id, start) if h < end)
    return {
        "host": host_id,
        "period_start": _iso(start),
        "period_end": _iso(end),
        "got": got,
        "expected": expected,
        "coverage": round(100 * got / expected) if expected else None,
        "last_sample": _iso(st.last_at) if st else None,
        "last_error": st.last_error if st else None,
        "complete": end is not None and now >= end,
        "last_propose_refusal": _refusal(store, host_id),
    }


def _num(v: object, name: str, *, whole: bool) -> None:
    ok = isinstance(v, int) if whole else isinstance(v, (int, float))
    if isinstance(v, bool) or not ok:
        raise TypeError(f"observe hour doc: {name} is {type(v).__name__}")
    if not v >= 0:  # also rejects NaN
        raise ValueError(f"observe hour doc: {name} is negative")
    if whole and v > MAX_INT:
        raise ValueError(f"observe hour doc: {name} is above 2**53")
    if not whole and not math.isfinite(v):
        raise ValueError(f"observe hour doc: {name} is not finite")


def check_hour_doc(doc: object) -> None:
    """Raise TypeError/ValueError (never KeyError) unless `doc` is a usable stored hour."""
    if not isinstance(doc, dict):
        raise TypeError(f"observe hour doc is {type(doc).__name__}")
    for k in windows._SUMS:
        if k not in doc:
            raise ValueError(f"observe hour doc: {k} missing")
        _num(doc[k], k, whole=k not in _FLOATS)
    if "jobs_samples" in doc:  # absent: the legacy row
        _num(doc["jobs_samples"], "jobs_samples", whole=True)
    miss = doc.get("missing")
    if miss is None:
        return
    if not isinstance(miss, dict):
        raise TypeError(f"observe hour doc: missing is {type(miss).__name__}")
    for k, v in miss.items():
        if not isinstance(k, str):
            raise TypeError("observe hour doc: missing key is not a string")
        _num(v, f"missing[{k}]", whole=True)


def strip(store: Store, host: Host) -> dict | None:
    """The host's 24 local-hour cells and window preview; None when it was never observed."""
    st = observe.host_state(store, host.id)
    if st is None or st.period_start is None:
        return None
    check_period_hours(st.period_hours)
    tz = host.windows.tz
    rows = observe.hours(store, host.id, st.period_start)
    for _, doc in rows:
        check_hour_doc(doc)
    bks = windows.buckets(rows, tz)
    sc = windows.scores(bks)
    if not all(v is None or math.isfinite(v) for v in sc):
        raise ValueError("observe score is not finite")
    why = windows.uncovered(bks)
    ch = windows.choose(sc, why)
    refused = isinstance(ch, windows.Refusal)
    block = set() if refused else {(ch.block_start + i) % 24 for i in range(windows.BLOCK)}
    reboot = None if refused else int(ch.reboot[0][:2])
    cells = [
        {"hour": i, "score": sc[i], "why": why.get(i), "in_block": i in block,
         "reboot": i == reboot}
        for i in range(24)
    ]  # fmt: skip
    preview = None if refused else {"deploy": list(ch.deploy), "reboot": list(ch.reboot)}
    return {"tz": tz, "cells": cells, "preview": preview, "refusal": ch.why if refused else None}
