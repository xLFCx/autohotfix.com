# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`vuln_unfixed/<host>`: one alert per live-config host while a pip or npm package has a
known vulnerability with no fixed release (decisions 0081 r5, 0061; the counterpart of
`apt_unoffered/<host>`).

It reads the newest `run_summary` only. A row of the host whose `unfixed` list is not empty
counts whatever its status (`held_upstream` for a no-fix or package-held row, an update row
with a partial "no fixed release" tail, a `did_not_run` row among others), so a package hold
never silences it. The body lists `<tree> <package>: <ids>`; `since` is the earliest
`row_seen.first_seen` of those (host, tree, package) rows, else UNKNOWN_SINCE. It recovers when
no row of the host carries one. A summary from before 0081 has no `unfixed` key: read as [].

Unknown (the key is covered, never RECOVERED, 0021): no summary, the newest one older than
`STALE`, or every row of the host in the newest summary is `did_not_run` (nothing was read).
A row whose `unfixed` is not a list of strings raises `ControlUnreadable`
(`source_failed/vuln_unfixed`).
"""

from __future__ import annotations

from datetime import datetime, timedelta

from autohotfix._commands import EXPLAIN
from autohotfix.config.model import Config
from autohotfix.engine.run import SUMMARY
from autohotfix.notify import Alert, build
from autohotfix.notify._run_sources import _rows, row_at
from autohotfix.state import seen
from autohotfix.state.controls import ControlUnreadable
from autohotfix.state.store import Store

PREFIX = "vuln_unfixed/"
STALE = timedelta(days=7)
UNKNOWN_SINCE = "unknown"  # same fixed word as `alerts.UNKNOWN_SINCE` (no import cycle)


def _unfixed(row_id: int, x: dict) -> list[str]:
    u = x.get("unfixed", [])
    if not isinstance(u, list) or not all(isinstance(i, str) for i in u):
        raise ControlUnreadable(row_id, "run_summary row with a wrong unfixed")
    return u


def vuln_unfixed(
    store: Store, cfg: Config, now: datetime
) -> tuple[dict[str, Alert], frozenset[str]]:
    """(the open alerts, the keys held back: no summary, a stale one, or nothing read)."""
    hosts = sorted({h.id for h in cfg.hosts})
    got = store.ledger_newest(SUMMARY, 1)
    if not got or now - row_at(got[0]) > STALE:
        return {}, frozenset(f"{PREFIX}{h}" for h in hosts)
    r = got[0]
    rows = _rows(r)
    out: dict[str, Alert] = {}
    unknown: set[str] = set()
    for host in hosts:
        key = f"{PREFIX}{host}"
        mine = [x for x in rows if x["host"] == host]
        if mine and all(x["status"] == "did_not_run" for x in mine):
            unknown.add(key)
            continue
        hit = [(x, u) for x in mine if (u := _unfixed(r.id, x))]
        if not hit:
            continue
        first = seen.first_seen(store, host)
        stamps = [
            first[k]
            for x, _ in hit
            if (k := (host, str(x.get("tree", "")), str(x.get("name", "")))) in first
        ]
        since = min(stamps).isoformat(timespec="microseconds") if stamps else UNKNOWN_SINCE
        listed = "; ".join(
            f"{x.get('tree', '')} {x.get('name', '')}: {', '.join(u)}" for x, u in hit
        )
        close = (
            "no fixed release yet; it clears when a fixed release appears and is installed, "
            f"or the package is removed: {EXPLAIN} --host {host}"
        )
        out[key] = build(key, "vulnerabilities with no fixed release on", host, listed, since,
                         close, "high")  # fmt: skip
    return out, frozenset(unknown)
