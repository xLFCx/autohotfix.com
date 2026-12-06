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

A key is RECOVERED only when the host's trees were READ (decision 0021: never inferred from
the shape of the rows). The engine writes `read_trees` into every summary: the sorted
`[host, tree]` pairs whose plan ran to the end (inventory and vulnerability scan done), a clean
tree with zero rows included, a paused, held, lock_busy, kill_switch, breaker or did_not_run
host or tree left out. A host's key is covered (held back, never RECOVERED, never re-sent)
unless EVERY enabled pip/npm tree of the host in the live config is in `read_trees`. No
summary, one older than `STALE`, or one without `read_trees` (an older format) holds every key
back. A host with no enabled pip/npm tree has no key. Unfixed rows on read trees alert; none
is a real recovery.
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
    """(the open alerts, the keys held back: a tree not read, no summary, or a stale one)."""
    watched = {
        h.id: [t.path for t in h.trees if t.enabled] for h in sorted(cfg.hosts, key=lambda h: h.id)
    }
    hosts = [h for h, trees in watched.items() if trees]
    got = store.ledger_newest(SUMMARY, 1)
    if not got or now - row_at(got[0]) > STALE:
        return {}, frozenset(f"{PREFIX}{h}" for h in hosts)
    r = got[0]
    rows = _rows(r)
    read = r.payload.get("read_trees")
    if not isinstance(read, list):  # an older summary: nothing proves a tree was read
        return {}, frozenset(f"{PREFIX}{h}" for h in hosts)
    known = {tuple(x) for x in read if isinstance(x, list) and len(x) == 2}
    out: dict[str, Alert] = {}
    unknown: set[str] = set()
    for host in hosts:
        key = f"{PREFIX}{host}"
        if any((host, t) not in known for t in watched[host]):
            unknown.add(key)
            continue
        hit = [(x, u) for x in rows if x["host"] == host and (u := _unfixed(r.id, x))]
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
