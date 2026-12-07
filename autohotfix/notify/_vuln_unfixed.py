# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`vuln_unfixed/<host>`: one alert per live-config host while a pip or npm package has a
known vulnerability with no fixed release, or one whose fix a package hold or a pin keeps out
(decisions 0081 r5, 0061; the counterpart of `apt_unoffered/<host>`).

It reads the newest `run_summary` only. A row of the host whose `unfixed` list is not empty
counts whatever its status (`held_upstream` for a no-fix or package-held row, an update row
with a partial "no fixed release" tail, a `did_not_run` row among others), so a package hold
never silences it. A `held_upstream` row's FIXABLE ids (`vulns`) count too: a package hold or
a pin keeps that fix out (`views.held.held_vulnerable`, final review I1; the entry then ends
`(fix held back: <blocker>)`). A `did_not_run` row with `vulns` and no hit on the host holds
the key back (re-review N1): the row never reached a verdict, so whether its fix is still held
is unknown, as for a tree missing from `read_trees`. The body lists `<tree> <package>: <ids>`; `since` is the earliest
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
from autohotfix.views.held import held_vulnerable

PREFIX = "vuln_unfixed/"
STALE = timedelta(days=7)
UNKNOWN_SINCE = "unknown"  # same fixed word as `alerts.UNKNOWN_SINCE` (no import cycle)


def _ids(row_id: int, x: dict, k: str) -> list[str]:
    u = x.get(k, [])
    if not isinstance(u, list) or not all(isinstance(i, str) for i in u):
        raise ControlUnreadable(row_id, f"run_summary row with a wrong {k}")
    return u


def _unfixed(row_id: int, x: dict) -> list[str]:
    return _ids(row_id, x, "unfixed")


def _unplanned_vuln(row_id: int, x: dict) -> bool:
    """A did_not_run row with vulnerability ids: its tree was read, but the row never reached
    a verdict, so whether its fix is still held back is unknown (0021): the key is held back,
    like a tree missing from `read_trees`, never RECOVERED and never opened from it alone."""
    return x.get("status") == "did_not_run" and bool(_ids(row_id, x, "vulns"))


def _hit(row_id: int, x: dict) -> tuple[list[str], bool]:
    """(the ids this row alerts for, whether a fix exists but is held back). Any row's
    `unfixed`; a `held_upstream` row's `vulns` too (`views.held.held_vulnerable`, the test the
    Held upstream mark and the Hosts dot use): a package hold or a pin keeps that fix out."""
    u = _unfixed(row_id, x)
    if not held_vulnerable(x):
        return u, False
    fixable = [i for i in _ids(row_id, x, "vulns") if i not in u]
    return u + fixable, bool(fixable)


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
        hit = [(x, u, f) for x in rows if x["host"] == host for u, f in [_hit(r.id, x)] if u]
        if not hit:
            if any(_unplanned_vuln(r.id, x) for x in rows if x["host"] == host):
                unknown.add(key)  # 0021: a held fix may still be held; not re-checked
            continue
        first = seen.first_seen(store, host)
        stamps = [
            first[k]
            for x, _, _ in hit
            if (k := (host, str(x.get("tree", "")), str(x.get("name", "")))) in first
        ]
        since = min(stamps).isoformat(timespec="microseconds") if stamps else UNKNOWN_SINCE
        listed = "; ".join(
            f"{x.get('tree', '')} {x.get('name', '')}: {', '.join(u)}"
            + (f" (fix held back: {str(x.get('why', '')).split('; ', 1)[0]})" if f else "")
            for x, u, f in hit
        )
        held = any(f for _, _, f in hit)
        close = (
            "no fixed release yet, or a fix held back by a package hold or a pin; it clears "
            "at the first run that no longer holds the fix back (the package hold released, "
            "or the pin moved) or no longer finds the package vulnerable: "
            f"{EXPLAIN} --host {host}"
            if held
            else "no fixed release yet; it clears at the first run that finds a fixed release "
            "(the row becomes an update) or no longer finds the package vulnerable: "
            f"{EXPLAIN} --host {host}"
        )
        title = "known vulnerabilities not fixed on" if held else (
            "vulnerabilities with no fixed release on")  # fmt: skip
        out[key] = build(key, title, host, listed, since, close, "high")
    return out, frozenset(unknown)
