# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`apt_security/<host>`: one alert per live-config host while security updates are pending
(decisions 0061, 0080 r5; ruling R16).

It reads only the host's newest `apt_outcome` row (`engine._apt_outcome`): the engine writes
one per host only when that run's apt plan COMPLETED and nothing raised, so a run that skipped
apt (the cadence wait, a busy dpkg, a failed read, a paused, held or lock-busy host, a kill
switch, a crash) leaves the previous outcome standing and can never read as "nothing pending".
One indexed query per host decodes exactly one row (launch review B6); no `run_summary` is read.

- No outcome for the host, or one older than `STALE` (the host is no longer planned): the key
  is returned as covered (held back by `deliver.due`), never RECOVERED (0021).
- An outcome with an empty `pending`: no alert, so an open one is RECOVERED.
- Otherwise the alert: title `<n> security updates pending on <host>` (fixed, no
  `autohotfix: ` prefix, capped like `build`), the body lists `name installed → version`
  (cut at `BODY_MAX` by `build`), priority `urgent` when a listed package is a priority
  package (`apt.security.is_priority`, on the name without `:arch`), else `high`. `since` is the
  earliest `first_seen` of the listed entries.
An outcome of the wrong shape raises `ControlUnreadable` (`source_failed/apt_security`).

`apt_unoffered/<host>` (decision 0064 r7 amended, 0080; ruling R1: the same reader, the same
covered and stale rules): open while the host's newest outcome lists vulnerability fixes its
apt sources do not offer (`unoffered`, written by `engine._run_apt_cve`). One alert per host
listing `source: ids fixed in version`, priority `high` (OSV's Debian and Ubuntu severity data is
patchy: no mapping), `since` the earliest `first_seen`. An outcome with no `unoffered` key (the
check was off, not done or failed; an outcome older than this source) is unknown: covered,
never RECOVERED (ruling R15). Advisories with no known fix (`unfixed`) never alert. A wrong
shape raises `ControlUnreadable` (`source_failed/apt_unoffered`).
"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta

from autohotfix._commands import EXPLAIN
from autohotfix._text import safe
from autohotfix.apt.security import is_priority
from autohotfix.config.model import Config
from autohotfix.engine._apt_outcome import KIND
from autohotfix.notify import TITLE_MAX, Alert, _cap, build
from autohotfix.notify._run_sources import row_at
from autohotfix.state.controls import ControlUnreadable
from autohotfix.state.store import LedgerRow, Store

PREFIX = "apt_security/"
UNOFFERED_PREFIX = "apt_unoffered/"
STALE = timedelta(days=7)
_FIELDS = ("name", "installed", "version", "label", "status", "first_seen")
_Plan = tuple[LedgerRow, list[dict]]


def _newest(store: Store, host_id: str) -> LedgerRow | None:
    """The host's newest `apt_outcome` row: the record of its newest COMPLETED apt plan."""
    got = store.ledger_newest(KIND, 1, host_id=host_id)
    return got[0] if got else None


def latest_apt_plan(store: Store, host_id: str) -> _Plan | None:
    """The host's newest `apt_outcome` (the newest COMPLETED apt plan) and its pending
    entries, or None when there is none. A row of the wrong shape raises."""
    r = _newest(store, host_id)
    if r is None:
        return None
    p = r.payload
    pend = p.get("pending") if isinstance(p, dict) else None
    if not isinstance(pend, list) or any(
        not isinstance(x, dict) or any(not isinstance(x.get(k), str) for k in _FIELDS) for x in pend
    ):
        raise ControlUnreadable(r.id, f"{KIND} of the wrong shape")
    return r, pend


def apt_security(
    store: Store, cfg: Config, now: datetime
) -> tuple[dict[str, Alert], frozenset[str]]:
    """(the open alerts, the keys held back: no outcome, or a stale one)."""
    out: dict[str, Alert] = {}
    unknown: set[str] = set()
    for host in sorted({h.id for h in cfg.hosts}):
        key = f"{PREFIX}{host}"
        got = latest_apt_plan(store, host)
        if got is None or now - row_at(got[0]) > STALE:
            unknown.add(key)
            continue
        pend = got[1]
        if not pend:
            continue
        urgent = any(is_priority(x["name"].split(":", 1)[0]) for x in pend)
        listed = ", ".join(
            f"{x['name']} {x['installed']} → {x['version']}" if x["installed"] else
            f"{x['name']} → {x['version']}" for x in pend
        )  # fmt: skip
        since = min(x["first_seen"] for x in pend)
        close = (
            f"install them (or let unattended-upgrades); it clears when none is pending: "
            f"{EXPLAIN} --host {host}"
        )
        a = build(key, "security updates pending on", host, listed, since, close,
                  "urgent" if urgent else "high")  # fmt: skip
        title = _cap(safe(f"{len(pend)} security updates pending on {host}"), TITLE_MAX)
        out[key] = replace(a, title=title)  # the fixed title has no "autohotfix: " prefix
    return out, frozenset(unknown)


def _good_unoffered(x: object) -> bool:
    if not isinstance(x, dict):
        return False
    ids = x.get("ids")
    return (
        all(isinstance(x.get(k), str) for k in ("source", "fixed", "first_seen"))
        and isinstance(ids, list)
        and bool(ids)
        and all(isinstance(i, str) for i in ids)
    )


def latest_unoffered(store: Store, host_id: str) -> tuple[LedgerRow, list[dict] | None] | None:
    """The host's newest `apt_outcome` and its `unoffered` entries (None: the check did not
    complete in that plan), or None when there is no outcome. A wrong shape raises."""
    r = _newest(store, host_id)
    if r is None:
        return None
    p = r.payload
    if not isinstance(p, dict):
        raise ControlUnreadable(r.id, f"{KIND} of the wrong shape")
    if "unoffered" not in p:
        return r, None
    items = p["unoffered"]
    if not isinstance(items, list) or not all(_good_unoffered(x) for x in items):
        raise ControlUnreadable(r.id, f"{KIND} unoffered of the wrong shape")
    return r, items


def apt_unoffered(
    store: Store, cfg: Config, now: datetime
) -> tuple[dict[str, Alert], frozenset[str]]:
    """(the open alerts, the keys held back: no outcome, a stale one, or no completed check)."""
    out: dict[str, Alert] = {}
    unknown: set[str] = set()
    for host in sorted({h.id for h in cfg.hosts}):
        key = f"{UNOFFERED_PREFIX}{host}"
        got = latest_unoffered(store, host)
        if got is None or got[1] is None or now - row_at(got[0]) > STALE:
            unknown.add(key)
            continue
        items = got[1]
        if not items:
            continue
        listed = "; ".join(
            f"{x['source']}: {', '.join(x['ids'])} fixed in {x['fixed']}" for x in items
        )
        since = min(x["first_seen"] for x in items)
        close = (
            "add the security source to the host's apt sources, or lift the hold or pin, then "
            f"update; it clears when every fix is offered or installed: {EXPLAIN} --host {host}"
        )
        out[key] = build(key, "vulnerability fixes not offered by apt sources on", host, listed,
                         since, close, "high")  # fmt: skip
    return out, frozenset(unknown)
