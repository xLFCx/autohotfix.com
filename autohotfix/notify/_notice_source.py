# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""One-shot notices from `apt_mode` ledger rows (decisions 0061 r5 amendment, 0080 r1).

The engine writes an `apt_mode` row `{host, watch, why}` when a host's mode read differs from
its newest such row (or there is none). A row that has an earlier row for the same host is a
CHANGE and becomes one `notice` of priority `default`, key `notice/<row id>`; a host's first
row is not a change. A notice is due on a channel until `deliver.record` has written its
`notify_sent` row there, so a send that failed on a channel is tried again on the next pass,
exactly like an alert (`deliver._for_channel` drops a notice whose key already has a sent
row on that channel). It is never repeated and never recovered. Only changes from the last
`WINDOW` (7 days) and only for hosts in the live config are notices: a newly added channel
does not get the whole history, and a host removed from the config stays quiet. A row that
cannot be read (wrong shape, or an unreadable time) is skipped: only this module's own
engine writes these rows.
"""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import replace
from datetime import datetime, timedelta

from autohotfix._text import safe
from autohotfix.notify import TITLE_MAX, Alert, build
from autohotfix.notify._run_sources import row_at
from autohotfix.state.controls import ControlUnreadable
from autohotfix.state.store import Store

KIND = "apt_mode"
WINDOW = timedelta(days=7)  # M2: older mode changes are history, not news
_CLOSE = "nothing to do; check the host's unattended-upgrades setting if this was not intended"


def _read(p: object) -> tuple[str, bool, str] | None:
    if not isinstance(p, dict):
        return None
    host, watch, why = p.get("host"), p.get("watch"), p.get("why")
    if not isinstance(host, str) or not host or not isinstance(watch, bool):
        return None
    return host, watch, why if isinstance(why, str) else ""


def notices(store: Store, hosts: Collection[str], now: datetime) -> list[Alert]:
    """The mode-change notices of the last `WINDOW` for the live-config `hosts`, oldest
    first. Which channel still needs one is `deliver`'s call (a sent row per channel)."""
    live = set(hosts)
    prev: dict[str, bool] = {}
    out: list[Alert] = []
    for r in store.ledger(kinds=(KIND,)):
        got = _read(r.payload)
        if got is None:
            continue
        host, watch, why = got
        was = prev.get(host)
        prev[host] = watch
        if was is None or was == watch or host not in live:
            continue  # the first read is not a change; a repeat of the same mode is not either
        try:
            if now - row_at(r) > WINDOW:
                continue
        except ControlUnreadable:
            continue
        key = f"notice/{r.id}"
        state = "on" if watch else "off"
        a = build(key, "apt mode", host, why or "mode changed", r.at, _CLOSE, "default")
        title = safe(f"apt mode {host}: unattended-upgrades is now {state}")[:TITLE_MAX]
        out.append(replace(a, title=title))  # the fixed title has no "autohotfix: " prefix
    return out
