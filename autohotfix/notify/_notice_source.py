# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""One-shot notices from `apt_mode` ledger rows (decisions 0061 r5 amendment, 0080 r1).

The engine writes an `apt_mode` row `{host, watch, why}` when a host's mode read differs from
its newest such row (or there is none). A row that has an earlier row for the same host is a
CHANGE and becomes one `notice` of priority `default`, key `notice/<row id>`; a host's first
row is not a change. A notice is due on a channel until `deliver.record` has written its
`notify_sent` row there, so a send that failed on a channel is tried again on the next pass,
exactly like an alert. It is never repeated and never recovered. A row that cannot be read
(wrong shape) is skipped: only this module's own engine writes these rows.
"""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import replace

from autohotfix._text import safe
from autohotfix.notify import TITLE_MAX, Alert, build
from autohotfix.state.store import Store

KIND = "apt_mode"
_SENT = "notify_sent"
_CLOSE = "nothing to do; check the host's unattended-upgrades setting if this was not intended"


def _read(p: object) -> tuple[str, bool, str] | None:
    if not isinstance(p, dict):
        return None
    host, watch, why = p.get("host"), p.get("watch"), p.get("why")
    if not isinstance(host, str) or not host or not isinstance(watch, bool):
        return None
    return host, watch, why if isinstance(why, str) else ""


def _sent(store: Store) -> dict[str, set[str]]:
    """key -> the channels with a `notify_sent` row for it (only `notice/` keys)."""
    out: dict[str, set[str]] = {}
    for r in store.ledger(kinds=(_SENT,)):
        p = r.payload
        key, ch = (p.get("key"), p.get("channel")) if isinstance(p, dict) else (None, None)
        if isinstance(key, str) and key.startswith("notice/") and isinstance(ch, str):
            out.setdefault(key, set()).add(ch)
    return out


def notices(store: Store, channels: Collection[str] | None = None) -> list[Alert]:
    """The mode-change notices not yet sent, oldest first. With `channels`, a notice stays
    until every named channel has a sent row (`deliver.due` then sends it only where missing);
    without, until any channel has one."""
    sent = _sent(store)
    prev: dict[str, bool] = {}
    out: list[Alert] = []
    for r in store.ledger(kinds=(KIND,)):
        got = _read(r.payload)
        if got is None:
            continue
        host, watch, why = got
        was = prev.get(host)
        prev[host] = watch
        if was is None or was == watch:
            continue  # the first read is not a change; a repeat of the same mode is not either
        key = f"notice/{r.id}"
        done = sent.get(key, set())
        if (set(channels) <= done) if channels is not None else bool(done):
            continue
        state = "on" if watch else "off"
        a = build(key, "apt mode", host, why or "mode changed", r.at, _CLOSE, "default")
        title = safe(f"apt mode {host}: unattended-upgrades is now {state}")[:TITLE_MAX]
        out.append(replace(a, title=title))  # the fixed title has no "autohotfix: " prefix
    return out
