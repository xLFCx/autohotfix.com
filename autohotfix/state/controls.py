# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Operator controls in the ledger: the kill switch (decision 0034) and per-host pauses with
a mandatory expiry (decision 0033).

Rows (payloads always carry `by` and `reason`; "later" is by ledger row id, never by time):
- `kill_switch_set` / `kill_switch_clear`, host_id None. The switch is set while the last
  set row has no clear row after it.
- `host_pause` {until: ISO UTC} / `host_pause_release`, host_id set. A pause is open from
  the host's last pause row after its last release, only while now < until: an expired
  pause lifts by itself.

A control row of the wrong shape raises `ControlUnreadable`: callers treat that as "do not
write", never as "nothing is set".
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

from autohotfix.config.access import is_paused
from autohotfix.config.model import Config
from autohotfix.state.store import LedgerRow, Store

KILL_SET = "kill_switch_set"
KILL_CLEAR = "kill_switch_clear"
PAUSE = "host_pause"
PAUSE_RELEASE = "host_pause_release"
_KINDS = frozenset({KILL_SET, KILL_CLEAR, PAUSE, PAUSE_RELEASE})


class ControlUnreadable(Exception):
    def __init__(self, row_id: int, problem: str) -> None:
        super().__init__(f"control row {row_id}: {problem}")
        self.row_id = row_id
        self.problem = problem


@dataclass(frozen=True)
class Flag:
    since: str
    by: str
    reason: str
    row_id: int


@dataclass(frozen=True)
class Pause:
    host: str
    until: datetime
    by: str
    reason: str
    row_id: int


def _text(row: LedgerRow, key: str) -> str:
    v = row.payload.get(key)
    if not isinstance(v, str) or not v.strip():
        raise ControlUnreadable(row.id, f"payload has no usable {key!r}")
    return v


def _until(row: LedgerRow) -> datetime:
    raw = row.payload.get("until")
    try:
        if not isinstance(raw, str):
            raise TypeError("not a string")
        until = datetime.fromisoformat(raw)
        if until.tzinfo is None or until.utcoffset() is None:
            raise ValueError("no timezone")
    except (TypeError, ValueError) as e:
        raise ControlUnreadable(row.id, f"unparseable 'until' {raw!r}: {e}") from None
    return until.astimezone(UTC)


def _rows(store: Store) -> list[LedgerRow]:
    rows = [r for r in store.ledger() if r.kind in _KINDS]
    for r in rows:
        _text(r, "by")
        _text(r, "reason")
        scoped = r.kind in (PAUSE, PAUSE_RELEASE)
        if scoped != (r.host_id is not None):
            raise ControlUnreadable(r.id, f"{r.kind} with host_id {r.host_id!r}")
        if r.kind == PAUSE:
            _until(r)
    return rows


def kill_switch(store: Store) -> Flag | None:
    flag: Flag | None = None
    for r in _rows(store):
        if r.kind == KILL_SET:
            flag = Flag(r.at, _text(r, "by"), _text(r, "reason"), r.id)
        elif r.kind == KILL_CLEAR:
            flag = None
    return flag


def pauses(store: Store, now: datetime) -> dict[str, Pause]:
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    open_: dict[str, Pause] = {}
    for r in _rows(store):
        host = str(r.host_id)
        if r.kind == PAUSE:
            open_[host] = Pause(host, _until(r), _text(r, "by"), _text(r, "reason"), r.id)
        elif r.kind == PAUSE_RELEASE:
            open_.pop(host, None)
    return {h: p for h, p in open_.items() if now < p.until}


@dataclass(frozen=True)
class PauseSource:
    """One live reason a host is paused: the config's `paused_until` or an open ledger pause."""

    source: Literal["config", "ledger"]
    until: datetime
    by: str | None  # None for the config source: it records no operator
    reason: str | None


def pause_sources(cfg: Config, store: Store, host_id: str, now: datetime) -> list[PauseSource]:
    """Every live pause on the host, config first (decision 0045: the one reader).

    Raises `ControlUnreadable` / `ValueError` when it cannot tell; never returns [] for that.
    A host the config does not know has no config source (its ledger pause still counts).
    """
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    out: list[PauseSource] = []
    cfg_until = next((h.paused_until for h in cfg.hosts if h.id == host_id), None)
    if cfg_until is not None and is_paused(cfg, host_id, now):
        out.append(
            PauseSource("config", datetime.fromisoformat(cfg_until).astimezone(UTC), None, None)
        )
    p = pauses(store, now).get(host_id)
    if p is not None:
        out.append(PauseSource("ledger", p.until, p.by, p.reason))
    return out


def paused(cfg: Config, store: Store, host_id: str, now: datetime) -> str:
    """'' or why the host is paused: config `paused_until`, or an open ledger pause."""
    live = pause_sources(cfg, store, host_id, now)
    if not live:
        return ""
    first = live[0]
    if first.source == "config":
        until = next(h.paused_until for h in cfg.hosts if h.id == host_id)
        return f"host paused until {until} (config)"
    return f"host paused until {first.until.isoformat()} by {first.by}: {first.reason}"
