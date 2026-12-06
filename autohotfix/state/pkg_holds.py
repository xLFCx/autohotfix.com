# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Package holds in the ledger (decision 0081 r4).

Rows, host_id set, payload `tree`, `package` (already normalized), `by`, `reason`:
- `pkg_hold_set` {until: ISO UTC}, `pkg_hold_release`, `pkg_hold_expired` {until}.
A package hold is open from the scope's last set row after its last release, only while
now < until. "Later" is by ledger row id. A row of the wrong shape raises
`controls.ControlUnreadable`: callers treat that as "cannot tell", never as "none".
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from autohotfix.state.controls import ControlUnreadable, _text, _until
from autohotfix.state.store import LedgerRow, Store

SET = "pkg_hold_set"
RELEASE = "pkg_hold_release"
EXPIRED = "pkg_hold_expired"
MAX = timedelta(days=30)
_KINDS = frozenset({SET, RELEASE, EXPIRED})

Key = tuple[str, str, str]  # host, tree, normalized package


@dataclass(frozen=True)
class PkgHold:
    host: str
    tree: str
    package: str
    until: datetime
    by: str
    reason: str
    row_id: int


def normalize(kind: str, package: str) -> str:
    """PEP 503 for pip; lowercase for npm and apt."""
    if kind == "pip":
        return re.sub(r"[-_.]+", "-", package).lower()
    return package.lower()


def _key(r: LedgerRow) -> Key:
    if not isinstance(r.host_id, str) or not r.host_id:
        raise ControlUnreadable(r.id, f"{r.kind} with host_id {r.host_id!r}")
    return (r.host_id, _text(r, "tree"), _text(r, "package"))


def _rows(store: Store) -> list[tuple[LedgerRow, Key]]:
    out = []
    for r in store.ledger(kinds=_KINDS):
        _text(r, "by")
        _text(r, "reason")
        if r.kind in (SET, EXPIRED):
            _until(r)
        out.append((r, _key(r)))
    return out


def _hold(r: LedgerRow, k: Key) -> PkgHold:
    return PkgHold(k[0], k[1], k[2], _until(r), _text(r, "by"), _text(r, "reason"), r.id)


def _now(now: datetime) -> None:
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must be timezone-aware")


def _latest_set(store: Store) -> dict[Key, PkgHold]:
    """Each scope's last set row, unless a release row came after it."""
    last: dict[Key, PkgHold] = {}
    for r, k in _rows(store):
        if r.kind == SET:
            last[k] = _hold(r, k)
        elif r.kind == RELEASE:
            last.pop(k, None)
    return last


def open_pkg_holds(store: Store, now: datetime) -> dict[Key, PkgHold]:
    _now(now)
    return {k: h for k, h in _latest_set(store).items() if now < h.until}


def expire(store: Store, now: datetime) -> list[PkgHold]:
    """Write one `pkg_hold_expired` per hold whose until passed and that has no expired or
    release row after its set row. Idempotent: a second call writes nothing."""
    _now(now)
    pending: dict[Key, PkgHold] = {}
    for r, k in _rows(store):
        if r.kind == SET:
            pending[k] = _hold(r, k)
        else:  # release or expired closes the set before it
            pending.pop(k, None)
    done = [h for h in pending.values() if h.until <= now]
    for h in done:
        store.ledger_append(
            EXPIRED,
            h.host,
            {
                "tree": h.tree,
                "package": h.package,
                "by": h.by,
                "reason": h.reason,
                "until": h.until.astimezone(UTC).isoformat(),
            },
        )
    return done
