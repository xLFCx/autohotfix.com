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
from collections.abc import Mapping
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
# One package name as a person may hold it (decision 0081 r4: exact scope, no wildcards): the
# CLI, the board and the action itself refuse anything else (no `*`, `?`, `[`, space or control
# character). Covers pip, scoped npm (`@scope/name`) and apt (`libstdc++6`) names.
PACKAGE_RE = re.compile(r"\A[A-Za-z0-9@][A-Za-z0-9._/@+-]{0,213}\Z")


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


APT_TREE = "apt"  # the tree of an apt package hold (decision 0081 r4)
# The why of a planner/change entry handed no package holds (None): never "none held" (0021).
NOT_READ = "package holds not read (decision 0081)"
PULL_IN = "would pull in held package"  # a change set with a held package besides its own


def pulled_in(holds: Mapping[Key, PkgHold], host: str, tree: str, kind: str, names) -> str | None:
    """The why when any of `names` (a change set) is held in (host, tree), else None."""
    for n in sorted(names):
        if (h := held(holds, host, tree, kind, n)) is not None:
            return f"{PULL_IN} {normalize(kind, n)} ({why(h)})"
    return None


def held(
    holds: Mapping[Key, PkgHold], host: str, tree: str, kind: str, name: str
) -> PkgHold | None:
    """The open package hold on `name` in (host, tree), or None. Both names are compared
    normalized for `kind`: a row a writer stored unnormalized still holds (fails toward
    holding)."""
    want = normalize(kind, name)
    for (h, t, p), hold in holds.items():
        if h == host and t == tree and normalize(kind, p) == want:
            return hold
    return None


def why(h: PkgHold) -> str:
    """The why of a held row (decision 0081 r4): the person, the expiry and the reason."""
    return f"package hold by {h.by} until {h.until.astimezone(UTC):%Y-%m-%d %H:%M} UTC: {h.reason}"
