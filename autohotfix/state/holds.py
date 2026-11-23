# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Host holds in the ledger (decision 0026).

A hold is opened by a `host_hold` row, or by any change row (a kind starting with
`change_`, e.g. `change_pip`) whose payload says `host_hold: true`. The second kind is a backstop for when the `host_hold` append itself
failed. A later `host_hold_release` row for the same host closes it. "Later" is by ledger
row id, never by timestamp.

One release closes EVERY hold open on that host at that moment. This is intended: a release
is a person confirming the host as a whole is in a known state (decision 0011 records who
and why). `since`, `reason` and `tag` come from the FIRST opening row after the host's last
release. Runs are refused while a host is held, so later opening rows on the same host are
the same incident, recorded twice.
"""

from __future__ import annotations

from dataclasses import dataclass

from autohotfix.state.store import LedgerRow, Store

HOLD = "host_hold"
RELEASE = "host_hold_release"
CHANGE_PREFIX = "change_"


@dataclass(frozen=True)
class Hold:
    host: str
    since: str
    reason: str
    tag: str | None
    row_id: int


def _opening(row: LedgerRow) -> Hold | None:
    p = row.payload if isinstance(row.payload, dict) else {}
    if row.kind == HOLD:
        reason = p.get("reason")
    elif row.kind.startswith(CHANGE_PREFIX) and p.get("host_hold") is True:
        reason = p.get("hold_reason")
    else:
        return None
    tag = p.get("tag")
    return Hold(
        str(row.host_id),
        row.at,
        reason if isinstance(reason, str) and reason else "rollback failed",
        tag if isinstance(tag, str) else None,
        row.id,
    )


def open_holds(store: Store) -> dict[str, Hold]:
    """host id -> its open hold, in the order the holds were opened."""
    open_: dict[str, Hold] = {}
    for row in store.ledger():  # ordered by id
        if row.host_id is None:
            continue
        if row.kind == RELEASE:
            open_.pop(row.host_id, None)
            continue
        hold = _opening(row)
        if hold is not None and row.host_id not in open_:
            open_[row.host_id] = hold
    return dict(sorted(open_.items(), key=lambda kv: kv[1].row_id))
