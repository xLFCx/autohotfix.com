# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Host holds in the ledger (decision 0026): a `host_hold` row opens a hold; a later
`host_hold_release` row for the same host closes it. "Later" is by ledger row id, never by
timestamp. Only a person releases a hold, with who and why recorded (decision 0011)."""

from __future__ import annotations

from autohotfix.state.store import LedgerRow, Store

HOLD = "host_hold"
RELEASE = "host_hold_release"


def open_holds(store: Store) -> dict[str, LedgerRow]:
    """host id -> the latest `host_hold` row that no later release closed, in id order."""
    open_: dict[str, LedgerRow] = {}
    for row in store.ledger():  # ordered by id
        if row.host_id is None:
            continue
        if row.kind == HOLD:
            open_.pop(row.host_id, None)
            open_[row.host_id] = row
        elif row.kind == RELEASE:
            open_.pop(row.host_id, None)
    return dict(sorted(open_.items(), key=lambda kv: kv[1].id))
