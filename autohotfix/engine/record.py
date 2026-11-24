# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Ledger rows of a lane run: the start row, the result row and the hold row.

Shared by the CLI and the scheduler. The caller owns the store (open, close).
"""

from __future__ import annotations

import sys
import time
from collections.abc import Callable

from autohotfix.state.holds import HOLD, STARTED
from autohotfix.state.store import Store

_HOLD_TRIES = 3
_HOLD_RETRY_S = 0.5


def record_start(store: Store, host_id: str, tag: str, tree: str, lane: str, waivers: dict) -> None:
    """Final review I5: the `change_started` row, appended immediately before the first
    write. Until the change row with the same host and tag follows, it holds the host
    (state/holds.py), so a process that dies mid-change leaves the host held. Raises when
    the row cannot be appended: the change then does not proceed."""
    payload = {"host": host_id, "tag": tag, "tree": tree, "lane": lane, "waivers": waivers}
    store.ledger_append(STARTED, host_id, payload)


def record_result(store: Store, kind: str, host_id: str, payload: dict) -> int:
    """The change / plan row of the run. Raises when it cannot be appended."""
    return store.ledger_append(kind, host_id, payload)


def record_hold(
    open_store: Callable[[], Store],
    host_id: str,
    hold: dict,
    sleep: Callable[[float], None] = time.sleep,
) -> bool:
    """Decision 0026: the hold row is written on its own, before the change row, with up to
    3 tries 0.5 s apart (a locked DB is usually transient; the store is opened and closed
    inside each try). If all fail, the change row's `host_hold: true` still holds the host
    (state/holds.py)."""
    for i in range(_HOLD_TRIES):
        try:
            store = open_store()
            try:
                store.ledger_append(HOLD, host_id, hold)
            finally:
                store.close()
            break
        except Exception as e:  # noqa: BLE001
            if i + 1 < _HOLD_TRIES:
                sleep(_HOLD_RETRY_S)
                continue
            sys.stderr.write(f"autohotfix: HOST HOLD NOT RECORDED: {type(e).__name__}: {e}\n")
            return False
    sys.stderr.write(f"autohotfix: host {host_id} held: {hold.get('reason')}\n")
    return True
