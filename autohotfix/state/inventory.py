# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Inventory documents: the newest 10 per host (decision 0054 r8)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from autohotfix.state.store import Store

KEEP = 10


def add(store: Store, host_id: str, doc: dict[str, Any]) -> None:
    taken = datetime.now(UTC).isoformat(timespec="microseconds")
    body = json.dumps(doc, sort_keys=True)
    with store.transaction() as c:
        c.execute(
            "INSERT INTO inventory (host_id, taken_at, doc) VALUES (?, ?, ?)",
            (host_id, taken, body),
        )
        c.execute(
            "DELETE FROM inventory WHERE host_id = ? AND id NOT IN "
            "(SELECT id FROM inventory WHERE host_id = ? ORDER BY id DESC LIMIT ?)",
            (host_id, host_id, KEEP),
        )


def latest(store: Store, host_id: str) -> dict[str, Any] | None:
    with store.transaction() as c:
        row = c.execute(
            "SELECT doc FROM inventory WHERE host_id = ? ORDER BY id DESC LIMIT 1", (host_id,)
        ).fetchone()
    return None if row is None else json.loads(row[0])
