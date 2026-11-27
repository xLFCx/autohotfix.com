# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The inventory table (decision 0054 r8)."""

from autohotfix.state import inventory
from autohotfix.state.store import Store


def test_inventory_store_keeps_newest_10(tmp_path):
    s = Store(tmp_path / "s.db")
    assert inventory.latest(s, "web1.example") is None
    for i in range(13):
        inventory.add(s, "web1.example", {"n": i})
    inventory.add(s, "pve1.example", {"n": 99})
    with s.transaction() as c:
        rows = c.execute(
            "SELECT doc FROM inventory WHERE host_id = 'web1.example' ORDER BY id"
        ).fetchall()
    assert len(rows) == 10 and rows[0][0] == '{"n": 3}'
    assert inventory.latest(s, "web1.example") == {"n": 12}
    assert inventory.latest(s, "pve1.example") == {"n": 99}
