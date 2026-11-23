# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Host holds read from the ledger (decision 0026)."""

from __future__ import annotations

import pytest

from autohotfix.state.holds import open_holds
from autohotfix.state.store import Store


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "s.db")
    yield s
    s.close()


def _release(s, host="web1"):
    s.ledger_append("host_hold_release", host, {"host": host, "by": "op", "reason": "ok"})


def test_any_change_row_with_host_hold_opens_a_hold(store):
    """Final review I6: the backstop is every `change_*` kind, not only change_pip."""
    store.ledger_append(
        "change_npm", "web1", {"host_hold": True, "hold_reason": "npm rollback", "tag": "t1"}
    )
    (h,) = open_holds(store).values()
    assert (h.host, h.reason, h.tag) == ("web1", "npm rollback", "t1")
    _release(store)
    assert open_holds(store) == {}


@pytest.mark.parametrize("kind", ["change_npm", "change_pip"])
def test_change_row_without_host_hold_opens_nothing(store, kind):
    store.ledger_append(kind, "web1", {"host_hold": False, "tag": "t1"})
    store.ledger_append("lane_npm_plan", "web1", {"host_hold": True, "tag": "t1"})
    assert open_holds(store) == {}
