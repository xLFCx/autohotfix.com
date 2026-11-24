# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Kill switch and pause readers (decisions 0033, 0034)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from autohotfix.state import controls as c
from autohotfix.state.store import Store

NOW = datetime(2026, 11, 24, 12, 0, tzinfo=UTC)
WHO = {"by": "op", "reason": "testing"}


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "s.db")
    yield s
    s.close()


def _pause(store, host, until, **kw):
    return store.ledger_append(c.PAUSE, host, WHO | {"until": until.isoformat()} | kw)


def test_kill_switch_last_set_after_last_clear(store):
    assert c.kill_switch(store) is None
    store.ledger_append(c.KILL_SET, None, WHO)
    assert c.kill_switch(store).by == "op"
    store.ledger_append(c.KILL_CLEAR, None, WHO)
    assert c.kill_switch(store) is None
    third = store.ledger_append(c.KILL_SET, None, WHO | {"reason": "again"})
    f = c.kill_switch(store)
    assert (f.row_id, f.reason) == (third, "again")


def test_pause_expires_at_until_not_before(store):
    until = NOW + timedelta(hours=2)
    _pause(store, "web1", until)
    assert "web1" in c.pauses(store, until - timedelta(seconds=1))
    assert c.pauses(store, until) == {}


def test_release_closes_and_later_pause_reopens(store):
    _pause(store, "web1", NOW + timedelta(hours=2))
    store.ledger_append(c.PAUSE_RELEASE, "web1", WHO)
    assert c.pauses(store, NOW) == {}
    rid = _pause(store, "web1", NOW + timedelta(hours=3))
    assert c.pauses(store, NOW)["web1"].row_id == rid


@pytest.mark.parametrize(
    "row",
    [
        (c.PAUSE, "web1", WHO | {"until": "soon"}),
        (c.PAUSE, "web1", WHO | {"until": "2026-11-25T00:00:00"}),  # no timezone
        (c.PAUSE, "web1", WHO),
        (c.PAUSE, "web1", {"reason": "x", "until": "2026-11-25T00:00:00+00:00"}),
        (c.PAUSE, None, WHO | {"until": "2026-11-25T00:00:00+00:00"}),
        (c.KILL_SET, None, {"by": "op"}),
        (c.KILL_SET, "web1", WHO),
    ],
)
def test_wrong_shape_row_is_unreadable(store, row):
    rid = store.ledger_append(*row)
    with pytest.raises(c.ControlUnreadable) as e:
        c.pauses(store, NOW)
    assert e.value.row_id == rid
    with pytest.raises(c.ControlUnreadable):
        c.kill_switch(store)
