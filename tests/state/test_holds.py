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


def _started(s, host="web1", tag="t1"):
    s.ledger_append("change_started", host, {"host": host, "tag": tag, "tree": "/srv/exampleapp"})


def test_change_started_without_a_result_is_an_open_hold(store):
    """Final review I5: the process died between the start of the writes and the change
    row: the host is held until a person releases it."""
    _started(store)
    store.ledger_append("change_pip", "web1", {"tag": "other", "host_hold": False})
    (h,) = open_holds(store).values()
    assert h.host == "web1" and h.tag == "t1"
    assert h.reason == "change t1 started and never finished (process stopped?)"
    _release(store)
    assert open_holds(store) == {}


@pytest.mark.parametrize("kind", ["change_pip", "change_npm"])
def test_change_started_closed_by_its_result_row(store, kind):
    _started(store)
    store.ledger_append(kind, "web1", {"tag": "t1", "host_hold": False})
    assert open_holds(store) == {}


def test_result_on_another_host_does_not_close_a_start(store):
    _started(store)
    store.ledger_append("change_pip", "web2", {"tag": "t1", "host_hold": False})
    assert list(open_holds(store)) == ["web1"]


def test_result_row_closes_its_start_but_keeps_a_real_hold(store):
    """The CLI writes host_hold before the change row: closing the start must not close the
    hold that the same run opened."""
    _started(store)
    store.ledger_append("host_hold", "web1", {"host": "web1", "tag": "t1", "reason": "rb"})
    store.ledger_append("change_pip", "web1", {"tag": "t1", "host_hold": True})
    (h,) = open_holds(store).values()
    assert h.reason == "rb" and h.tag == "t1"


def test_open_start_and_host_hold_report_the_hold_reason(store):
    """Parked from plan 3: a start row and a host_hold both open on one host: the reason is
    the host_hold's (it says why); `since` is still the earliest."""
    _started(store, tag="t1")
    store.ledger_append("host_hold", "web1", {"host": "web1", "tag": "t2", "reason": "rb t2"})
    rows = [r for r in store.ledger() if r.host_id == "web1"]
    (h,) = open_holds(store).values()
    assert h.reason == "rb t2"
    assert h.since == rows[0].at


def test_hold_without_reason_reads_reason_missing(store):
    """decision 0068 r7 (plan 13): a hold row with no reason says so; it never claims a
    rollback failed (0021: the board and the engine's held why must not invent a cause)."""
    store.ledger_append("host_hold", "web1", {"tag": "t1"})
    store.ledger_append("host_hold", "web2", {"reason": "", "tag": "t2"})
    assert {h.host: h.reason for h in open_holds(store).values()} == {
        "web1": "reason missing",
        "web2": "reason missing",
    }
