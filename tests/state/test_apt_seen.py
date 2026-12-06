# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
from datetime import UTC, datetime, timedelta

import pytest

from autohotfix.apt.mode import AptMode
from autohotfix.state.apt_seen import overdue, touch
from autohotfix.state.seen import first_seen, mark_seen
from autohotfix.state.store import Store

T0 = datetime(2026, 12, 5, 10, 0, tzinfo=UTC)
P1 = ("examplelib", "1.0-2")
P2 = ("otherpkg", "2.0-1")


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "state.db")
    yield s
    s.close()


def _mode(last):
    return AptMode(True, "unattended-upgrades on", last, None)


def test_touch_inserts_and_prunes(store):
    assert touch(store, "h_1", [P1], T0) == {P1: T0}
    later = T0 + timedelta(hours=1)
    assert touch(store, "h_1", [P1, P2], later) == {P1: T0, P2: later}
    assert touch(store, "h_1", [("examplelib", "1.0-3"), P2], later) == {
        ("examplelib", "1.0-3"): later,
        P2: later,
    }  # a new candidate version starts a fresh clock
    assert touch(store, "h_other", [P1], later) == {P1: later}
    assert touch(store, "h_1", [], later) == {}
    assert touch(store, "h_other", [P1], later) == {P1: later}  # other hosts untouched


def test_row_seen_untouched(store):
    key = ("h_1", "apt", "examplelib")
    mark_seen(store, "h_1", [key], T0)
    touch(store, "h_1", [P1], T0 + timedelta(hours=2))
    touch(store, "h_1", [], T0 + timedelta(hours=3))
    assert first_seen(store, "h_1") == {key: T0}


def test_overdue_after_next_run():
    assert overdue(T0, _mode(T0 + timedelta(hours=1, minutes=30)), T0 + timedelta(hours=5))
    assert not overdue(T0, _mode(T0 + timedelta(hours=1)), T0 + timedelta(hours=5))  # == first+1h
    assert not overdue(T0, _mode(T0 + timedelta(minutes=45)), T0 + timedelta(hours=5))
    assert not overdue(T0, _mode(T0 - timedelta(hours=3)), T0 + timedelta(hours=5))


def test_overdue_48h_without_timer():
    assert overdue(T0, _mode(None), T0 + timedelta(hours=48, seconds=1))
    assert not overdue(T0, _mode(None), T0 + timedelta(hours=48))


def test_naive_now_refused(store):
    with pytest.raises(ValueError):
        touch(store, "h_1", [P1], datetime(2026, 12, 5, 10, 0))


def test_recorded_reads_without_writing(store, tmp_path):
    """`recorded` is a plain read: it works on a read-only store (notify derives on one)."""
    from autohotfix.state.apt_seen import recorded
    from autohotfix.state.readonly import open_read_only

    touch(store, "web1", [P1], T0)
    touch(store, "web2", [P2], T0 + timedelta(hours=1))
    ro = open_read_only(tmp_path / "state.db")
    try:
        assert recorded(ro, "web1") == {P1: T0}
        assert recorded(ro, "nope") == {}
    finally:
        ro.close()
