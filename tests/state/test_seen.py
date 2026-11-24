# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
from datetime import UTC, datetime, timedelta

import pytest

from autohotfix.state.seen import mark_seen
from autohotfix.state.store import Store

T0 = datetime(2026, 11, 24, 12, 0, tzinfo=UTC)
K1 = ("h_7f3a", "/srv/exampleapp", "examplepkg")
K2 = ("h_7f3a", "/srv/exampleapp", "otherpkg")


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "state.db")
    yield s
    s.close()


def test_first_call_stores_now(store):
    assert mark_seen(store, "h_7f3a", [K1], T0) == {K1: T0}


def test_second_call_keeps_first_time(store):
    mark_seen(store, "h_7f3a", [K1], T0)
    out = mark_seen(store, "h_7f3a", [K1, K2], T0 + timedelta(hours=1))
    assert out == {K1: T0, K2: T0 + timedelta(hours=1)}


def test_dropped_key_deleted_and_readded_fresh(store):
    mark_seen(store, "h_7f3a", [K1, K2], T0)
    assert mark_seen(store, "h_7f3a", [K2], T0 + timedelta(hours=1)) == {K2: T0}
    later = T0 + timedelta(hours=2)
    assert mark_seen(store, "h_7f3a", [K1, K2], later) == {K1: later, K2: T0}


def test_other_hosts_untouched(store):
    other = ("h_other", "/srv/exampleapp", "examplepkg")
    mark_seen(store, "h_other", [other], T0)
    mark_seen(store, "h_7f3a", [K1], T0 + timedelta(hours=1))
    assert mark_seen(store, "h_other", [other], T0 + timedelta(hours=2)) == {other: T0}


def test_naive_now_refused(store):
    with pytest.raises(ValueError):
        mark_seen(store, "h_7f3a", [K1], datetime(2026, 11, 24))


def test_other_host_key_refused_nothing_written(store):
    mark_seen(store, "h_7f3a", [K1], T0)
    with pytest.raises(ValueError):
        mark_seen(store, "h_7f3a", [K2, ("h_other", "/t", "p")], T0 + timedelta(hours=1))
    assert mark_seen(store, "h_7f3a", [K1], T0 + timedelta(hours=2)) == {K1: T0}
    later = T0 + timedelta(hours=3)
    assert mark_seen(store, "h_7f3a", [K1, K2], later)[K2] == later


def test_empty_keys_prunes_host_only(store):
    other = ("h_other", "/srv/exampleapp", "examplepkg")
    mark_seen(store, "h_7f3a", [K1], T0)
    mark_seen(store, "h_other", [other], T0)
    assert mark_seen(store, "h_7f3a", [], T0 + timedelta(hours=1)) == {}
    later = T0 + timedelta(hours=2)
    assert mark_seen(store, "h_7f3a", [K1], later) == {K1: later}
    assert mark_seen(store, "h_other", [other], later) == {other: T0}
