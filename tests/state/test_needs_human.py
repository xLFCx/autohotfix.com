# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Needs-human derivation, ack and the breaker (decisions 0023-0025)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from autohotfix.state import needs_human as nh
from autohotfix.state import store as store_mod
from autohotfix.state.controls import ControlUnreadable
from autohotfix.state.store import Store

T0 = datetime(2026, 11, 24, 0, 0, tzinfo=UTC)
CFG = SimpleNamespace(global_=SimpleNamespace(breaker=SimpleNamespace(needs_human=2, per_h=24)))


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "s.db")
    yield s
    s.close()


@pytest.fixture
def clock(monkeypatch):
    t = {"now": T0}
    monkeypatch.setattr(store_mod, "_now", lambda: t["now"].isoformat(timespec="microseconds"))
    return t


def _result(store, clock, hours=0.0, host="web1", tag="t1", kind="change_pip", **kw):
    clock["now"] = T0 + timedelta(hours=hours)
    p = {"outcome": "failed", "all_checks_ran": True, "mode": "apply", "tag": tag}
    return store.ledger_append(kind, host, p | kw)  # production result rows carry no tree


def _started(store, host, tag, tree="/srv/x"):
    store.ledger_append("change_started", host, {"host": host, "tag": tag, "tree": tree})


@pytest.mark.parametrize(
    ("kw", "is_open"),
    [
        ({"outcome": "failed"}, True),
        ({"outcome": "passed", "all_checks_ran": False}, True),
        ({"outcome": "passed", "all_checks_ran": True}, False),
        ({"outcome": "did_not_run", "all_checks_ran": False}, False),
        ({"outcome": "failed", "mode": "preview"}, False),
    ],
)
def test_which_results_are_open(store, clock, kw, is_open):
    _result(store, clock, **kw)
    assert bool(nh.open_needs_human(store)) is is_open


def test_change_started_and_lane_rows_never_count(store, clock):
    store.ledger_append("change_started", "web1", {"tag": "t1"})
    store.ledger_append("lane_pip_plan", "web1", {"outcome": "failed", "tag": "t1"})
    assert nh.open_needs_human(store) == []


def test_open_row_fields_and_ack_closes_only_that_host_and_tag(store, clock):
    for h, t in (("web1", "a"), ("web1", "b"), ("web2", "a")):
        _started(store, h, t, f"/srv/{h}-{t}")
    _result(store, clock, host="web1", tag="a")
    _result(store, clock, host="web1", tag="b")
    _result(store, clock, host="web2", tag="a", outcome="passed", all_checks_ran=False)
    got = nh.open_needs_human(store)
    assert [(n.host, n.tag) for n in got] == [("web1", "a"), ("web1", "b"), ("web2", "a")]
    assert (got[0].tree, got[0].outcome, got[0].all_checks_ran) == ("/srv/web1-a", "failed", True)
    assert [n.tree for n in got] == ["/srv/web1-a", "/srv/web1-b", "/srv/web2-a"]
    store.ledger_append(nh.ACK, "web1", {"tag": "a", "by": "op", "reason": "checked"})
    assert [(n.host, n.tag) for n in nh.open_needs_human(store)] == [("web1", "b"), ("web2", "a")]


def test_ack_before_the_result_does_not_close_it(store, clock):
    store.ledger_append(nh.ACK, "web1", {"tag": "a", "by": "op", "reason": "early"})
    _result(store, clock, tag="a")
    assert len(nh.open_needs_human(store)) == 1


def test_malformed_ack_is_unreadable_not_ignored(store, clock):
    _result(store, clock)
    store.ledger_append(nh.ACK, "web1", {"tag": "t1", "by": "op"})
    with pytest.raises(ControlUnreadable):
        nh.open_needs_human(store)


def test_breaker_window(store, clock):
    _result(store, clock, 0, tag="a")
    _result(store, clock, 23, tag="b")
    f = nh.breaker(store, CFG, T0 + timedelta(hours=23))
    assert f is not None and f.by == "breaker" and f.reason == "2 needs-human results within 24 h"
    assert (f.since, f.row_id) == (T0.isoformat(timespec="microseconds"), 2)


def test_breaker_not_tripped_when_25h_apart(store, clock):
    _result(store, clock, 0, tag="a")
    _result(store, clock, 25, tag="b")
    assert nh.breaker(store, CFG, T0 + timedelta(hours=25)) is None


def test_acked_results_still_count(store, clock):
    _result(store, clock, 0, tag="a")
    _result(store, clock, 1, tag="b")
    for t in ("a", "b"):
        store.ledger_append(nh.ACK, "web1", {"tag": t, "by": "op", "reason": "ok"})
    assert nh.open_needs_human(store) == []
    assert nh.breaker(store, CFG, T0 + timedelta(hours=2)) is not None


def test_recorded_trip_outlasts_the_window_until_resume(store, clock):
    _result(store, clock, 0, tag="a")
    _result(store, clock, 1, tag="b")
    late = T0 + timedelta(hours=31)
    nh.record_breaker_trip(store, CFG, T0 + timedelta(hours=1))
    assert nh.breaker(store, CFG, late) is not None
    clock["now"] = late
    store.ledger_append(nh.RESUME, None, {"by": "op", "reason": "verified"})
    assert nh.breaker(store, CFG, late) is None
    _result(store, clock, 31.5, tag="c")
    assert nh.breaker(store, CFG, late + timedelta(hours=1)) is None


def test_resume_forgets_earlier_results_for_the_window(store, clock):
    _result(store, clock, 0, tag="a")
    _result(store, clock, 1, tag="b")
    store.ledger_append(nh.RESUME, None, {"by": "op", "reason": "verified"})
    assert nh.breaker(store, CFG, T0 + timedelta(hours=2)) is None


def test_record_breaker_trip_is_once(store, clock):
    _result(store, clock, 0, tag="a")
    _result(store, clock, 1, tag="b")
    now = T0 + timedelta(hours=2)
    nh.record_breaker_trip(store, CFG, now)
    nh.record_breaker_trip(store, CFG, now)
    rows = [r for r in store.ledger() if r.kind == nh.TRIPPED]
    assert len(rows) == 1 and rows[0].payload == {"count": 2, "window_h": 24}


def test_record_breaker_trip_writes_nothing_when_not_tripped(store, clock):
    _result(store, clock, 0)
    nh.record_breaker_trip(store, CFG, T0)
    assert [r for r in store.ledger() if r.kind == nh.TRIPPED] == []


def test_malformed_trip_row_is_unreadable(store):
    store.ledger_append(nh.TRIPPED, None, {"count": "x", "window_h": 24})
    with pytest.raises(ControlUnreadable):
        nh.breaker(store, CFG, T0)


def test_json_roundtrip_of_listing_fields(store, clock):
    _result(store, clock)
    (n,) = nh.open_needs_human(store)
    json.dumps(n.__dict__)


def test_tree_prefers_the_result_row_then_the_start_row_of_that_host_and_tag(store, clock):
    _started(store, "web1", "a", "/srv/started")
    _result(store, clock, tag="a", tree="/srv/own")
    _result(store, clock, tag="b")  # no start row, no tree
    assert [n.tree for n in nh.open_needs_human(store)] == ["/srv/own", ""]


_PRE = {"kind": "change_restart", "refused_before_write": True, "install_sent": False,
        "write_sent": False}  # fmt: skip


def test_0047_two_precheck_refusals_do_not_trip_the_breaker(store, clock):
    """decision 0047: a refusal proven to come before any write is needs-human, not counted."""
    _result(store, clock, 0, tag="a", **_PRE)
    _result(store, clock, 1, tag="b", **_PRE)
    assert [n.tag for n in nh.open_needs_human(store)] == ["a", "b"]
    assert nh.breaker(store, CFG, T0 + timedelta(hours=2)) is None
    nh.record_breaker_trip(store, CFG, T0 + timedelta(hours=2))
    assert nh.recorded_trip(store) is None


def test_0047_one_refusal_and_one_post_write_failure_count_once(store, clock):
    """decision 0047 / decision 0025: only the failure after a write counts."""
    _result(store, clock, 0, tag="a", **_PRE)
    _result(store, clock, 1, tag="b", kind="change_restart")
    assert nh.breaker(store, CFG, T0 + timedelta(hours=2)) is None


def test_0047_two_post_write_failures_still_trip(store, clock):
    """decision 0025: unchanged for failures after a write; the trip records count 2."""
    _result(store, clock, 0, tag="a", **_PRE)
    _result(store, clock, 1, tag="b", kind="change_restart")
    _result(store, clock, 2, tag="c", kind="change_restart")
    f = nh.breaker(store, CFG, T0 + timedelta(hours=3))
    assert f is not None and f.reason == "2 needs-human results within 24 h"
    nh.record_breaker_trip(store, CFG, T0 + timedelta(hours=3))
    assert nh.recorded_trip(store).reason == "2 needs-human results within 24 h"


@pytest.mark.parametrize(
    "kw",
    [
        {"refused_before_write": "yes"},  # only a literal True is the marker
        {"refused_before_write": True, "install_sent": True},
        {"refused_before_write": True, "write_sent": True},
        {"refused": "precheck: rc 1 (refused before any write)"},  # free text is never read
    ],
)
def test_0047_the_marker_is_strict_and_never_inferred(store, clock, kw):
    """decision 0047: anything but the marker on a row that sent nothing still counts."""
    _result(store, clock, 0, tag="a", kind="change_restart", **kw)
    _result(store, clock, 1, tag="b", kind="change_restart", **kw)
    assert nh.breaker(store, CFG, T0 + timedelta(hours=2)) is not None


def test_malformed_breaker_trip_names_row(store):
    """decision 0061: a breaker_tripped row with no count or window is ControlUnreadable naming
    the row, and the alert source reports it as source_failed/breaker."""
    from autohotfix.notify import alerts as al

    rid = store.ledger_append(nh.TRIPPED, None, {})
    with pytest.raises(ControlUnreadable) as ei:
        nh.breaker(store, CFG, T0)
    assert ei.value.row_id == rid
    got = al.open_alerts(store, CFG, T0)
    assert "source_failed/breaker" in got and str(rid) in got["source_failed/breaker"].body


def test_recorded_reason_on_a_bare_row_is_unreadable_not_keyerror():
    """decision 0061: `_recorded_reason` itself never leaks a KeyError for a row that skipped
    validation; it names the row."""
    row = SimpleNamespace(id=7, payload={})
    with pytest.raises(ControlUnreadable) as ei:
        nh._recorded_reason(row)
    assert ei.value.row_id == 7
