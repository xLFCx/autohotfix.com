# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Observe state tables (decision 0056 r1, r2, r6)."""

import sqlite3
from datetime import UTC, datetime, timedelta

import pytest

from autohotfix.observe import Sample
from autohotfix.state import observe
from autohotfix.state.store import Store

H = "web1.example"
AT = datetime(2026, 11, 27, 12, 4, tzinfo=UTC)


def _s(at=AT, **kw):
    base = {
        "host_id": H,
        "at": at,
        "load_per_core": 0.5,
        "conns": {"80": 1},
        "sessions": 1,
        "requests": {"a.log": 3},
        "job_starts": 1,
        "job_seconds": 1.0,
        "missing": (),
    }
    base.update(kw)
    return Sample(**base)


def _store(tmp_path):
    return Store(tmp_path / "s.db")


def test_slot_of_boundaries():
    """decision 0056: 12:04:59 and 12:05:00 are different slots."""
    a = observe.slot_of(datetime(2026, 11, 27, 12, 4, 59, tzinfo=UTC))
    b = observe.slot_of(datetime(2026, 11, 27, 12, 5, 0, tzinfo=UTC))
    assert b == a + 1


def test_record_creates_row_with_first_sample_period(tmp_path):
    """decision 0056 r1: no start means the period begins at the first sample, 48 h."""
    s = _store(tmp_path)
    assert observe.host_state(s, H) is None
    observe.record(s, _s(), 7, {"a.log": (11, 99)}, None)
    st = observe.host_state(s, H)
    assert (st.period_start, st.period_hours) == (AT.replace(second=0), 48)
    assert (st.last_slot, st.last_at, st.last_error) == (7, AT, None)
    assert observe.cursors(s, H) == {"a.log": (11, 99)}
    rows = observe.hours(s, H, AT - timedelta(hours=1))
    assert len(rows) == 1 and rows[0][0] == datetime(2026, 11, 27, 12, tzinfo=UTC)
    assert rows[0][1]["samples"] == 1
    observe.record(s, _s(AT + timedelta(minutes=5)), 8, {"a.log": (11, 120)}, None)
    assert observe.host_state(s, H).period_start == AT
    assert observe.hours(s, H, AT)[0][1]["samples"] == 2
    assert observe.cursors(s, H) == {"a.log": (11, 120)}


def test_record_error_sets_only_last_error(tmp_path):
    """decision 0056 r7: an error folds nothing; a good sample clears it."""
    s = _store(tmp_path)
    observe.record(s, _s(), 7, {}, None)
    observe.record_error(s, H, AT + timedelta(minutes=5), "unreachable")
    st = observe.host_state(s, H)
    assert st.last_error == "unreachable" and st.last_slot == 7 and st.last_at == AT
    assert observe.hours(s, H, AT)[0][1]["samples"] == 1
    observe.record(s, _s(AT + timedelta(minutes=10)), 9, {}, None)
    assert observe.host_state(s, H).last_error is None


def test_record_error_on_unknown_host_creates_row(tmp_path):
    """decision 0056 r7: a first-ever failure still has a row."""
    s = _store(tmp_path)
    observe.record_error(s, H, AT, "unreachable")
    st = observe.host_state(s, H)
    assert st.last_error == "unreachable" and st.period_start is None


def test_record_is_one_transaction(tmp_path):
    """decision 0056 r6: a failing cursor write leaves the hour row unchanged."""
    s = _store(tmp_path)
    observe.record(s, _s(), 7, {"a.log": (1, 1)}, None)
    before = observe.hours(s, H, AT - timedelta(days=1))
    with pytest.raises(sqlite3.Error):
        observe.record(s, _s(AT + timedelta(minutes=5)), 8, {"a.log": (1, object())}, None)
    assert observe.hours(s, H, AT - timedelta(days=1)) == before
    assert observe.cursors(s, H) == {"a.log": (1, 1)}
    assert observe.host_state(s, H).last_slot == 7


def test_retention_deletes_over_35_days(tmp_path):
    """decision 0056 r6: rows older than 35 days go at sample time."""
    s = _store(tmp_path)
    old = AT - timedelta(days=36)
    observe.record(s, _s(old), 1, {}, None)
    observe.record(s, _s(AT - timedelta(days=34)), 2, {}, None)
    observe.record(s, _s(AT), 3, {}, None)
    got = observe.hours(s, H, AT - timedelta(days=60))
    assert [h for h, _ in got] == [
        datetime(2026, 10, 24, 12, tzinfo=UTC),
        datetime(2026, 11, 27, 12, tzinfo=UTC),
    ]


def test_start_resets_period(tmp_path):
    """decision 0056 r1: start sets the period and writes observe_started."""
    s = _store(tmp_path)
    observe.record(s, _s(), 7, {}, None)
    now = AT + timedelta(hours=1)
    observe.start(s, H, 72, now, "root-1")
    st = observe.host_state(s, H)
    assert (st.period_start, st.period_hours, st.last_slot) == (now, 72, 7)
    rows = [r for r in s.ledger(host_id=H) if r.kind == "observe_started"]
    assert len(rows) == 1 and rows[0].payload["hours"] == 72 and rows[0].payload["by"] == "root-1"
    observe.start(s, "pve1.example", 48, now, "root-1")
    assert observe.host_state(s, "pve1.example").period_hours == 48


@pytest.mark.parametrize("n", [0, 721])
def test_start_rejects_bad_hours(tmp_path, n):
    """decision 0056 r1: N is 1-720."""
    with pytest.raises(ValueError):
        observe.start(_store(tmp_path), H, n, AT, "x")


def test_record_compare_and_set_on_last_at(tmp_path):
    """decision 0056 r2/r5: a pass that read an older last_at records nothing (no double fold)."""
    s = _store(tmp_path)
    assert observe.record(s, _s(), 7, {"a.log": (11, 99)}, expect=(None, None)) is True
    t1 = AT + timedelta(minutes=5)
    assert observe.record(s, _s(t1), 8, {"a.log": (11, 120)}, expect=(None, None)) is False
    assert observe.record_error(s, H, t1, "unreachable", expect=(None, None)) is False
    st = observe.host_state(s, H)
    assert (st.last_slot, st.last_at, st.last_error) == (7, AT, None)
    assert observe.cursors(s, H) == {"a.log": (11, 99)}
    assert observe.hours(s, H, AT)[0][1]["samples"] == 1
    assert observe.record(s, _s(t1), 8, {}, expect=(AT, AT)) is True
    assert observe.record_error(s, H, t1, "unreachable", expect=(t1, t1)) is True
    assert observe.host_state(s, H).last_error == "unreachable"


def test_overlapping_failing_passes_write_one_failed_row(tmp_path):
    """decision 0056 r7: two passes read the same prev and both fail: one observe_failed row."""
    s = _store(tmp_path)
    observe.record(s, _s(), 7, {}, None)
    prev = observe.host_state(s, H)
    exp = (prev.last_at, prev.last_try_at)
    row = ("observe_failed", {"host": H, "reason": "unreachable"})
    t1 = AT + timedelta(minutes=5)
    assert observe.record_error(s, H, t1, "unreachable", expect=exp, ledger=row) is True
    assert observe.record_error(s, H, t1, "unreachable", expect=exp, ledger=row) is False
    assert [r.kind for r in s.ledger() if r.kind == "observe_failed"] == ["observe_failed"]
    assert observe.host_state(s, H).last_try_at == t1


def test_failed_row_and_state_commit_together(tmp_path, monkeypatch):
    """decision 0056 r7: a ledger insert that raises rolls the host state back too."""
    s = _store(tmp_path)
    observe.record(s, _s(), 7, {}, None)

    def boom(*a, **k):
        raise RuntimeError("ledger down")

    monkeypatch.setattr(s, "ledger_insert", boom)
    with pytest.raises(RuntimeError):
        observe.record_error(s, H, AT + timedelta(minutes=5), "x", ledger=("observe_failed", {}))
    st = observe.host_state(s, H)
    assert st.last_error is None and st.last_try_at == AT
    assert [r for r in s.ledger() if r.kind == "observe_failed"] == []


def test_recovered_row_written_with_sample(tmp_path):
    """decision 0056 r7: the recovered row commits with the good sample, once."""
    s = _store(tmp_path)
    observe.record(s, _s(), 7, {}, None)
    t1, t2 = AT + timedelta(minutes=5), AT + timedelta(minutes=10)
    observe.record_error(s, H, t1, "unreachable")
    prev = observe.host_state(s, H)
    exp = (prev.last_at, prev.last_try_at)
    row = ("observe_recovered", {"host": H})
    assert observe.record(s, _s(t2), 9, {}, expect=exp, ledger=row) is True
    assert observe.record(s, _s(t2), 9, {}, expect=exp, ledger=row) is False
    assert [r.kind for r in s.ledger() if r.kind == "observe_recovered"] == ["observe_recovered"]
    st = observe.host_state(s, H)
    assert (st.last_error, st.last_at, st.last_try_at) == (None, t2, t2)


def test_legacy_db_gets_last_try_at(tmp_path):
    """decision 0056 r7: a database at migration 0006 gains observe_hosts.last_try_at."""
    p = tmp_path / "s.db"
    Store(p).close()
    c = sqlite3.connect(p)
    c.execute("ALTER TABLE observe_hosts DROP COLUMN last_try_at")
    c.execute("DELETE FROM schema_migrations WHERE version = '0007'")
    c.commit()
    c.close()
    s = Store(p)
    observe.record(s, _s(), 7, {}, None)
    assert observe.host_state(s, H).last_try_at == AT
