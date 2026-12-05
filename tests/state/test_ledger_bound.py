# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The bounded ledger (launch review B6): `run_summary` is the only kind that may be deleted
(migration 0008), `run` keeps the newest RUN_SUMMARY_KEEP of them, and the readers read by
kind in SQL instead of decoding every payload."""

from __future__ import annotations

import sqlite3

import pytest

from autohotfix.engine.run import RUN_SUMMARY_KEEP, SUMMARY
from autohotfix.state.store import RUN_SUMMARY, Store


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "state.db")
    yield s
    s.close()


def test_keep_is_seven_days_of_quarter_hour_runs():
    assert RUN_SUMMARY_KEEP == 7 * 24 * 4 == 672
    assert SUMMARY == RUN_SUMMARY == "run_summary"


# -- migration 0008 ---------------------------------------------------------


def test_delete_of_a_non_summary_row_still_aborts(store):
    i = store.ledger_append("change_pip", "h1", {"tag": "t"})
    j = store.ledger_append("state_init", None, {})
    for row_id in (i, j):
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            store._conn.execute("DELETE FROM ledger WHERE id = ?", (row_id,))
    assert [r.id for r in store.ledger()] == [i, j]


def test_a_summary_row_can_be_deleted(store):
    i = store.ledger_append(RUN_SUMMARY, None, {"outcome": "passed"})
    j = store.ledger_append("change_pip", "h1", {})
    store._conn.execute("DELETE FROM ledger WHERE id = ?", (i,))
    assert [r.id for r in store.ledger()] == [j]


def test_a_mixed_delete_aborts_as_a_whole(store):
    i = store.ledger_append(RUN_SUMMARY, None, {})
    j = store.ledger_append("change_pip", "h1", {})
    with pytest.raises(sqlite3.DatabaseError):
        store._conn.execute("DELETE FROM ledger")
    assert [r.id for r in store.ledger()] == [i, j]


@pytest.mark.parametrize("kind", [RUN_SUMMARY, "change_pip"])
def test_update_still_aborts_for_every_kind(store, kind):
    i = store.ledger_append(kind, None, {"a": 1})
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        store._conn.execute("UPDATE ledger SET payload = '{}' WHERE id = ?", (i,))
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        store._conn.execute("UPDATE ledger SET kind = 'run_summary' WHERE id = ?", (i,))
    assert store.ledger()[0].payload == {"a": 1}


@pytest.mark.parametrize("kind", [RUN_SUMMARY, "change_pip"])
@pytest.mark.parametrize("new_kind", [RUN_SUMMARY, "evil"])
def test_insert_or_replace_still_aborts_for_every_kind(store, kind, new_kind):
    i = store.ledger_append(kind, None, {"a": 1})
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        store._conn.execute(
            "INSERT OR REPLACE INTO ledger (id, at, kind, host_id, payload) "
            "VALUES (?, 'x', ?, NULL, '{}')",
            (i, new_kind),
        )
    rows = store.ledger()
    assert [(r.id, r.kind, r.payload) for r in rows] == [(i, kind, {"a": 1})]


def test_a_deleted_summary_id_is_never_reused(store):
    i = store.ledger_append(RUN_SUMMARY, None, {})
    store._conn.execute("DELETE FROM ledger WHERE id = ?", (i,))
    assert store.ledger_append("x", None, {}) > i


# -- retention --------------------------------------------------------------


def test_append_run_summary_keeps_the_newest(store):
    other = []
    ids = []
    for n in range(RUN_SUMMARY_KEEP + 5):
        if n % 100 == 0:
            other.append(store.ledger_append("change_pip", "h1", {"n": n}))
        ids.append(store.append_run_summary({"n": n}, RUN_SUMMARY_KEEP))
    kept = store.ledger(kinds=(RUN_SUMMARY,))
    assert [r.id for r in kept] == ids[-RUN_SUMMARY_KEEP:]
    assert kept[-1].payload == {"n": RUN_SUMMARY_KEEP + 4}
    assert [r.id for r in store.ledger(not_kinds=(RUN_SUMMARY,))] == other


def test_append_run_summary_below_keep_deletes_nothing(store):
    ids = [store.append_run_summary({"n": n}, 3) for n in range(3)]
    assert [r.id for r in store.ledger()] == ids
    ids.append(store.append_run_summary({"n": 3}, 3))
    assert [r.id for r in store.ledger()] == ids[1:]


def test_append_run_summary_returns_the_new_id_and_writes_host_none(store):
    i = store.append_run_summary({"outcome": "passed"}, 2)
    assert store.ledger_row(i) is not None
    assert store.ledger_row(i).host_id is None
    assert store.ledger_row(i).kind == RUN_SUMMARY


@pytest.mark.parametrize("keep", [0, -1, True, 1.5])
def test_append_run_summary_refuses_a_bad_keep(store, keep):
    with pytest.raises((ValueError, TypeError)):
        store.append_run_summary({}, keep)
    assert store.ledger() == []


def test_append_run_summary_unserializable_writes_nothing(store):
    store.append_run_summary({"n": 0}, 1)
    with pytest.raises(TypeError):
        store.append_run_summary({"x": {1}}, 1)
    assert [r.payload for r in store.ledger()] == [{"n": 0}]


# -- bounded reads ----------------------------------------------------------


def _mixed(store):
    a = store.ledger_append("a", None, {"i": 1})
    s1 = store.ledger_append(RUN_SUMMARY, None, {"i": 2})
    b = store.ledger_append("b", "h1", {"i": 3})
    s2 = store.ledger_append(RUN_SUMMARY, None, {"i": 4})
    c = store.ledger_append("a", "h1", {"i": 5})
    return a, s1, b, s2, c


def test_ledger_kinds_filter_in_order(store):
    a, _s1, b, _s2, c = _mixed(store)
    assert [r.id for r in store.ledger(kinds=("a",))] == [a, c]
    assert [r.id for r in store.ledger(kinds=("b", "a"))] == [a, b, c]
    assert [r.id for r in store.ledger(kinds=frozenset({"a"}))] == [a, c]
    assert [r.id for r in store.ledger("h1", kinds=("a",))] == [c]
    assert store.ledger(kinds=("none",)) == []


def test_ledger_not_kinds_filter(store):
    a, _s1, b, _s2, c = _mixed(store)
    assert [r.id for r in store.ledger(not_kinds=(RUN_SUMMARY,))] == [a, b, c]
    assert [r.id for r in store.ledger(not_kinds=(RUN_SUMMARY, "a"))] == [b]


def test_ledger_empty_kinds_refused(store):
    with pytest.raises(ValueError):
        store.ledger(kinds=())
    with pytest.raises(ValueError):
        store.ledger(not_kinds=())


def test_ledger_kinds_and_not_kinds_together_refused(store):
    with pytest.raises(ValueError):
        store.ledger(kinds=("a",), not_kinds=("b",))


def test_ledger_newest(store):
    _a, s1, _b, s2, _c = _mixed(store)
    assert [r.id for r in store.ledger_newest(RUN_SUMMARY, 5)] == [s2, s1]
    assert [r.id for r in store.ledger_newest(RUN_SUMMARY, 1)] == [s2]
    assert store.ledger_newest(RUN_SUMMARY, 1)[0].payload == {"i": 4}
    assert [r.id for r in store.ledger_newest(RUN_SUMMARY, 5, before=s2)] == [s1]
    assert store.ledger_newest(RUN_SUMMARY, 5, before=s1) == []
    assert store.ledger_newest("zzz", 5) == []
    assert store.ledger_newest(RUN_SUMMARY, 0) == []


@pytest.mark.parametrize("limit", [-1, True, 1.0, None])
def test_ledger_newest_bad_limit(store, limit):
    with pytest.raises((ValueError, TypeError)):
        store.ledger_newest(RUN_SUMMARY, limit)


def test_ledger_row(store):
    _a, _s1, b, _s2, c = _mixed(store)
    r = store.ledger_row(b)
    assert (r.id, r.kind, r.host_id, r.payload) == (b, "b", "h1", {"i": 3})
    assert store.ledger_row(c + 100) is None
    assert store.ledger_row(-1) is None


# -- the first prune (p27 G5 F) ---------------------------------------------


def _backlog(store, n):
    """`n` summaries written before the prune existed (straight inserts, one transaction)."""
    c = store._conn
    c.execute("BEGIN")
    for i in range(n):
        store.ledger_insert(c, RUN_SUMMARY, None, {"n": i, "pad": "x" * 2000})
    c.execute("COMMIT")


def _trace(store):
    seen: list[str] = []
    store._conn.set_trace_callback(seen.append)
    return seen


def test_first_prune_runs_in_bounded_chunks(store, monkeypatch):
    """A backlog is deleted PRUNE_CHUNK rows per transaction, never in one huge one; the newest
    `keep` stay and every other kind is untouched."""
    from autohotfix.state import store as store_mod

    monkeypatch.setattr(store_mod, "PRUNE_CHUNK", 10)
    other = store.ledger_append("change_pip", "h1", {})
    _backlog(store, 105)
    seen = _trace(store)
    new = store.append_run_summary({"n": "new"}, 3)
    kept = store.ledger(kinds=(RUN_SUMMARY,))
    assert len(kept) == 3 and kept[-1].id == new
    assert [r.id for r in store.ledger(not_kinds=(RUN_SUMMARY,))] == [other]
    commits = [s for s in seen if s.strip().upper() == "COMMIT"]
    assert len(commits) == 11  # 103 rows to go: ten chunks of 10, then 3 (one per transaction)


def test_vacuum_after_a_prune_that_removed_a_backlog_only(store, monkeypatch):
    """VACUUM gives the space back once, after a prune that removed at least VACUUM_AFTER rows;
    the steady one-row prune of every run never vacuums."""
    from autohotfix.state import store as store_mod

    monkeypatch.setattr(store_mod, "PRUNE_CHUNK", 50)
    monkeypatch.setattr(store_mod, "VACUUM_AFTER", 100)
    _backlog(store, 300)
    store._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    size = store._path.stat().st_size
    seen = _trace(store)
    store.append_run_summary({}, 3)
    assert [s for s in seen if s.strip().upper() == "VACUUM"] == ["VACUUM"]
    store._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    assert store._path.stat().st_size < size / 2
    seen.clear()
    store.append_run_summary({}, 3)  # deletes one row
    assert not [s for s in seen if "VACUUM" in s.upper()]


def test_a_failed_vacuum_is_ignored(store, monkeypatch):
    """The rows are already gone; a VACUUM that cannot run (busy, no room) changes nothing else."""
    from autohotfix.state import store as store_mod

    monkeypatch.setattr(store_mod, "VACUUM_AFTER", 1)

    class Conn:
        def __init__(self, real):
            self.real = real

        def execute(self, sql, *a):
            if sql.strip().upper() == "VACUUM":
                raise sqlite3.OperationalError("database is locked")
            return self.real.execute(sql, *a)

        def __getattr__(self, name):
            return getattr(self.real, name)

    _backlog(store, 5)
    real = store._conn
    store._conn = Conn(real)
    try:
        i = store.append_run_summary({}, 2)
    finally:
        store._conn = real
    assert [r.id for r in store.ledger(kinds=(RUN_SUMMARY,))][-1] == i
    assert len(store.ledger(kinds=(RUN_SUMMARY,))) == 2


def test_a_later_chunk_that_cannot_run_never_fails_the_committed_summary(tmp_path, monkeypatch):
    """G5 fix round 1 (review PoC poc_store_chunk): the summary and the first chunk commit
    together; a later chunk that meets a locked database is skipped (the next run goes on), never
    raised, so `run` never reports a recorded summary as "not recorded"."""
    from autohotfix.state import store as store_mod

    monkeypatch.setattr(store_mod, "PRUNE_CHUNK", 10)
    s = Store(tmp_path / "state.db", busy_timeout=0.2)
    try:
        _backlog(s, 40)
        other = sqlite3.connect(tmp_path / "state.db", isolation_level=None, timeout=0)
        n = {"begin": 0}

        def trace(sql):
            if sql.strip().upper() == "BEGIN IMMEDIATE":
                n["begin"] += 1
                if n["begin"] == 2:  # the 2nd chunk: another writer got the lock first
                    other.execute("BEGIN IMMEDIATE")

        s._conn.set_trace_callback(trace)
        new = s.append_run_summary({"n": "new"}, 3)
        s._conn.set_trace_callback(None)
        other.execute("ROLLBACK")
        other.close()
        rows = s.ledger(kinds=(RUN_SUMMARY,))
        assert rows[-1].id == new and rows[-1].payload == {"n": "new"}
        assert len(rows) == 41 - 10  # the first chunk went with the summary; the rest waits
        assert not s._conn.in_transaction
        s.append_run_summary({}, 3)  # the next run finishes the prune
        assert len(s.ledger(kinds=(RUN_SUMMARY,))) == 3
    finally:
        s.close()
