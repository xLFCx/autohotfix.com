# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The hold, needs-human, breaker and `applied` readers decode only the kinds they read
(decision 0040, amended 2026-12-22). A payload that is not JSON stands in for "decoded"."""

from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from autohotfix.state import store as store_mod
from autohotfix.state.holds import HOLD, open_holds
from autohotfix.state.needs_human import breaker, open_needs_human, recorded_trip
from autohotfix.state.store import Store
from autohotfix.views.pages import applied


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "s.db")
    yield s
    s.close()


@pytest.fixture
def decoded(monkeypatch):
    """The kinds of every row a read decodes."""
    seen = []
    real = store_mod._ledger_row

    def spy(r):
        seen.append(r[2])
        return real(r)

    monkeypatch.setattr(store_mod, "_ledger_row", spy)
    return seen


def _fill(store):
    for _ in range(3):
        store.ledger_append("apt_index_refresh", "web1", {"ok": True})
        store.ledger_append("apt_outcome", "web1", {"ok": True})
    store.ledger_append("changeXlike", "web1", {})
    store.ledger_append("change_started", "web1", {"tag": "t1", "tree": "/srv/a"})
    bad = {"tag": "t1", "outcome": "failed", "all_checks_ran": True, "tree": "/srv/a"}
    store.ledger_append("change_pip", "web1", bad)
    store.ledger_append(HOLD, "web2", {"reason": "rollback failed", "tag": "t0"})


def test_readers_decode_only_their_kinds(store, decoded):
    _fill(store)
    cfg = SimpleNamespace(global_=SimpleNamespace(breaker=SimpleNamespace(needs_human=5, per_h=24)))
    now = datetime.now(UTC)
    assert [n.tag for n in open_needs_human(store)] == ["t1"]
    assert set(open_holds(store)) == {"web2"}
    assert [r["tag"] for r in applied(store, now)] == ["t1"]
    recorded_trip(store)
    breaker(store, cfg, now)
    assert set(decoded) == {"change_started", "change_pip", HOLD}


def test_prefix_is_exact_case_and_literal_underscore(store):
    for k in ("change_a", "changeXb", "CHANGE_c", "chang", "other", "change_"):
        store.ledger_append(k, None, {})
    assert [r.kind for r in store.ledger(prefix="change_")] == ["change_a", "change_"]
    got = [r.kind for r in store.ledger(kinds=("other",), prefix="change_")]
    assert got == ["change_a", "other", "change_"]  # by id, not by kind


def test_prefix_keeps_the_host_filter(store):
    store.ledger_append("change_pip", "web1", {})
    store.ledger_append("change_pip", "web2", {})
    store.ledger_append(HOLD, "web2", {})
    got = store.ledger("web1", kinds=(HOLD,), prefix="change_")
    assert [(r.kind, r.host_id) for r in got] == [("change_pip", "web1")]


def test_prefix_uses_the_kind_index(store):
    seen = []
    store._conn.set_trace_callback(seen.append)
    store.ledger(kinds=(HOLD,), prefix="change_")
    store._conn.set_trace_callback(None)
    plan = store._conn.execute("EXPLAIN QUERY PLAN " + seen[-1]).fetchall()
    assert "SCAN ledger" not in " ".join(str(r[3]) for r in plan)


@pytest.mark.parametrize("kw", [{"prefix": ""}, {"prefix": "a", "not_kinds": ("b",)}])
def test_bad_prefix_refused(store, kw):
    with pytest.raises(ValueError):
        store.ledger(**kw)
