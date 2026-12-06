# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
import dataclasses
import os
import sqlite3
import stat
from datetime import UTC, datetime, timedelta

import pytest

from autohotfix.state.store import LedgerRow, Proposal, Store


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "state.db")
    yield s
    s.close()


def _tables(path):
    c = sqlite3.connect(path)
    try:
        return {r[0] for r in c.execute("select name from sqlite_master where type='table'")}
    finally:
        c.close()


def test_fresh_store_creates_tables_and_records_migration(tmp_path):
    p = tmp_path / "s.db"
    Store(p).close()
    assert {"proposals", "ledger", "schema_migrations"} <= _tables(p)
    c = sqlite3.connect(p)
    rows = c.execute("select version, applied_at from schema_migrations").fetchall()
    c.close()
    assert [r[0] for r in rows] == [f"{i:04d}" for i in range(1, 11)]
    assert rows[0][1]


def test_reopen_does_not_reapply(tmp_path):
    p = tmp_path / "s.db"
    Store(p).close()
    c = sqlite3.connect(p)
    before = c.execute("select applied_at from schema_migrations order by version").fetchall()
    c.close()
    s = Store(p)
    s.add_proposal("w", None, "a.b", 1, {})
    s.close()
    Store(p).close()
    c = sqlite3.connect(p)
    after = c.execute(
        "select version, applied_at from schema_migrations order by version"
    ).fetchall()
    c.close()
    assert [a[1] for a in after] == [b[0] for b in before]
    assert [a[0] for a in after] == [f"{i:04d}" for i in range(1, 11)]


def test_wal_and_foreign_keys(store):
    assert store._conn.execute("pragma journal_mode").fetchone()[0] == "wal"
    assert store._conn.execute("pragma foreign_keys").fetchone()[0] == 1
    assert store._conn.execute("pragma busy_timeout").fetchone()[0] == 5000


def test_proposal_roundtrip_keeps_types(store):
    path = "hosts[h_7f3a].units[app-web.service].pickup"
    ev = {"seen": [1, 2], "n": {"x": None}}
    i1 = store.add_proposal("obs", "h_7f3a", path, 3, ev)
    i2 = store.add_proposal("obs", "h_7f3a", path + "2", [1, "a", {"k": 2.5}], {})
    i3 = store.add_proposal("obs", None, "defaults.x", {"a": [1, 2]}, {})
    got = {p.id: p for p in store.open_proposals()}
    assert got[i1].value == 3 and type(got[i1].value) is int
    assert got[i1].path == path and got[i1].evidence == ev
    assert got[i2].value == [1, "a", {"k": 2.5}]
    assert got[i3].value == {"a": [1, 2]} and got[i3].host_id is None
    assert got[i1].status == "open" and got[i1].source == "obs"
    ts = datetime.fromisoformat(got[i1].created_at)
    assert ts.utcoffset() == timedelta(0)
    with pytest.raises(dataclasses.FrozenInstanceError):
        got[i1].status = "x"  # frozen


def test_open_proposals_filters_by_host(store):
    store.add_proposal("s", "h1", "hosts[h1].p", 1, {})
    store.add_proposal("s", "h2", "hosts[h2].p", 2, {})
    store.add_proposal("s", None, "p", 3, {})
    assert [p.value for p in store.open_proposals("h1")] == [1]
    assert len(store.open_proposals()) == 3


def test_supersede_same_host_and_path(store):
    a = store.add_proposal("s", "h1", "hosts[h1].p", 1, {})
    other = store.add_proposal("s", "h1", "hosts[h1].q", 1, {})
    b = store.add_proposal("s", "h1", "hosts[h1].p", 2, {})
    open_ids = {p.id for p in store.open_proposals()}
    assert open_ids == {b, other}
    row = store._conn.execute("select status from proposals where id=?", (a,)).fetchone()
    assert row[0] == "superseded"


def test_supersede_null_host_uses_is_semantics(store):
    a = store.add_proposal("s", None, "p", 1, {})
    h = store.add_proposal("s", "h1", "hosts[h1].p", 1, {})
    b = store.add_proposal("s", None, "p", 2, {})
    assert {p.id for p in store.open_proposals()} == {h, b}
    assert a not in {p.id for p in store.open_proposals()}


def test_decided_proposal_not_superseded(store):
    a = store.add_proposal("s", "h1", "hosts[h1].p", 1, {})
    store.set_proposal_status([a], "approved", "op")
    store.add_proposal("s", "h1", "hosts[h1].p", 2, {})
    st = store._conn.execute("select status from proposals where id=?", (a,)).fetchone()[0]
    assert st == "approved"


def test_set_status_records_who_and_when(store):
    a = store.add_proposal("s", "h1", "hosts[h1].p", 1, {})
    store.set_proposal_status([a], "rejected", "alice")
    r = store._conn.execute(
        "select status, decided_by, decided_at from proposals where id=?", (a,)
    ).fetchone()
    assert r[0] == "rejected" and r[1] == "alice"
    assert datetime.fromisoformat(r[2]).utcoffset() == timedelta(0)
    assert store.open_proposals() == []


def test_set_status_unknown_id_changes_nothing(store):
    a = store.add_proposal("s", "h1", "hosts[h1].p", 1, {})
    with pytest.raises(LookupError):
        store.set_proposal_status([a, 9999], "approved", "op")
    assert [p.id for p in store.open_proposals()] == [a]
    # store still usable afterwards (no dangling transaction)
    store.set_proposal_status([a], "approved", "op")


@pytest.mark.parametrize("bad", ["open", "bogus", ""])
def test_set_status_rejects_bad_status(store, bad):
    a = store.add_proposal("s", "h1", "hosts[h1].p", 1, {})
    with pytest.raises(ValueError):
        store.set_proposal_status([a], bad, "op")
    assert len(store.open_proposals()) == 1


def test_add_proposal_non_json_raises_before_writing(store):
    with pytest.raises(TypeError):
        store.add_proposal("s", "h1", "hosts[h1].p", {1, 2}, {})
    with pytest.raises(TypeError):
        store.add_proposal("s", "h1", "hosts[h1].p", 1, {"x": object()})
    with pytest.raises(ValueError):
        store.add_proposal("s", "h1", "hosts[h1].p", float("nan"), {})
    prior = store.add_proposal("s", "h1", "hosts[h1].p", 1, {})
    with pytest.raises(TypeError):
        store.add_proposal("s", "h1", "hosts[h1].p", {1}, {})
    # failed add must not have superseded the earlier one
    assert [p.id for p in store.open_proposals()] == [prior]
    assert store._conn.execute("select count(*) from proposals").fetchone()[0] == 1


def test_ledger_append_and_read(store):
    i = store.ledger_append("apply", "h1", {"pkg": "x", "n": [1]})
    j = store.ledger_append("note", None, {})
    rows = store.ledger()
    assert [r.id for r in rows] == [i, j]
    assert isinstance(rows[0], LedgerRow)
    assert rows[0].kind == "apply" and rows[0].payload == {"pkg": "x", "n": [1]}
    assert rows[1].host_id is None
    assert [r.id for r in store.ledger(host_id="h1")] == [i]


def test_ledger_since(store):
    store.ledger_append("a", None, {})
    cut = datetime.now(UTC) + timedelta(seconds=60)
    assert store.ledger(since=cut) == []
    past = datetime.now(UTC) - timedelta(seconds=60)
    assert len(store.ledger(since=past)) == 1
    with pytest.raises(ValueError):
        store.ledger(since=datetime.now())


def test_ledger_since_compares_instants_across_offsets(store):
    from datetime import timezone

    store.ledger_append("a", None, {})
    tz = timezone(timedelta(hours=-8))
    assert len(store.ledger(since=datetime.now(tz) - timedelta(minutes=5))) == 1
    assert store.ledger(since=datetime.now(tz) + timedelta(minutes=5)) == []


def test_ledger_non_json_payload_raises(store):
    with pytest.raises(TypeError):
        store.ledger_append("a", None, {"x": {1}})
    assert store.ledger() == []


def test_ledger_is_append_only(store, tmp_path):
    for name in dir(Store):
        assert not name.startswith(("ledger_delete", "ledger_update", "ledger_edit"))
    assert not hasattr(Store, "ledger_delete")
    i = store.ledger_append("a", None, {})
    with pytest.raises(sqlite3.DatabaseError):
        store._conn.execute("update ledger set kind='x' where id=?", (i,))
    with pytest.raises(sqlite3.DatabaseError):
        store._conn.execute("delete from ledger where id=?", (i,))
    assert store.ledger()[0].kind == "a"


def test_file_mode_0600_even_with_open_umask(tmp_path):
    old = os.umask(0)
    try:
        p = tmp_path / "s.db"
        s = Store(p)
        s.add_proposal("s", None, "p", 1, {})
        assert stat.S_IMODE(p.stat().st_mode) == 0o600
        for suffix in ("-wal", "-shm"):
            side = p.with_name(p.name + suffix)
            if side.exists():
                assert stat.S_IMODE(side.stat().st_mode) == 0o600
        s.close()
    finally:
        os.umask(old)


def test_existing_file_mode_is_tightened(tmp_path):
    p = tmp_path / "s.db"
    Store(p).close()
    p.chmod(0o644)
    Store(p).close()
    assert stat.S_IMODE(p.stat().st_mode) == 0o600


def test_two_connections_share_data(tmp_path):
    p = tmp_path / "s.db"
    a, b = Store(p), Store(p)
    i = a.add_proposal("s", None, "p", 1, {})
    assert [x.id for x in b.open_proposals()] == [i]
    a.close()
    b.close()


def test_migration_files_ship_as_package_data():
    import tomllib
    from pathlib import Path

    cfg = tomllib.loads(Path("pyproject.toml").read_text())
    # discovery (final review I1): autohotfix.state matches include = ["autohotfix*"]
    assert cfg["tool"]["setuptools"]["packages"]["find"]["include"] == ["autohotfix*"]
    assert "migrations/*.sql" in cfg["tool"]["setuptools"]["package-data"]["autohotfix.state"]


def test_proposal_type_is_frozen_dataclass():
    p = Proposal(1, "t", "s", None, "p", 1, {}, "open")
    with pytest.raises(dataclasses.FrozenInstanceError):
        p.id = 2  # type: ignore[misc]


def test_insert_or_replace_cannot_overwrite_ledger_row(store):
    i = store.ledger_append("a", "h1", {"k": 1})
    with pytest.raises(sqlite3.DatabaseError):
        store._conn.execute(
            "INSERT OR REPLACE INTO ledger (id, at, kind, host_id, payload) "
            "VALUES (?, 'x', 'evil', NULL, '{}')",
            (i,),
        )
    rows = store.ledger()
    assert len(rows) == 1 and rows[0].kind == "a" and rows[0].payload == {"k": 1}


def _open_worker(args):
    path, barrier_at = args
    import time

    while time.time() < barrier_at:
        time.sleep(0.001)
    s = Store(path)
    mode = s._conn.execute("pragma journal_mode").fetchone()[0]
    s.close()
    return mode


def test_concurrent_fresh_open_all_succeed(tmp_path):
    import multiprocessing
    import time

    p = tmp_path / "s.db"
    ctx = multiprocessing.get_context("spawn")
    at = time.time() + 2.0
    with ctx.Pool(16) as pool:
        modes = pool.map(_open_worker, [(p, at)] * 16, chunksize=1)
    assert modes == ["wal"] * 16
    c = sqlite3.connect(p)
    try:
        assert [r[0] for r in c.execute("select version from schema_migrations")] == [
            "0001",
            "0002",
            "0003",
            "0004",
            "0005",
            "0006",
            "0007",
            "0008",
            "0009",
            "0010",
        ]
    finally:
        c.close()


# -- I1: status transitions only from 'open' ---------------------------------


def _status(store, pid):
    return store._conn.execute("select status from proposals where id=?", (pid,)).fetchone()[0]


def test_get_proposal_returns_row_and_unknown_raises(store):
    a = store.add_proposal("s", None, "p", {"k": 1}, {"e": 2})
    p = store.get_proposal(a)
    assert (p.id, p.value, p.evidence, p.status) == (a, {"k": 1}, {"e": 2}, "open")
    store.set_proposal_status([a], "rejected", "x")
    assert store.get_proposal(a).status == "rejected"
    with pytest.raises(LookupError):
        store.get_proposal(9999)


def test_reject_after_approve_is_refused(store):
    a = store.add_proposal("s", None, "p", 1, {})
    store.set_proposal_status([a], "approved", "op")
    with pytest.raises(ValueError):
        store.set_proposal_status([a], "rejected", "op2")
    assert _status(store, a) == "approved"


def test_superseded_cannot_be_approved(store):
    a = store.add_proposal("s", None, "p", 1, {})
    store.add_proposal("s", None, "p", 2, {})
    assert _status(store, a) == "superseded"
    with pytest.raises(ValueError):
        store.set_proposal_status([a], "approved", "op")
    assert _status(store, a) == "superseded"


def test_mixed_open_and_decided_changes_nothing(store):
    a = store.add_proposal("s", None, "p", 1, {})
    b = store.add_proposal("s", None, "q", 1, {})
    store.set_proposal_status([b], "rejected", "x")
    with pytest.raises(ValueError):
        store.set_proposal_status([a, b], "approved", "op")
    assert (_status(store, a), _status(store, b)) == ("open", "rejected")
    store.set_proposal_status([a], "approved", "op")  # no dangling transaction


def test_duplicate_ids_in_status_change_refused(store):
    a = store.add_proposal("s", None, "p", 1, {})
    with pytest.raises(ValueError):
        store.set_proposal_status([a, a], "approved", "op")
    assert _status(store, a) == "open"


# -- I6: host_id must agree with the path's hosts[<id>] selector -------------------


def test_host_path_must_match_host_id(store):
    store.add_proposal("s", "web1", "hosts[web1].reboot", "never", {})
    with pytest.raises(ValueError):
        store.add_proposal("s", "web2", "hosts[web1].reboot", "never", {})
    with pytest.raises(ValueError):
        store.add_proposal("s", None, "hosts[web1].reboot", "never", {})
    with pytest.raises(ValueError):
        store.add_proposal("s", "WEB1", "hosts[web1].reboot", "never", {})


def test_non_host_path_needs_null_host_id(store):
    store.add_proposal("s", None, "global.min_release_age_h", 48, {})
    with pytest.raises(ValueError):
        store.add_proposal("s", "web1", "global.min_release_age_h", 48, {})
    with pytest.raises(ValueError):
        store.add_proposal("s", "web1", "hosts", [], {})  # plain 'hosts', no selector


@pytest.mark.parametrize("bad", ["", "hosts[web1.reboot", "a..b", "a]"])
def test_unparseable_path_refused_at_add(store, bad):
    with pytest.raises(ValueError):
        store.add_proposal("s", None, bad, 1, {})


def test_refused_add_changes_nothing(store):
    a = store.add_proposal("s", "web1", "hosts[web1].reboot", "never", {})
    with pytest.raises(ValueError):
        store.add_proposal("s", "web2", "hosts[web1].reboot", "allowed", {})
    assert [p.id for p in store.open_proposals()] == [a]


def test_ledger_last_id(store):
    """0069 r5, 0021: the board measures ledger growth by the last row id, never by decoding
    the whole ledger. An empty store is 0; after two appends it is the second row's id."""
    assert store.ledger_last_id() == 0
    store.ledger_append("a", None, {})
    j = store.ledger_append("b", "h1", {"x": 1})
    assert store.ledger_last_id() == j


def test_has_ledger_kind(store):
    """0059: the writable state check asks for a bootstrap row without decoding the ledger."""
    assert store.has_ledger_kind(("state_init", "config_bootstrap")) is False
    store.ledger_append("state_init", None, {})
    assert store.has_ledger_kind(("state_init", "config_bootstrap")) is True
    assert store.has_ledger_kind(("config_bootstrap",)) is False
    with pytest.raises(ValueError):
        store.has_ledger_kind(())


def test_ledger_after_and_min_id(store):
    """The oldest row of a kind above an id (one decode), and the oldest kept id (none)."""
    assert store.ledger_min_id("k") is None and store.ledger_after("k", 0) is None
    a = store.ledger_append("k", None, {"n": 1})
    store.ledger_append("other", None, {})
    b = store.ledger_append("k", None, {"n": 2})
    assert store.ledger_min_id("k") == a
    assert store.ledger_after("k", a).id == b
    assert store.ledger_after("k", 0).payload == {"n": 1}
    assert store.ledger_after("k", b) is None
