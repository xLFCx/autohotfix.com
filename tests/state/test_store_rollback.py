# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""A failing COMMIT keeps its own error even when the ROLLBACK after it fails too."""

import sqlite3

import pytest

from autohotfix.state.store import Store


class _FailingEnd:
    """Connection proxy: COMMIT and ROLLBACK raise, everything else is the real thing."""

    def __init__(self, real: sqlite3.Connection) -> None:
        self._real = real
        self.armed = False

    def execute(self, sql, *args):
        if self.armed and sql.strip().upper() == "COMMIT":
            raise sqlite3.OperationalError("disk I/O error")
        if self.armed and sql.strip().upper() == "ROLLBACK":
            raise sqlite3.OperationalError("cannot rollback - no transaction is active")
        return self._real.execute(sql, *args)

    def __getattr__(self, name):
        return getattr(self._real, name)


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "state.db")
    s._conn = _FailingEnd(s._conn)
    yield s
    s._conn.armed = False
    s._conn.close()


def _transaction(s):
    with s.transaction():
        pass


def _add(s):
    s.add_proposal("src", None, "global.x", 1, {})


def _set_status(s):
    s._conn.armed = False
    pid = s.add_proposal("src", None, "global.x", 1, {})
    s._conn.armed = True
    s.set_proposal_status([pid], "approved", "op")


def _claim(s):
    s._conn.armed = False
    pid = s.add_proposal("src", None, "global.x", 1, {})
    s._conn.armed = True
    with s.claim_proposals([pid], "approved", "op"):
        pass


def _ledger(s):
    s.ledger_append("k", None, {})


def _migrate(s):
    s._migrations = lambda: [("9999", "CREATE TABLE t9999 (x INTEGER);")]
    s._migrate()


@pytest.mark.parametrize(
    "write", [_transaction, _add, _set_status, _claim, _ledger, _migrate], ids=lambda f: f.__name__
)
def test_commit_failure_keeps_original_error(store, write):
    store._conn.armed = True
    with pytest.raises(sqlite3.OperationalError, match="disk I/O error"):
        write(store)
