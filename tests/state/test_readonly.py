# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The read-only store (decisions 0063 r8, 0021)."""

from __future__ import annotations

import sqlite3

import pytest

from autohotfix.state.readonly import StateTooOld, open_read_only
from autohotfix.state.store import Store


@pytest.fixture
def db(tmp_path):
    p = tmp_path / "s.db"
    Store(p).close()
    return p


def test_open_read_only_refuses_writes(db):
    """decision 0063 r8: the connection is mode=ro, so an append raises."""
    ro = open_read_only(db)
    try:
        with pytest.raises(sqlite3.OperationalError):
            ro.ledger_append("x", None, {})
        assert ro.ledger() == []
    finally:
        ro.close()


def test_open_read_only_refuses_an_older_db(db):
    con = sqlite3.connect(db)
    con.execute("DELETE FROM schema_migrations WHERE version > '0006'")
    con.commit()
    con.close()
    with pytest.raises(StateTooOld) as ei:
        open_read_only(db)
    assert (ei.value.have, ei.value.want) == ("0006", "0007")
