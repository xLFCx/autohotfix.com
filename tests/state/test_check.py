# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The bootstrapped-state gate: a cheap writable check and a resolve() that cannot loop."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from autohotfix.state import check as _check
from autohotfix.state import pairing
from autohotfix.state.check import check_state
from autohotfix.state.store import Store


def _boot(tmp_path):
    state = tmp_path / "state.db"
    s = Store(state)
    s.ledger_append("config_bootstrap", None, {"version": 1})
    s.close()
    return state


def test_writable_check_ignores_a_malformed_row(tmp_path):
    """0059 (W2): the writable check does not decode the ledger, so a malformed payload in
    another row is not a refusal."""
    state = _boot(tmp_path)
    con = sqlite3.connect(state)
    con.execute(
        "INSERT INTO ledger (at, kind, host_id, payload) VALUES (?, ?, ?, ?)",
        ("2026-11-29T00:00:00+00:00", "note", None, "{not json"),
    )
    con.commit()
    con.close()
    assert check_state(state) == ""


def test_writable_check_still_refuses_no_bootstrap(tmp_path):
    """0059: a ledger table with no bootstrap row is refused with the no-row text."""
    state = tmp_path / "state.db"
    s = Store(state)
    s.ledger_append("note", None, {})
    s.close()
    assert check_state(state) == f"state DB {state} {_check._NO_ROW}"


def _loop(monkeypatch, name):
    real = Path.resolve

    def resolve(self, *a, **k):
        if self.name == name:
            raise RuntimeError(f"Symlink loop from {self}")
        return real(self, *a, **k)

    monkeypatch.setattr(Path, "resolve", resolve)


def test_state_resolve_runtimeerror_refused(tmp_path, monkeypatch):
    """0021: a symlink loop (RuntimeError from resolve on Python 3.12) is a one-line
    refusal, not a traceback."""
    state = _boot(tmp_path)
    _loop(monkeypatch, "state.db")
    msg = check_state(state)
    assert msg.startswith(f"cannot read state DB {state}: RuntimeError")
    assert "\n" not in msg


def test_pairing_check_resolve_runtimeerror_refused(tmp_path, monkeypatch):
    """0059, 0021: pairing.check refuses a resolve RuntimeError with its own text."""
    state = _boot(tmp_path)
    cfg = tmp_path / "cfg"
    cfg.mkdir(mode=0o700)
    _loop(monkeypatch, "state.db")
    msg = pairing.check(state, cfg)
    assert msg.startswith(f"cannot read the pairing of state DB {state}: RuntimeError")
