# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix pair --state S --config-dir C --by WHO` adopts a legacy pair (decision 0059)."""

from __future__ import annotations

from autohotfix import cli
from autohotfix.state import pairing
from autohotfix.state.check import check_state
from autohotfix.state.init import init_state
from autohotfix.state.store import Store


def _legacy(tmp_path):
    state, cfg = tmp_path / "state.db", tmp_path / "cfg"
    s = Store(state)
    s.ledger_append("config_bootstrap", None, {"version": 1})
    s.close()
    cfg.mkdir(mode=0o700)
    return state, cfg


def _pair(state, cfg, by="alice"):
    return cli.main(["pair", "--state", str(state), "--config-dir", str(cfg), "--by", by])


def _rows(state):
    s = Store(state)
    try:
        return [(r.kind, r.payload) for r in s.ledger()]
    finally:
        s.close()


def test_pair_adopts_legacy_once(tmp_path, capsys):
    """decision 0059 r3: pair writes both ids and a state_paired row; a second pair refuses."""
    state, cfg = _legacy(tmp_path)
    assert _pair(state, cfg) == 0
    sid = pairing.dir_id(cfg)
    assert capsys.readouterr().out == f"state DB {state} paired with {cfg} ({sid})\n"
    assert sid is not None and pairing.state_id(state) == sid
    assert _rows(state)[-1] == ("state_paired", {"by": "alice", "state_id": sid})
    assert check_state(state, cfg) == ""
    n = len(_rows(state))
    assert _pair(state, cfg, "bob") == 2
    assert "already paired" in capsys.readouterr().err
    assert len(_rows(state)) == n and pairing.dir_id(cfg) == sid


def test_pair_refuses_when_one_side_has_an_id(tmp_path, capsys):
    """decision 0059 r3: pair works only when NEITHER side has an id."""
    s1, c1 = tmp_path / "s1.db", tmp_path / "c1"
    init_state(s1, "op", c1)
    _, c2 = _legacy(tmp_path)
    before = _rows(s1)
    assert _pair(s1, c2) == 2
    assert "already paired" in capsys.readouterr().err
    assert _rows(s1) == before and not (c2 / pairing.ID_FILE).exists()


def test_pair_refuses_a_state_db_that_is_not_ours(tmp_path, capsys):
    """decision 0059 r3: the bootstrapped-DB gate runs first; nothing is written."""
    cfg = tmp_path / "cfg"
    cfg.mkdir(mode=0o700)
    assert _pair(tmp_path / "missing.db", cfg) == 2
    assert "not found" in capsys.readouterr().err
    assert not (cfg / pairing.ID_FILE).exists()


def test_pair_refuses_a_missing_config_dir(tmp_path, capsys):
    """decision 0059 r3: C must be an existing directory."""
    state, _ = _legacy(tmp_path)
    before = _rows(state)
    assert _pair(state, tmp_path / "nope") == 2
    assert "is not a directory" in capsys.readouterr().err
    assert _rows(state) == before


def test_a_failed_row_append_removes_the_state_id(tmp_path, capsys, monkeypatch):
    """decision 0059 r3: if the state_paired row cannot be written, C/state-id is removed."""
    state, cfg = _legacy(tmp_path)

    def boom(self, *a, **kw):
        raise OSError("disk full")

    monkeypatch.setattr(Store, "ledger_append", boom)
    assert _pair(state, cfg) == 2
    assert capsys.readouterr().err.startswith("autohotfix: cannot pair")
    assert not (cfg / pairing.ID_FILE).exists()
