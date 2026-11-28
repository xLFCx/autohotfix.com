# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix init --state S --config-dir C` creates a paired state DB (decision 0059)."""

from __future__ import annotations

import os

import pytest

from autohotfix import cli
from autohotfix.state import pairing
from autohotfix.state.check import check_state


def _init(state, cfg):
    return cli.main(["init", "--state", str(state), "--config-dir", str(cfg), "--by", "op"])


def test_init_needs_a_config_dir(tmp_path, capsys):
    """decision 0059 r1: --config-dir is required."""
    with pytest.raises(SystemExit) as e:
        cli.main(["init", "--state", str(tmp_path / "s.db")])
    assert e.value.code == 2 and not (tmp_path / "s.db").exists()


def test_init_creates_the_config_dir_0700_with_its_state_id(tmp_path, capsys):
    """decision 0059 r1: a missing C is created 0700, holding only state-id."""
    state, cfg = tmp_path / "s.db", tmp_path / "cfg"
    assert _init(state, cfg) == 0
    assert capsys.readouterr().out == f"state DB {state} created, paired with {cfg}\n"
    assert (os.stat(cfg).st_mode & 0o777) == 0o700
    assert [p.name for p in cfg.iterdir()] == [pairing.ID_FILE]
    assert check_state(state, cfg) == ""


def test_init_beside_existing_config_refuses(tmp_path, capsys):
    """decision 0059 r1: C holding a config version belongs to another state DB: refused,
    naming C; neither S nor state-id is created."""
    state, cfg = tmp_path / "s.db", tmp_path / "cfg"
    cfg.mkdir(mode=0o700)
    (cfg / "v1.json").write_text("{}")
    os.chmod(cfg / "v1.json", 0o600)
    assert _init(state, cfg) == 2
    err = capsys.readouterr().err
    assert err == f"autohotfix: config dir {cfg} belongs to another state DB: use its --state\n"
    assert not state.exists() and not (cfg / pairing.ID_FILE).exists()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["cfg"]


def test_init_refuses_existing_state_id(tmp_path, capsys):
    """decision 0059 r1: C with a state-id (even with no config yet) is refused."""
    s1, s2, cfg = tmp_path / "s1.db", tmp_path / "s2.db", tmp_path / "cfg"
    assert _init(s1, cfg) == 0
    sid = (cfg / pairing.ID_FILE).read_text()
    assert _init(s2, cfg) == 2
    assert "belongs to another state DB" in capsys.readouterr().err
    assert not s2.exists() and (cfg / pairing.ID_FILE).read_text() == sid


def test_init_refuses_a_config_dir_that_is_a_file(tmp_path, capsys):
    """decision 0059 r1: C must be a directory (or not exist)."""
    state, cfg = tmp_path / "s.db", tmp_path / "cfg"
    cfg.write_text("x")
    assert _init(state, cfg) == 2
    assert "is not a directory" in capsys.readouterr().err and not state.exists()


def test_init_that_fails_removes_the_config_dir_it_made(tmp_path, capsys, monkeypatch):
    """decision 0059 r1: a failed init leaves neither S, nor C/state-id, nor a new C."""
    from autohotfix.state import init as state_init

    def boom(path):
        raise OSError("disk full")

    monkeypatch.setattr(state_init, "Store", boom)
    assert _init(tmp_path / "s.db", tmp_path / "cfg") == 2
    assert list(tmp_path.iterdir()) == []
