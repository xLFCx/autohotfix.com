# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix init` (final review C1): a new state DB only where nothing exists."""

from __future__ import annotations

import os
import stat

import pytest

from autohotfix import cli
from autohotfix.state import init as state_init
from autohotfix.state import pairing
from autohotfix.state.check import check_state
from autohotfix.state.store import Store


def _init(p):
    """decision 0059: init always names the config dir it pairs with."""
    return cli.main(["init", "--state", str(p), "--config-dir", str(p.parent / "cfg")])


def _kinds(path):
    s = Store(path)
    try:
        return [(r.kind, r.payload) for r in s.ledger()]
    finally:
        s.close()


def test_init_creates_a_0600_db_that_every_command_accepts(tmp_path, capsys):
    p = tmp_path / "state.db"
    assert check_state(p) != ""
    assert (
        cli.main(
            ["init", "--state", str(p), "--config-dir", str(tmp_path / "cfg"), "--by", "alice"]
        )
        == 0
    )
    assert capsys.readouterr().out == f"state DB {p} created, paired with {tmp_path / 'cfg'}\n"
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    for side in ("-wal", "-shm"):
        q = tmp_path / f"state.db{side}"
        assert not q.exists() or stat.S_IMODE(os.stat(q).st_mode) == 0o600
    assert check_state(p) == ""
    assert _kinds(p) == [
        ("state_init", {"by": "alice", "state_id": pairing.dir_id(tmp_path / "cfg")})
    ]


def test_discover_list_runs_after_init(tmp_path, capsys):
    p = tmp_path / "state.db"
    assert _init(p) == 0
    assert cli.main(["discovered", "list", "--state", str(p), "--json"]) == 0
    assert capsys.readouterr().out.splitlines()[-1] == "[]"


def _foreign_file(p):
    p.write_bytes(b"not ours\n")
    os.chmod(p, 0o644)


def _symlink_to_file(p):
    t = p.with_name("target")
    t.write_bytes(b"target\n")
    os.chmod(t, 0o644)
    p.symlink_to(t)


def _dangling(p):
    p.symlink_to(p.with_name("nowhere"))


def _directory(p):
    p.mkdir()


@pytest.mark.parametrize("make", [_foreign_file, _symlink_to_file, _dangling, _directory])
def test_init_refuses_anything_that_exists_and_never_opens_it(tmp_path, capsys, make):
    p = tmp_path / "state.db"
    make(p)
    before = {q.name: (os.lstat(q).st_mode, q.read_bytes() if q.is_file() else None)
              for q in tmp_path.iterdir()}  # fmt: skip
    assert _init(p) == 2
    err = capsys.readouterr().err
    assert err == f"autohotfix: {p} already exists: init only creates a new state DB\n"
    after = {q.name: (os.lstat(q).st_mode, q.read_bytes() if q.is_file() else None)
             for q in tmp_path.iterdir()}  # fmt: skip
    assert after == before  # no chmod, no tables, no WAL, nothing new beside it


@pytest.mark.parametrize("side", ["-wal", "-shm", "-journal"])
def test_init_refuses_a_leftover_side_file(tmp_path, capsys, side):
    p = tmp_path / "state.db"
    (tmp_path / f"state.db{side}").write_bytes(b"x")
    assert _init(p) == 2
    assert "already exists" in capsys.readouterr().err and not p.exists()


def test_a_second_init_is_refused(tmp_path, capsys):
    p = tmp_path / "state.db"
    assert _init(p) == 0
    assert _init(p) == 2
    assert [k for k, _ in _kinds(p)] == ["state_init"]


def test_a_failed_store_open_removes_what_init_created(tmp_path, capsys, monkeypatch):
    p = tmp_path / "state.db"

    def boom(path):
        raise OSError("disk full")

    monkeypatch.setattr(state_init, "Store", boom)
    assert _init(p) == 2
    err = capsys.readouterr().err
    assert err.startswith(f"autohotfix: cannot create state DB {p}: OSError") and "\n" == err[-1]
    assert list(tmp_path.iterdir()) == []


def test_missing_parent_dir_is_one_line(tmp_path, capsys):
    p = tmp_path / "nope" / "state.db"
    assert _init(p) == 2
    assert capsys.readouterr().err.startswith("autohotfix: cannot create state DB")
