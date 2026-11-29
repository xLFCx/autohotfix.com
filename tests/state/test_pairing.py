# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Decision 0059: a state DB is only ever used with the config dir it was made with."""

from __future__ import annotations

import os
from datetime import UTC, datetime

import pytest

from autohotfix import approve
from autohotfix.engine.run import RunCtx, run_once
from autohotfix.state import check as _check
from autohotfix.state import pairing
from autohotfix.state.check import check_state
from autohotfix.state.init import init_state
from autohotfix.state.store import Store

HOST = {"id": "web1", "addr": "192.0.2.10", "ssh_user": "root", "os": "debian-12",
        "windows": {"tz": "UTC"}}  # fmt: skip


def _rows(state):
    s = Store(state)
    try:
        return [(r.kind, r.payload) for r in s.ledger()]
    finally:
        s.close()


def _legacy(tmp_path):
    """A pre-plan-9 pair: an import's v1 with no id on either side."""
    state, cfg = tmp_path / "state.db", tmp_path / "cfg"
    s = Store(state)
    s.ledger_append("config_bootstrap", None, {"version": 1})
    s.close()
    cfg.mkdir(mode=0o700)
    return state, cfg


def test_new_id_shape():
    """decision 0059 r1: `st_` and 32 lowercase hex characters, never repeated."""
    a, b = pairing.new_id(), pairing.new_id()
    assert a != b and a.startswith("st_") and len(a) == 35
    assert set(a[3:]) <= set("0123456789abcdef")


def test_init_writes_both_ids_equal(tmp_path):
    """decision 0059 r1: init writes one id into the state_init row and C/state-id."""
    state, cfg = tmp_path / "state.db", tmp_path / "cfg"
    init_state(state, "alice", cfg)
    sid = pairing.state_id(state)
    assert sid is not None and sid == pairing.dir_id(cfg)
    s = Store(state)
    try:
        assert pairing.state_id(s) == sid
    finally:
        s.close()
    assert _rows(state) == [("state_init", {"by": "alice", "state_id": sid})]
    f = cfg / pairing.ID_FILE
    assert f.read_text() == sid + "\n" and (os.stat(f).st_mode & 0o777) == 0o600
    assert check_state(state, cfg) == ""


def _two(tmp_path):
    s1, c1, s2, c2 = (tmp_path / n for n in ("s1.db", "c1", "s2.db", "c2"))
    init_state(s1, "op", c1)
    init_state(s2, "op", c2)
    return s1, c1, s2, c2


def test_swapped_state_refused_before_open(tmp_path, monkeypatch):
    """decision 0059 r2: a swapped --state is refused before the store opens: the read-only
    probe leaves S1's bytes and mtime as they were."""
    s1, c1, s2, c2 = _two(tmp_path)

    def snap():
        st = os.stat(s1)
        return st.st_mtime_ns, st.st_size, st.st_mode, s1.read_bytes()

    before, opened = snap(), []
    monkeypatch.setattr(_check, "Store", lambda p: opened.append(p))
    bad = check_state(s1, c2)
    assert bad == f"state DB {s1} is paired with another config dir (not {c2})"
    assert "\n" not in bad
    assert snap() == before and opened == []  # no Store was opened on it
    monkeypatch.undo()
    assert check_state(s2, c1).startswith(f"state DB {s2} is paired with another config dir")
    assert check_state(s1, c1) == "" and check_state(s2, c2) == ""
    assert check_state(s1) == ""  # no config dir (discover, proposals list): no pairing


def test_legacy_pair_accepted(tmp_path):
    """decision 0059 r2: neither side has an id (a pre-plan-9 pair): accepted."""
    state, cfg = _legacy(tmp_path)
    assert pairing.check(state, cfg) == ""
    assert check_state(state, cfg) == ""


def test_one_side_missing_refused(tmp_path):
    """decision 0059 r2: exactly one id present is refused, naming the missing side."""
    s1, c1, _, _ = _two(tmp_path)
    (c1 / pairing.ID_FILE).unlink()
    bad = check_state(s1, c1)
    assert bad.startswith(f"config dir {c1} has no state-id") and "wrong --config-dir" in bad
    (tmp_path / "x").mkdir()
    legacy_s, legacy_c = _legacy(tmp_path / "x")
    pairing.write_dir_id(legacy_c, pairing.new_id())
    bad = check_state(legacy_s, legacy_c)
    assert bad.startswith(f"state DB {legacy_s} has no state id") and "wrong --state" in bad


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o400])
def test_state_id_file_wrong_mode_refused(tmp_path, mode):
    """decision 0059: C/state-id must be a 0600 regular file holding one id."""
    s1, c1, _, _ = _two(tmp_path)
    os.chmod(c1 / pairing.ID_FILE, mode)
    with pytest.raises(pairing.PairingError, match="0600"):
        pairing.dir_id(c1)
    assert "0600" in check_state(s1, c1)


def test_state_id_file_symlink_dir_or_junk_refused(tmp_path):
    """decision 0059: O_NOFOLLOW; not a regular file or not one id line is refused."""
    _, c1, _, _ = _two(tmp_path)
    f = c1 / pairing.ID_FILE
    sid = f.read_text()
    f.unlink()
    (tmp_path / "real").write_text(sid)
    os.chmod(tmp_path / "real", 0o600)
    f.symlink_to(tmp_path / "real")
    with pytest.raises(pairing.PairingError):
        pairing.dir_id(c1)
    f.unlink()
    f.mkdir(mode=0o700)
    with pytest.raises(pairing.PairingError, match="regular file"):
        pairing.dir_id(c1)
    f.rmdir()
    for junk in ("st_xyz\n", sid + sid, sid.upper(), sid + "\n\n"):
        f.write_text(junk)
        os.chmod(f, 0o600)
        with pytest.raises(pairing.PairingError, match="one state id"):
            pairing.dir_id(c1)
        f.unlink()


def test_bootstrap_writes_pair_on_fresh_dir(tmp_path):
    """decision 0059 r1: the import's v1 on a fresh S and C writes the pair."""
    state, cfg = tmp_path / "state.db", tmp_path / "cfg"
    s = Store(state)
    try:
        assert approve.bootstrap(cfg, {"schema": 1, "hosts": [HOST]}, "op", s) == 1
    finally:
        s.close()
    sid = pairing.dir_id(cfg)
    assert sid is not None and pairing.state_id(state) == sid
    assert _rows(state) == [("config_bootstrap", {"version": 1, "state_id": sid})]
    assert check_state(state, cfg) == ""


def test_bootstrap_after_init_keeps_the_pair(tmp_path):
    """decision 0059 r1: init then the first import: one id, unchanged."""
    state, cfg = tmp_path / "state.db", tmp_path / "cfg"
    init_state(state, "op", cfg)
    sid = pairing.dir_id(cfg)
    s = Store(state)
    try:
        approve.bootstrap(cfg, {"schema": 1, "hosts": [HOST]}, "op", s)
    finally:
        s.close()
    assert pairing.dir_id(cfg) == sid and pairing.state_id(state) == sid
    assert _rows(state)[-1] == ("config_bootstrap", {"version": 1, "state_id": sid})


def test_bootstrap_refuses_a_dir_paired_with_another_state(tmp_path):
    """decision 0059 r1: a C that has an id S does not carry is never adopted by bootstrap."""
    _, c1, _, _ = _two(tmp_path)
    other = tmp_path / "other.db"
    s = Store(other)
    try:
        with pytest.raises(pairing.PairingError, match="another state DB"):
            approve.bootstrap(c1, {"schema": 1, "hosts": [HOST]}, "op", s)
    finally:
        s.close()
    assert not (c1 / "v1.json").exists() and _rows(other) == []


def test_bootstrap_that_does_not_validate_leaves_no_state_id(tmp_path):
    """decision 0059 r1: a v1 that is refused takes its new state-id with it."""
    state, cfg = tmp_path / "state.db", tmp_path / "cfg"
    s = Store(state)
    try:
        with pytest.raises(Exception):  # noqa: B017 - ConfigError
            approve.bootstrap(cfg, {"schema": 1, "hosts": [{"id": "!"}]}, "op", s)
    finally:
        s.close()
    assert not (cfg / pairing.ID_FILE).exists() and pairing.state_id(state) is None


def test_run_refuses_swapped_pair(tmp_path):
    """decision 0059 r2: engine `run` with S1 and C2 is did_not_run and writes no row into
    S1; no runner is made."""
    s1, _, _, c2 = _two(tmp_path)
    before = _rows(s1)
    made = []
    ctx = RunCtx(c2, s1, tmp_path, tmp_path / "kh", lambda *a: made.append(a), {},
                 lambda: datetime(2026, 11, 27, 10, tzinfo=UTC))  # fmt: skip
    rep = run_once(ctx)
    assert rep.outcome == "did_not_run" and "paired with another config dir" in rep.reason
    assert _rows(s1) == before and made == []
