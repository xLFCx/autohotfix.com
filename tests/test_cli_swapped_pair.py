# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Every command that takes `--config-dir` refuses a swapped `--state` / `--config-dir` pair
before it writes anything to the state DB (decision 0059; plan 9 final review). Two pairs are
made with `init`; each command gets pair 1's state DB with pair 2's config dir."""

from __future__ import annotations

import hashlib
import io
import sys

import pytest

from autohotfix import cli
from autohotfix.state.init import init_state

# the arguments past --state/--config-dir that get each command to its pairing check
CMDS = {
    "lane pip": ["--host", "web1", "--tree", "/srv/app", "--pkg", "idna==3.7", "--keys-dir",
                 "{k}", "--known-hosts", "{kh}"],
    "lane npm": ["--host", "web1", "--tree", "/srv/site", "--pkg", "left-pad@1.3.0",
                 "--keys-dir", "{k}", "--known-hosts", "{kh}"],
    "pause list": [],
    "pause set": ["--host", "web1", "--for", "2h", "--by", "alice", "--reason", "maint"],
    "pause release": ["--host", "web1", "--by", "alice", "--reason", "done"],
    "breaker status": [],
    "breaker resume": ["--by", "alice", "--reason", "checked"],
    "run": ["--keys-dir", "{k}", "--known-hosts", "{kh}"],
    "reboot": ["--keys-dir", "{k}", "--known-hosts", "{kh}", "--host", "web1", "--by", "alice",
               "--reason", "kernel"],
    "explain": [],
    "revert show": ["--host", "web1", "--snapshot", "autohotfix-20261127-1200-abcdef01"],
    "revert apply": ["--host", "web1", "--snapshot", "autohotfix-20261127-1200-abcdef01",
                     "--secrets-dir", "{k}", "--known-hosts", "{kh}", "--keys-dir", "{k}",
                     "--confirm", "autohotfix-20261127-1200-abcdef01", "--by", "alice",
                     "--reason", "bad"],
    "import": ["--keys-dir", "{k}", "--known-hosts", "{kh}", "--tz", "UTC", "--user", "root",
               "--by", "alice", "--password-stdin", "--host-key",
               "192.0.2.10=SHA256:" + "A" * 43, "192.0.2.10"],
    "proposals approve": ["--base-version", "1", "--by", "alice", "1"],
    "proposals add": ["--by", "alice", "--path", "hosts[web1].approved", "--value", "true"],
    "inventory": ["--keys-dir", "{k}", "--known-hosts", "{kh}"],
    "observe sample": ["--keys-dir", "{k}", "--known-hosts", "{kh}"],
    "observe start": ["--host", "web1", "--by", "alice"],
    "observe status": [],
    "observe propose": [],
    "notify send": [],
    "notify test": ["--channel", "ops-ntfy"],
    "notify status": [],
}  # fmt: skip


def _snap(d):
    """Every file under d (state DB and config dir) by content and mtime. SQLite's -wal/-shm
    side files are left out: reading the state id may let SQLite drop the empty ones; that
    no write happened is proved by the DB file itself and an absent or empty -wal."""
    return {
        str(p.relative_to(d)): (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns)
        for p in sorted(d.rglob("*"))
        if p.is_file() and not p.name.endswith(("-wal", "-shm"))
    }


@pytest.mark.parametrize("cmd", sorted(CMDS))
def test_a_swapped_pair_is_refused_before_any_write(cmd, tmp_path, monkeypatch, capsys):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    s1, c1 = tmp_path / "a" / "state.db", tmp_path / "a" / "cfg"
    s2, c2 = tmp_path / "b" / "state.db", tmp_path / "b" / "cfg"
    init_state(s1, "op", c1)
    init_state(s2, "op", c2)
    keys = tmp_path / "keys"
    keys.mkdir(mode=0o700)
    fill = {"{k}": str(keys), "{kh}": str(tmp_path / "kh")}
    extra = [fill.get(x, x) for x in CMDS[cmd]]
    monkeypatch.setattr(sys, "stdin", io.StringIO("not-a-real-password\n"))
    before = (_snap(tmp_path / "a"), _snap(c2), _snap(tmp_path / "b"))
    rc = cli.main([*cmd.split(), "--state", str(s1), "--config-dir", str(c2), *extra])
    out, err = capsys.readouterr()
    assert rc == 2, (rc, out, err)
    assert "paired with another" in out + err, (out, err)
    assert (_snap(tmp_path / "a"), _snap(c2), _snap(tmp_path / "b")) == before
    for wal in (s1.with_name("state.db-wal"), s2.with_name("state.db-wal")):
        assert not wal.exists() or wal.stat().st_size == 0, wal
    assert sorted(p.name for p in keys.iterdir()) == []


def test_positive_control_a_write_is_seen(tmp_path, capsys):
    """The check above is not vacuous: one ledger write changes the snapshot."""
    s, c = tmp_path / "state.db", tmp_path / "cfg"
    init_state(s, "op", c)
    before = _snap(tmp_path)
    assert cli.main(["kill", "set", "--state", str(s), "--by", "alice", "--reason", "x"]) == 0
    capsys.readouterr()
    wal = s.with_name("state.db-wal")
    assert _snap(tmp_path) != before or (wal.exists() and wal.stat().st_size > 0)
