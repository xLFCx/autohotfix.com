# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The board's atomic proxmox token-file writer (decision 0074 r5, r12)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from autohotfix._secret import SecretProblem
from autohotfix.board import _hv_secret
from autohotfix.board._hv_secret import (
    SecretsDirProblem,
    check_secrets_dir,
    remove_token,
    write_token,
)
from autohotfix.config.model import HypervisorConn
from autohotfix.hypervisor.secret import read_secret


@pytest.fixture
def sdir(tmp_path):
    d = tmp_path / "secrets"
    d.mkdir(mode=0o700)
    os.chmod(d, 0o700)
    return d


def test_write_token_0600_exact_bytes_no_newline(sdir):
    p = write_token(sdir, "lab", bytearray(b"abc-123-secret"))
    assert p == sdir / "proxmox-lab.token"
    assert p.read_bytes() == b"abc-123-secret"
    assert (p.stat().st_mode & 0o777) == 0o600
    assert sorted(x.name for x in sdir.iterdir()) == ["proxmox-lab.token"]


def test_write_token_readable_by_read_secret(sdir):
    write_token(sdir, "lab", bytearray(b"s3cr3t-value"))
    conn = HypervisorConn(
        "lab", "proxmox", "https://192.0.2.5:8006", "a@pve!t", None, None, None, b"\0" * 32
    )
    assert read_secret(sdir, conn) == "s3cr3t-value"


def test_leftover_token_file_is_replaced(sdir):
    old = sdir / "proxmox-lab.token"
    old.write_bytes(b"old")
    os.chmod(old, 0o644)
    write_token(sdir, "lab", bytearray(b"new"))
    assert old.read_bytes() == b"new"
    assert (old.stat().st_mode & 0o777) == 0o600


def test_symlink_at_token_path_refused_nothing_written(sdir, tmp_path):
    target = tmp_path / "victim"
    target.write_bytes(b"keep")
    (sdir / "proxmox-lab.token").symlink_to(target)
    with pytest.raises(SecretsDirProblem, match="token file path is not a regular file"):
        write_token(sdir, "lab", bytearray(b"secret"))
    assert target.read_bytes() == b"keep"
    assert [x.name for x in sdir.iterdir()] == ["proxmox-lab.token"]
    assert (sdir / "proxmox-lab.token").is_symlink()


def test_bad_conn_id_refused(sdir):
    with pytest.raises(SecretProblem):
        write_token(sdir, "../evil", bytearray(b"secret"))
    assert list(sdir.iterdir()) == []


def test_check_secrets_dir_rejects_0755_symlink_and_file(tmp_path, sdir):
    check_secrets_dir(sdir)  # good
    bad = tmp_path / "d755"
    bad.mkdir()
    os.chmod(bad, 0o755)
    link = tmp_path / "link"
    link.symlink_to(sdir)
    f = tmp_path / "file"
    f.write_text("x")
    os.chmod(f, 0o700)
    for p in (bad, link, f, tmp_path / "missing"):
        with pytest.raises(SecretsDirProblem) as ei:
            check_secrets_dir(p)
        assert str(ei.value) == "secrets dir is not this user's 0700 directory"


@pytest.mark.parametrize("failing", ["replace", "fsync"])
def test_write_token_failure_leaves_no_temp(sdir, monkeypatch, failing):
    def boom(*a, **k):
        raise OSError("boom")

    monkeypatch.setattr(os, failing, boom)
    with pytest.raises(OSError):
        write_token(sdir, "lab", bytearray(b"secret"))
    monkeypatch.undo()
    assert list(Path(sdir).iterdir()) == []


def test_failed_dir_sync_is_ignored(sdir, monkeypatch):
    real = os.open

    def opener(path, flags, *a, **k):
        if flags & os.O_DIRECTORY:
            raise OSError("no dir open")
        return real(path, flags, *a, **k)

    monkeypatch.setattr(_hv_secret.os, "open", opener)
    p = write_token(sdir, "lab", bytearray(b"secret"))
    assert p.read_bytes() == b"secret"


def test_remove_token(sdir):
    p = write_token(sdir, "lab", bytearray(b"secret"))
    remove_token(p)
    assert not p.exists()
    remove_token(p)  # already gone: fine
