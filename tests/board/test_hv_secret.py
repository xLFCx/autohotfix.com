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


# --- leftover temp files from a killed board (decision 0074 r5) ------------------------------


def test_temp_name_of_write_token_matches_the_sweep(sdir, monkeypatch):
    """The sweep's pattern matches the temp name write_token really uses."""
    names = []
    real = os.replace

    def spy(src, dst):
        names.append(Path(src).name)
        return real(src, dst)

    monkeypatch.setattr(_hv_secret.os, "replace", spy)
    write_token(sdir, "Lab-1.x_y", bytearray(b"abc"))
    (name,) = names
    assert _hv_secret.TOKEN_TMP_RE.fullmatch(name), name


def test_remove_token_leftovers_removes_only_ours(sdir, tmp_path):
    hexpart = "0123456789abcdef"
    left = sdir / f".proxmox-lab.token.{hexpart}.tmp"
    left.write_bytes(b"SECRET-SENTINEL")
    left2 = sdir / f".proxmox-a.b_c-d.token.{'f' * 16}.tmp"
    left2.write_bytes(b"x")
    real = sdir / "proxmox-lab.token"
    real.write_bytes(b"live")
    keep = [
        real,
        sdir / f".proxmox-lab.token.{hexpart.upper()}.tmp",  # not lowercase hex
        sdir / f".proxmox-lab.token.{hexpart}.tmp.x",
        sdir / f".vmware-lab.password.{hexpart}.tmp",
        sdir / ".board-password.tmp",
    ]
    for k in keep[1:]:
        k.write_bytes(b"x")
    target = tmp_path / "elsewhere"
    target.write_bytes(b"keep me")
    link = sdir / f".proxmox-link.token.{hexpart}.tmp"
    link.symlink_to(target)
    adir = sdir / f".proxmox-dir.token.{hexpart}.tmp"
    adir.mkdir()
    assert _hv_secret.remove_token_leftovers(sdir) == 2
    assert not left.exists() and not left2.exists()
    assert all(k.exists() for k in keep)
    assert link.is_symlink() and target.read_bytes() == b"keep me"
    assert adir.is_dir()


@pytest.mark.skipif(os.geteuid() != 0, reason="needs root to chown to another user")
def test_remove_token_leftovers_keeps_another_users_file(sdir):
    other = sdir / f".proxmox-lab.token.{'a' * 16}.tmp"
    other.write_bytes(b"x")
    os.chown(other, 65534, -1)
    assert _hv_secret.remove_token_leftovers(sdir) == 0
    assert other.exists()


def test_remove_token_leftovers_missing_or_unreadable_dir_is_zero(tmp_path):
    assert _hv_secret.remove_token_leftovers(tmp_path / "nope") == 0
    f = tmp_path / "a-file"
    f.write_bytes(b"x")
    assert _hv_secret.remove_token_leftovers(f) == 0


def test_notify_secret_is_written_like_a_token_and_its_leftover_removed(sdir):
    """Launch review B8 (0062 r5 as amended 2026-12-05): `notify-<name>.secret`, 0600, the
    exact bytes, readable under the secret-file rules; a killed write's temp file is removed."""
    path = _hv_secret.write_notify_secret(sdir, "ops", bytearray(b"dummy-notify-secret"))
    assert path == sdir / "notify-ops.secret"
    assert oct(os.lstat(path).st_mode & 0o777) == "0o600"
    from autohotfix._secret import read_secret_file

    assert read_secret_file(path) == "dummy-notify-secret"
    stray = sdir / ".notify-ops.secret.0123456789abcdef.tmp"
    stray.write_bytes(b"x")
    assert _hv_secret.remove_token_leftovers(sdir) == 1 and not stray.exists()
