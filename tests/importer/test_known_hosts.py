# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The pinned host key is remembered in the run's known_hosts (decision 0053 r7a)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import stat
import struct

import pytest

from autohotfix.importer import ImportRefused, install
from autohotfix.importer import known_hosts as kh

ADDR = "192.0.2.5"


def _b64(kind: bytes, tail: bytes) -> str:
    blob = struct.pack(">I", len(kind)) + kind + struct.pack(">I", len(tail)) + tail
    return base64.b64encode(blob).decode()


A = f"{ADDR} ssh-ed25519 {_b64(b'ssh-ed25519', b'A' * 32)}"
B = f"{ADDR} ssh-ed25519 {_b64(b'ssh-ed25519', b'B' * 32)}"
OTHER = f"198.51.100.9 ssh-ed25519 {_b64(b'ssh-ed25519', b'C' * 32)}"


def test_remember_host_key_is_install_entry_point():
    assert install.remember_host_key is kh.remember


def test_known_hosts_created_0600(tmp_path):
    """decision 0053 r7a: the file is created 0600 holding the one line."""
    p = tmp_path / "known_hosts"
    install.remember_host_key(p, ADDR, A)
    assert p.read_text() == A + "\n" and stat.S_IMODE(p.stat().st_mode) == 0o600


def test_known_hosts_appended_once(tmp_path):
    """decision 0053 r7a: appended only if that exact line is absent; others kept."""
    p = tmp_path / "known_hosts"
    p.write_text(OTHER)  # no trailing newline: one is added before ours
    install.remember_host_key(p, ADDR, A)
    install.remember_host_key(p, ADDR, A)
    assert p.read_text() == f"{OTHER}\n{A}\n"


def test_known_hosts_with_same_key_under_a_list_is_present(tmp_path):
    p = tmp_path / "known_hosts"
    body = A.replace(ADDR, f"web1.example,{ADDR}") + " a comment\n"
    p.write_text(body)
    install.remember_host_key(p, ADDR, A)
    assert p.read_text() == body


@pytest.mark.parametrize(
    "existing",
    [
        B,  # same type, other key
        f"{ADDR} ecdsa-sha2-nistp256 {_b64(b'ecdsa-sha2-nistp256', b'E' * 40)}",
        B.replace(ADDR, f"web1.example,{ADDR}"),
        B.replace(ADDR, f"[{ADDR}]:22"),
        "@revoked " + A,
    ],
)
def test_known_hosts_conflicting_key_refused(tmp_path, existing):
    """decision 0053 r7a: any other line for that address with a different key refuses."""
    p = tmp_path / "known_hosts"
    p.write_text(existing + "\n")
    with pytest.raises(ImportRefused) as e:
        install.remember_host_key(p, ADDR, A)
    assert e.value.step == "known_hosts"
    assert e.value.why == (
        f"known_hosts already has a different key for {ADDR}; forget the old key first "
        "(the board's Setup page: Forget host key)"
    )  # launch review r6: never "edit the file by hand" on an appliance with no shell
    assert p.read_text() == existing + "\n"


def test_known_hosts_hashed_conflict_refused(tmp_path):
    salt = b"s" * 20
    mac = hmac.new(salt, ADDR.encode(), hashlib.sha1).digest()
    name = f"|1|{base64.b64encode(salt).decode()}|{base64.b64encode(mac).decode()}"
    p = tmp_path / "known_hosts"
    p.write_text(B.replace(ADDR, name) + "\n")
    with pytest.raises(ImportRefused):
        kh.check(p, ADDR, A)


def test_other_hosts_lines_do_not_conflict(tmp_path):
    p = tmp_path / "known_hosts"
    p.write_text(OTHER + "\n# a comment\n\n")
    kh.check(p, ADDR, A)
    install.remember_host_key(p, ADDR, A)
    assert p.read_text().endswith(A + "\n")


def test_check_of_a_missing_file_passes_and_creates_nothing(tmp_path):
    kh.check(tmp_path / "kh", ADDR, A)
    assert not (tmp_path / "kh").exists()


def test_symlinked_known_hosts_refused(tmp_path):
    real = tmp_path / "real"
    real.write_text("")
    (tmp_path / "kh").symlink_to(real)
    with pytest.raises(ImportRefused) as e:
        install.remember_host_key(tmp_path / "kh", ADDR, A)
    assert e.value.step == "known_hosts" and real.read_text() == ""


@pytest.mark.parametrize("bad", [B.replace(ADDR, "192.0.2.6"), f"{ADDR} ssh-ed25519", "x y !!"])
def test_bad_key_line_refused(tmp_path, bad):
    with pytest.raises(ValueError):
        install.remember_host_key(tmp_path / "kh", ADDR, bad)
    assert not (tmp_path / "kh").exists()


def test_read_error_in_check_is_did_not_run(tmp_path, monkeypatch):
    p = tmp_path / "known_hosts"
    p.write_text(OTHER + "\n")

    def boom(fd):
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(kh, "_read", boom)
    with pytest.raises(ImportRefused) as e:
        kh.check(p, ADDR, A)
    assert e.value.step == "known_hosts" and e.value.did_not_run
    assert e.value.why == f"cannot read {p}"


ECDSA = f"{ADDR} ecdsa-sha2-nistp256 {_b64(b'ecdsa-sha2-nistp256', b'E' * 40)}"


def _hashed_name(addr: str) -> str:
    salt = b"s" * 20
    mac = hmac.new(salt, addr.encode(), hashlib.sha1).digest()
    return f"|1|{base64.b64encode(salt).decode()}|{base64.b64encode(mac).decode()}"


def test_forget_removes_every_key_type_of_that_address_only(tmp_path):
    """launch review r6: Forget host key removes that address's lines, all key types (plain,
    [addr]:22, hashed), and keeps every other line byte for byte, 0600."""
    p = tmp_path / "known_hosts"
    p.write_text(
        f"# a comment\n{OTHER}\n{A}\n{ECDSA}\n{B.replace(ADDR, f'[{ADDR}]:22')}\n"
        f"{B.replace(ADDR, _hashed_name(ADDR))}\n"
        f"{B.replace(ADDR, '192.0.2.50')}\n"
    )
    p.chmod(0o640)
    assert kh.forget(p, ADDR) == 4
    assert p.read_text() == f"# a comment\n{OTHER}\n{B.replace(ADDR, '192.0.2.50')}\n"
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert kh.pinned(p, ADDR) == []
    assert kh.forget(p, ADDR) == 0  # nothing left: nothing changed


@pytest.mark.parametrize(
    "line", [A.replace(ADDR, f"web1.example,{ADDR}"), A.replace(ADDR, "192.0.2.*"), "@revoked " + A]
)
def test_forget_refuses_a_line_that_also_names_other_hosts(tmp_path, line):
    p = tmp_path / "known_hosts"
    p.write_text(f"{OTHER}\n{line}\n")
    with pytest.raises(ImportRefused) as e:
        kh.forget(p, ADDR)
    assert "nothing was removed" in e.value.why
    assert p.read_text() == f"{OTHER}\n{line}\n"


def test_forget_of_a_missing_file_is_zero(tmp_path):
    assert kh.forget(tmp_path / "kh", ADDR) == 0
    assert not (tmp_path / "kh").exists()


def test_forget_refuses_a_symlink(tmp_path):
    real = tmp_path / "real"
    real.write_text(A + "\n")
    (tmp_path / "kh").symlink_to(real)
    with pytest.raises(ImportRefused):
        kh.forget(tmp_path / "kh", ADDR)
    assert real.read_text() == A + "\n"


def test_after_forget_a_new_key_is_remembered(tmp_path):
    """r6: a rebuilt host's new key is refused until the old one is forgotten, then pinned."""
    p = tmp_path / "known_hosts"
    install.remember_host_key(p, ADDR, A)
    with pytest.raises(ImportRefused):
        install.remember_host_key(p, ADDR, B)
    kh.forget(p, ADDR)
    install.remember_host_key(p, ADDR, B)
    assert kh.pinned(p, ADDR) == [B]


def test_pinned_lists_the_addresses_keys(tmp_path):
    p = tmp_path / "known_hosts"
    p.write_text(f"{OTHER}\n{A}\n{ECDSA}\n{A}\n")
    assert kh.pinned(p, ADDR) == [A, ECDSA]
    assert kh.pinned(tmp_path / "none", ADDR) == []


def test_forget_fsyncs_the_directory_after_the_rename(tmp_path, monkeypatch):
    """M3: the rename is only durable once the directory is synced."""
    import os

    p = tmp_path / "known_hosts"
    p.write_text(f"{A}\n{OTHER}\n")
    synced: list[tuple[bool, int]] = []
    real = os.fsync

    def fsync(fd):
        st = os.fstat(fd)
        synced.append((stat.S_ISDIR(st.st_mode), st.st_ino))
        real(fd)

    monkeypatch.setattr(os, "fsync", fsync)
    assert kh.forget(p, ADDR) == 1
    assert (True, tmp_path.stat().st_ino) in synced
    assert synced.index((True, tmp_path.stat().st_ino)) > 0  # after the file's own fsync
