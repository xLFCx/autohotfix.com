# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Secret files for hypervisor connections: 0600, regular, ours (decisions 0044, 0050)."""

import os
from pathlib import Path

import pytest

from autohotfix.config.model import HypervisorConn
from autohotfix.hypervisor.secret import SecretProblem, read_secret

SECRET = "s3cr3t-VALUE-0123"


def _conn(kind, cid="c1"):
    return HypervisorConn(cid, kind, None, None, None, None, None, None)


NAMES = {"proxmox": "proxmox-c1.token", "vmware": "vmware-c1.password", "hyperv": "hyperv-c1.key"}


def _put(d: Path, kind, text=SECRET + "\n", mode=0o600):
    p = d / NAMES[kind]
    p.write_text(text)
    p.chmod(mode)
    return p


@pytest.mark.parametrize("kind", ["proxmox", "vmware", "hyperv"])
def test_secret_ok_per_kind(tmp_path, kind):
    """decision 0050: file name by kind; hyperv returns the key PATH."""
    p = _put(tmp_path, kind)
    got = read_secret(tmp_path, _conn(kind))
    assert got == (str(p) if kind == "hyperv" else SECRET)


def test_mode_0640_refused(tmp_path):
    _put(tmp_path, "proxmox", mode=0o640)
    with pytest.raises(SecretProblem, match="0640"):
        read_secret(tmp_path, _conn("proxmox"))


def test_missing_refused(tmp_path):
    with pytest.raises(SecretProblem, match="missing"):
        read_secret(tmp_path, _conn("vmware"))


def test_symlink_refused(tmp_path):
    real = tmp_path / "real"
    real.write_text(SECRET)
    real.chmod(0o600)
    (tmp_path / NAMES["proxmox"]).symlink_to(real)
    with pytest.raises(SecretProblem, match="not a regular file"):
        read_secret(tmp_path, _conn("proxmox"))


def test_other_owner_refused(tmp_path, monkeypatch):
    _put(tmp_path, "proxmox")
    monkeypatch.setattr(os, "getuid", lambda: os.stat(tmp_path).st_uid + 1)
    with pytest.raises(SecretProblem, match="owned by uid"):
        read_secret(tmp_path, _conn("proxmox"))


@pytest.mark.parametrize("text", ["", "\n", "  \n", "a\nb\n", "a\r\nb", "a\x00b"])
def test_empty_or_multiline_refused(tmp_path, text):
    _put(tmp_path, "vmware", text=text)
    with pytest.raises(SecretProblem):
        read_secret(tmp_path, _conn("vmware"))


def test_secret_never_in_error_text(tmp_path):
    for text, mode in ((SECRET + "\n" + SECRET, 0o600), (SECRET, 0o644)):
        _put(tmp_path, "vmware", text=text, mode=mode)
        with pytest.raises(SecretProblem) as ei:
            read_secret(tmp_path, _conn("vmware"))
        assert SECRET not in str(ei.value) and SECRET not in repr(ei.value)
        assert SECRET not in repr(ei.value.args)


def test_unsafe_conn_id_refused(tmp_path):
    with pytest.raises(SecretProblem):
        read_secret(tmp_path, _conn("proxmox", "../x"))
