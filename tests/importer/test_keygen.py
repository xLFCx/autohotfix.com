# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The appliance's per-host key (decision 0053 r5; decision 0044: 0600, never shown)."""

from __future__ import annotations

import base64
import os
import shutil
import stat
import struct
import subprocess

import pytest

from autohotfix.discover.scan import fingerprint
from autohotfix.importer import ImportRefused, keys
from autohotfix.localrun import FakeLocalRunner, LocalCall, SubprocessRunner
from autohotfix.target.runner import Result

HID = "h_1a2b3c4d"
BLOB = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + b"K" * 32
B64 = base64.b64encode(BLOB).decode()
PRIVATE = "SENTINEL-PRIVATE-KEY-BYTES\n"  # stands in for the private key file


def argv(path) -> list[str]:
    return ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"autohotfix-{HID}", "-f",
            str(path)]  # fmt: skip


def fake_keygen(mode: int = 0o600, pub: str | None = None):
    def run(call: LocalCall) -> Result:
        f = call.argv[call.argv.index("-f") + 1]
        with open(f, "w") as fh:
            fh.write(PRIVATE)
        os.chmod(f, mode)
        with open(f + ".pub", "w") as fh:
            fh.write(pub if pub is not None else f"ssh-ed25519 {B64} autohotfix-{HID}\n")
        return Result(0, b"", b"")

    return run


def test_generate_runs_the_decision_argv_and_reads_the_pub(tmp_path):
    """decision 0053 r5: ssh-keygen -q -t ed25519 -N '' -C autohotfix-<id> -f <dir>/host-<id>.key"""
    lr = FakeLocalRunner([fake_keygen()])
    pub = keys.generate(lr, tmp_path, HID)
    assert lr.calls[0].argv == argv(tmp_path / f"host-{HID}.key")
    assert pub == keys.PubKey(f"ssh-ed25519 {B64} autohotfix-{HID}", fingerprint(BLOB))
    assert PRIVATE not in repr(pub)


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o400])
def test_generate_refuses_a_key_that_is_not_0600(tmp_path, mode):
    lr = FakeLocalRunner([fake_keygen(mode)])
    with pytest.raises(ImportRefused) as e:
        keys.generate(lr, tmp_path, HID)
    assert e.value.step == "key" and f"{mode:04o}" in e.value.why
    assert list(tmp_path.iterdir()) == []  # the pair is deleted


@pytest.mark.parametrize(
    "pub",
    [
        f"ssh-rsa {B64} autohotfix-{HID}\n",
        f"ssh-ed25519 {B64} autohotfix-h_00000000\n",
        "ssh-ed25519 !!! x\n",
        f"ssh-ed25519 {base64.b64encode(BLOB[:-1]).decode()} autohotfix-{HID}\n",
    ],
)
def test_generate_refuses_an_unexpected_pub(tmp_path, pub):
    with pytest.raises(ImportRefused):
        keys.generate(FakeLocalRunner([fake_keygen(pub=pub)]), tmp_path, HID)
    assert list(tmp_path.iterdir()) == []


FAILS = [
    (Result(127, b"", b""), "not installed"),
    (Result(1, b"", b"x"), "rc 1"),
    (Result(124, b"", b"", True), "timed out"),
]


@pytest.mark.parametrize(("res", "text"), FAILS)
def test_keygen_failure_is_did_not_run(tmp_path, res, text):
    with pytest.raises(ImportRefused) as e:
        keys.generate(FakeLocalRunner([(argv(tmp_path / f"host-{HID}.key"), res)]), tmp_path, HID)
    assert e.value.step == "key" and e.value.did_not_run and text in e.value.why


@pytest.mark.parametrize("name", [f"host-{HID}.key", f"host-{HID}.key.pub"])
def test_existing_key_file_is_never_overwritten(tmp_path, name):
    (tmp_path / name).write_text("old")
    lr = FakeLocalRunner([])
    with pytest.raises(ImportRefused) as e:
        keys.generate(lr, tmp_path, HID)
    assert "already exists" in e.value.why and lr.calls == []
    assert (tmp_path / name).read_text() == "old"


@pytest.mark.parametrize("bad", ["web1", "h_1A2B3C4D", "h_123", "h_1a2b3c4d\n"])
def test_bad_import_id_refused_before_any_call(tmp_path, bad):
    with pytest.raises(ValueError):
        keys.generate(FakeLocalRunner([]), tmp_path, bad)


def test_delete_removes_the_pair_and_tolerates_absence(tmp_path):
    keys.generate(FakeLocalRunner([fake_keygen()]), tmp_path, HID)
    keys.delete(tmp_path, HID)
    keys.delete(tmp_path, HID)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="no ssh-keygen")
def test_generate_with_the_real_ssh_keygen(tmp_path):
    """The real tool: a 0600 private key whose fingerprint matches ssh-keygen -l."""
    pub = keys.generate(SubprocessRunner(), tmp_path, HID)
    priv = tmp_path / f"host-{HID}.key"
    assert stat.S_IMODE(priv.stat().st_mode) == 0o600
    out = subprocess.run(
        ["ssh-keygen", "-l", "-f", str(priv) + ".pub"], capture_output=True, check=True
    )
    assert pub.sha256 in out.stdout.decode()
    assert pub.line.startswith("ssh-ed25519 ") and pub.line.endswith(f" autohotfix-{HID}")
