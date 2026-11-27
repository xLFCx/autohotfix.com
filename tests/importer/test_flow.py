# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""generate, install, verify, remember, in that order, with the undo on failure (decision
0053 r5, r6, r7a). The session is the real install script under the local sh (test_install's
ShRunner); ssh-keygen and the verify ssh are a FakeLocalRunner."""

from __future__ import annotations

import base64
import stat
import struct

import pytest

from autohotfix.importer import ImportRefused, flow
from autohotfix.importer.facts import ImportFacts
from autohotfix.localrun import FakeLocalRunner, LocalCall
from autohotfix.target.runner import Result
from tests.importer.test_install import OTHER, USER, ShRunner
from tests.importer.test_keygen import B64, HID, fake_keygen

ADDR = "192.0.2.5"
FROM = "198.51.100.7"
UID = 1000
LINE = f'from="{FROM}",restrict ssh-ed25519 {B64} autohotfix-{HID}'
HB = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + b"H" * 32
PINNED = f"{ADDR} ssh-ed25519 {base64.b64encode(HB).decode()}"
DENIED = f"{USER}@{ADDR}: Permission denied (publickey).\r\n".encode()


class Session(ShRunner):
    addr = ADDR
    user = USER


class Env:
    def __init__(self, tmp):
        self.tmp = tmp
        self.s = Session(tmp)
        (self.s.home / ".ssh").mkdir(mode=0o700)
        self.s.ak.write_text(OTHER + "\n")
        self.keys = tmp / "keys"
        self.keys.mkdir(mode=0o700)
        self.kh_tmp = tmp / "kh.tmp"
        self.kh_tmp.write_text(PINNED + "\n")
        self.kh = tmp / "known_hosts"
        self.facts = ImportFacts(UID, "debian-13", FROM, frozenset({"02:00:00:00:00:01"}))

    def run(self, verify):
        self.lr = FakeLocalRunner([fake_keygen(), verify])
        return flow.install_key(self.lr, self.s, self.keys, HID, self.facts, self.kh_tmp, self.kh)


def _answer(rc: int, out: bytes = b"", err: bytes = b""):
    def run(call: LocalCall) -> Result:
        assert call.argv[0] == "ssh"
        return Result(rc, out, err)

    return run


def test_success_installs_verifies_and_remembers(tmp_path):
    """decision 0053 r5-r7a: the line is installed, the new key alone logs in, the pinned
    host key lands in the run's known_hosts, and the key pair stays."""
    e = Env(tmp_path)
    pub = e.run(_answer(0, f"{UID}\n".encode()))
    assert e.s.ak.read_text() == f"{OTHER}\n{LINE}\n"
    assert e.kh.read_text() == PINNED + "\n" and stat.S_IMODE(e.kh.stat().st_mode) == 0o600
    assert (e.keys / f"host-{HID}.key").exists() and pub.line.endswith(f"autohotfix-{HID}")
    ssh = e.lr.calls[1]
    a = ssh.argv
    key = str(e.keys / f"host-{HID}.key")
    assert a[a.index("-i") + 1] == key
    for opt in ("IdentitiesOnly=yes", "PasswordAuthentication=no", "BatchMode=yes",
                f"UserKnownHostsFile={e.kh_tmp}", "StrictHostKeyChecking=yes"):  # fmt: skip
        assert a[a.index(opt) - 1] == "-o"
    assert a[-2:-1] == [ADDR] and a[-1].endswith("id -u") and a[a.index("-l") + 1] == USER
    assert "PreferredAuthentications=password" not in a
    assert set(ssh.env) == {"PATH"} and ssh.pass_fds == ()


@pytest.mark.parametrize(
    ("answer", "text"),
    [
        (_answer(255, b"", DENIED), "did not accept the new key"),
        (_answer(0, b"0\n"), "uid 0, not 1000"),
        (_answer(1, b""), "did not answer"),
    ],
)
def test_verify_failure_removes_line_and_local_key(tmp_path, answer, text):
    """decision 0053 r6: a verify failure removes exactly the installed line, deletes the
    local key pair, and the import fails; known_hosts is not touched."""
    e = Env(tmp_path)
    with pytest.raises(ImportRefused) as ex:
        e.run(answer)
    r = ex.value
    assert r.step == "verify" and r.after_write and not r.did_not_run
    assert text in r.why and "the installed line was removed" in r.why
    assert e.s.ak.read_text() == OTHER + "\n"
    assert list(e.keys.iterdir()) == []
    assert not e.kh.exists()


def test_failed_undo_names_the_key_by_fingerprint(tmp_path):
    """decision 0053 r6: when the remove fails, the text says so and names the line by its
    key fingerprint, never the full line."""
    e = Env(tmp_path)
    real_run = e.s.run

    def run(argv, **kw):
        if argv[2] == flow.install.REMOVE_SCRIPT:
            return Result(4, b"", b"autohotfix-failed: mv\n")
        return real_run(argv, **kw)

    e.s.run = run
    with pytest.raises(ImportRefused) as ex:
        e.run(_answer(255, b"", DENIED))
    why = ex.value.why
    assert ex.value.after_write and "undo FAILED" in why
    assert e.lr.calls and fake_fp(e) in why and B64 not in why
    assert list(e.keys.iterdir()) == []


def fake_fp(e: Env) -> str:
    from autohotfix.discover.scan import fingerprint

    return fingerprint(base64.b64decode(B64))


def test_known_hosts_conflict_refuses_before_any_write(tmp_path):
    """decision 0053 r7a: a different key for the address is refused before the key is
    generated, so nothing is installed."""
    e = Env(tmp_path)
    other = base64.b64encode(HB[:-1] + b"Z").decode()
    e.kh.write_text(f"{ADDR} ssh-ed25519 {other}\n")
    lr = FakeLocalRunner([])
    with pytest.raises(ImportRefused) as ex:
        flow.install_key(lr, e.s, e.keys, HID, e.facts, e.kh_tmp, e.kh)
    assert ex.value.step == "known_hosts" and not ex.value.after_write
    assert lr.calls == [] and e.s.calls == [] and e.s.ak.read_text() == OTHER + "\n"


def test_install_refusal_deletes_the_local_key(tmp_path):
    e = Env(tmp_path)
    e.s.ak.unlink()
    e.s.ak.symlink_to(tmp_path / "elsewhere")
    lr = FakeLocalRunner([fake_keygen()])
    with pytest.raises(ImportRefused) as ex:
        flow.install_key(lr, e.s, e.keys, HID, e.facts, e.kh_tmp, e.kh)
    assert ex.value.step == "install" and not ex.value.after_write
    assert list(e.keys.iterdir()) == [] and len(e.s.calls) == 1  # no remove: nothing changed


def test_install_that_may_have_written_runs_the_undo(tmp_path):
    e = Env(tmp_path)
    real_run = e.s.run

    def run(argv, **kw):
        r = real_run(argv, **kw)
        if argv[2] == flow.install.ADD_SCRIPT:
            return Result(-1, r.stdout, b"timeout", True)  # it ran, but we cannot tell
        return r

    e.s.run = run
    lr = FakeLocalRunner([fake_keygen()])
    with pytest.raises(ImportRefused) as ex:
        flow.install_key(lr, e.s, e.keys, HID, e.facts, e.kh_tmp, e.kh)
    assert ex.value.step == "install" and ex.value.after_write
    assert e.s.ak.read_text() == OTHER + "\n" and list(e.keys.iterdir()) == []


def test_undo_of_a_line_never_written_says_it_was_absent(tmp_path):
    """The undo reports truthfully: an uncertain install that wrote nothing is "not found",
    never "removed"."""
    e = Env(tmp_path)
    real_run = e.s.run

    def run(argv, **kw):
        if argv[2] == flow.install.ADD_SCRIPT:
            return Result(-1, b"", b"timeout", True)  # the script never ran
        return real_run(argv, **kw)

    e.s.run = run
    with pytest.raises(ImportRefused) as ex:
        flow.install_key(FakeLocalRunner([fake_keygen()]), e.s, e.keys, HID, e.facts,
                         e.kh_tmp, e.kh)  # fmt: skip
    why = ex.value.why
    assert ex.value.after_write and "was removed" not in why
    assert "the installed line was not found in authorized_keys" in why


def test_unreadable_new_key_is_named_and_nothing_is_sent(tmp_path):
    lr = FakeLocalRunner([])
    kh_tmp = tmp_path / "kh.tmp"
    kh_tmp.write_text(PINNED + "\n")
    with pytest.raises(ImportRefused) as ex:
        flow.install.verify(lr, ADDR, USER, tmp_path / "missing.key", kh_tmp, UID)
    assert ex.value.step == "verify" and lr.calls == []
    assert ex.value.why == "the new key file is not a readable regular file; nothing was sent"


@pytest.mark.parametrize("pinned", [PINNED + " a-comment", "garbage", PINNED + "\n" + PINNED])
def test_bad_pinned_line_is_did_not_run_before_any_write(tmp_path, pinned):
    e = Env(tmp_path)
    e.kh_tmp.write_text(pinned + "\n")
    lr = FakeLocalRunner([])
    with pytest.raises(ImportRefused) as ex:
        flow.install_key(lr, e.s, e.keys, HID, e.facts, e.kh_tmp, e.kh)
    assert ex.value.step == "known_hosts" and ex.value.did_not_run
    assert not ex.value.after_write and lr.calls == [] and e.s.calls == []


def test_partial_append_undo_failure_is_not_reported_as_not_found(tmp_path):
    e = Env(tmp_path)
    for name, body in {
        "tee": 'printf \'from="198.51\' >> "$3"\nexit 1',
        "truncate": "exit 1",
    }.items():
        p = e.s.bin / name
        p.write_text(f"#!/bin/sh\n{body}\n")
        p.chmod(0o755)
    with pytest.raises(ImportRefused) as ex:
        flow.install_key(FakeLocalRunner([fake_keygen()]), e.s, e.keys, HID, e.facts,
                         e.kh_tmp, e.kh)  # fmt: skip
    why = ex.value.why
    assert ex.value.after_write and "a partial autohotfix line may remain" in why
    assert "not found" not in why and "the local key was deleted" in why
