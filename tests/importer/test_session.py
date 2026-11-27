# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The import's login session: pinned host key, credential handling (decision 0053 r1, r2;
decision 0044: the password never escapes)."""

from __future__ import annotations

import base64
import os
import shlex
import struct

import pytest

from autohotfix.discover.banner import parse
from autohotfix.discover.scan import HostKey, Probe, fingerprint
from autohotfix.importer import ImportRefused, LoginKey, Password, facts
from autohotfix.importer import session as sess
from autohotfix.localrun import FakeLocalRunner
from autohotfix.state import discovered
from autohotfix.state.store import Store
from autohotfix.target.runner import Result, TargetUnreachable

ADDR = "192.0.2.5"
KEYSCAN = ["ssh-keyscan", "-T", "5", "-t", "ed25519,ecdsa,rsa", "-p", "22", "--", ADDR]
SENTINEL = "pw-SENTINEL-7f3a"


def _blob(kind: bytes, tail: bytes) -> bytes:
    return struct.pack(">I", len(kind)) + kind + struct.pack(">I", len(tail)) + tail


ED_A, ED_B = _blob(b"ssh-ed25519", b"A" * 32), _blob(b"ssh-ed25519", b"B" * 32)
RSA = _blob(b"ssh-rsa", b"R" * 64)
FP_A, FP_B, FP_RSA = fingerprint(ED_A), fingerprint(ED_B), fingerprint(RSA)


def _line(blob: bytes) -> str:
    kind = blob[4 : 4 + struct.unpack(">I", blob[:4])[0]].decode()
    return f"{ADDR} {kind} {base64.b64encode(blob).decode()}"


def _scan(*blobs: bytes) -> tuple:
    out = "".join(_line(b) + "\n" for b in blobs).encode()
    return (KEYSCAN, Result(0, out, b""))


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "s.db")
    probe = Probe(True, True, parse(b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n"))
    keys = (HostKey("ssh-ed25519", FP_A), HostKey("ssh-rsa", FP_RSA))
    discovered.upsert(s, ADDR, probe, keys, None)
    return s


# --- host key (0053 r2) -----------------------------------------------------------------


def test_host_key_changed_since_scan_sends_no_credential(store, tmp_path):
    """decision 0053 r2: the recorded key is no longer served: refused, no ssh at all."""
    kh = tmp_path / "kh"
    lr = FakeLocalRunner([_scan(ED_B, RSA)])
    with pytest.raises(ImportRefused) as e:
        sess.pin_host_key(lr, store, ADDR, FP_A, kh)
    assert e.value.step == "host_key" and "changed" in e.value.why
    assert [c.argv for c in lr.calls] == [KEYSCAN]
    assert not kh.exists()


def test_host_key_not_in_scan_refused(store, tmp_path):
    """decision 0053 r2: a key discovery never recorded is refused before any re-scan."""
    lr = FakeLocalRunner([])
    with pytest.raises(ImportRefused) as e:
        sess.pin_host_key(lr, store, ADDR, FP_B, tmp_path / "kh")
    assert e.value.step == "host_key" and "not a key discovery recorded" in e.value.why
    with pytest.raises(ImportRefused) as e:
        sess.pin_host_key(lr, store, "192.0.2.6", FP_A, tmp_path / "kh")
    assert e.value.step == "host_key" and "not discovered" in e.value.why
    assert lr.calls == []


@pytest.mark.parametrize("bad", ["SHA256:short", "MD5:" + "a" * 43, FP_A + "\n", "-oX=" + FP_A])
def test_host_key_shape_refused(store, tmp_path, bad):
    lr = FakeLocalRunner([])
    with pytest.raises(ImportRefused) as e:
        sess.pin_host_key(lr, store, ADDR, bad, tmp_path / "kh")
    assert e.value.step == "host_key" and lr.calls == []


def test_host_key_rescan_that_did_not_run_is_refused(store, tmp_path):
    lr = FakeLocalRunner([(KEYSCAN, Result(124, b"", b"", timed_out=True))])
    with pytest.raises(ImportRefused) as e:
        sess.pin_host_key(lr, store, ADDR, FP_A, tmp_path / "kh")
    assert e.value.step == "host_key" and "did not run" in e.value.why


@pytest.mark.parametrize("kind", ["regular", "symlink"])
def test_pin_refuses_an_existing_path(store, tmp_path, kind):
    kh, target = tmp_path / "kh", tmp_path / "target"
    target.write_text("keep\n")
    if kind == "regular":
        kh.write_text("keep\n")
    else:
        kh.symlink_to(target)
    with pytest.raises(ImportRefused) as e:
        sess.pin_host_key(FakeLocalRunner([_scan(ED_A)]), store, ADDR, FP_A, kh)
    assert e.value.step == "host_key" and e.value.did_not_run
    assert target.read_text() == "keep\n"
    if kind == "regular":
        assert kh.read_text() == "keep\n"


def test_pin_writes_only_the_wanted_key_0600(store, tmp_path):
    kh = tmp_path / "kh"
    sess.pin_host_key(FakeLocalRunner([_scan(RSA, ED_A)]), store, ADDR, FP_A, kh)
    assert kh.read_text() == _line(ED_A) + "\n"
    assert kh.stat().st_mode & 0o777 == 0o600


# --- login session ----------------------------------------------------------------------


def _common(kh, user="deploy"):
    return [
        "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={kh}",
        "-o", "GlobalKnownHostsFile=/dev/null", "-o", "NumberOfPasswordPrompts=1",
        "-o", "IdentityAgent=none", "-o", "ConnectTimeout=10",
        "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ProxyCommand=none",
        "-o", "ProxyJump=none", "-o", "PermitLocalCommand=no", "-o", "ClearAllForwardings=yes",
        "-o", "RequestTTY=no", "-l", user, "--", ADDR,
    ]  # fmt: skip


@pytest.fixture
def kh(tmp_path):
    p = tmp_path / "kh"
    p.write_text(_line(ED_A) + "\n")
    return p


@pytest.fixture
def key(tmp_path):
    p = tmp_path / "id_ed25519"
    p.write_text("not a real key")
    p.chmod(0o600)
    return p


def _remote_argv(call) -> list[str]:
    """The argv inside the runner's `env -i PATH LANG sh -c '...' sh N` wrapper."""
    remote = call.argv[-1]
    if remote == sess.SSH_CONNECTION_CMD:
        return ["$SSH_CONNECTION"]
    return shlex.split(remote)[9:]


def test_login_key_argv_env_and_batch_mode(kh, key):
    """decision 0053 r1: the person's key is used in place; BatchMode means no prompt."""
    lr = FakeLocalRunner([lambda c: Result(0, b"0\n", b"")])
    s = sess.LoginSession(lr, ADDR, "deploy", LoginKey(key), kh)
    assert s.run(["id", "-u"]).stdout == b"0\n"
    (call,) = lr.calls
    head = [
        "ssh", "-F", "/dev/null", "-o", "BatchMode=yes",
        "-o", "PreferredAuthentications=publickey", "-o", "IdentitiesOnly=yes", "-i", str(key),
    ]  # fmt: skip
    assert call.argv[:-1] == head + _common(kh)
    assert _remote_argv(call) == ["id", "-u"]
    assert call.env == {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}
    assert call.pass_fds == () and call.stdin == b""


def test_login_key_passphrase_or_prompt_fails_as_login_refused(kh, key):
    """BatchMode: a key that needs a passphrase (no agent) is skipped, and the login fails."""
    err = f"deploy@{ADDR}: Permission denied (publickey).\r\n".encode()
    lr = FakeLocalRunner([lambda c: Result(255, b"", err)])
    with pytest.raises(ImportRefused) as e:
        sess.LoginSession(lr, ADDR, "deploy", LoginKey(key), kh).run(["id", "-u"])
    assert e.value.step == "login" and "refused" in e.value.why


def test_host_key_verification_failure_is_a_host_key_refusal(kh, key):
    lr = FakeLocalRunner([lambda c: Result(255, b"", b"Host key verification failed.\r\n")])
    with pytest.raises(ImportRefused) as e:
        sess.LoginSession(lr, ADDR, "deploy", LoginKey(key), kh).run(["id", "-u"])
    assert e.value.step == "host_key"


def test_other_ssh_failure_is_target_unreachable(kh, key):
    err = f"ssh: connect to host {ADDR} port 22: No route to host\r\n".encode()
    lr = FakeLocalRunner([lambda c: Result(255, b"", err)])
    with pytest.raises(TargetUnreachable):
        sess.LoginSession(lr, ADDR, "deploy", LoginKey(key), kh).run(["id", "-u"])


def test_ssh_missing_is_refused(kh, key):
    lr = FakeLocalRunner([lambda c: Result(127, b"", b"ssh: command not found")])
    with pytest.raises(ImportRefused) as e:
        sess.LoginSession(lr, ADDR, "deploy", LoginKey(key), kh).run(["id", "-u"])
    assert e.value.step == "login"


def test_output_cap_is_applied_after_the_call(kh, key):
    lr = FakeLocalRunner([lambda c: Result(0, b"0123456789", b"e" * 10)])
    r = sess.LoginSession(lr, ADDR, "deploy", LoginKey(key), kh, max_output=4).run(["id"])
    assert (r.stdout, r.stderr, r.overflow) == (b"0123", b"eeee", True)


def test_local_timeout_is_timed_out(kh, key):
    lr = FakeLocalRunner([lambda c: Result(124, b"", b"", timed_out=True)])
    r = sess.LoginSession(lr, ADDR, "deploy", LoginKey(key), kh).run(["id"])
    assert r.timed_out


def test_session_never_wraps_in_sudo_and_reads_ssh_connection_raw(kh, key):
    lr = FakeLocalRunner([lambda c: Result(0, b"", b""), lambda c: Result(0, b"x", b"")])
    s = sess.LoginSession(lr, ADDR, "deploy", LoginKey(key), kh)
    s.run(["sudo", "-n", "true"])
    assert _remote_argv(lr.calls[0]) == ["sudo", "-n", "true"]
    assert s.ssh_connection().stdout == b"x"
    assert lr.calls[1].argv[-1] == "printf '%s\\n' \"$SSH_CONNECTION\""


@pytest.mark.parametrize(
    "kw",
    [
        {"addr": "web1.example"},
        {"addr": "-oProxyCommand=x"},
        {"user": "Bad User"},
        {"user": "-oX"},
    ],
)
def test_session_validates_addr_and_user(kh, key, kw):
    args = {"addr": ADDR, "user": "deploy", **kw}
    with pytest.raises(ValueError):
        sess.LoginSession(FakeLocalRunner([]), args["addr"], args["user"], LoginKey(key), kh)


def test_login_key_must_exist(kh, tmp_path):
    with pytest.raises(ImportRefused) as e:
        sess.LoginSession(FakeLocalRunner([]), ADDR, "deploy", LoginKey(tmp_path / "nope"), kh)
    assert e.value.step == "login"


def _fifo_read(call) -> bytes:
    """Plays ssh's askpass helper: reads the session FIFO named in the env."""
    fd = os.open(call.env["AHF_ASKPASS_FIFO"], os.O_RDONLY | os.O_NONBLOCK)
    try:
        return os.read(fd, 4096)
    finally:
        os.close(fd)


ASKPASS_ENV = {"PATH", "SSH_ASKPASS", "SSH_ASKPASS_REQUIRE", "DISPLAY", "AHF_ASKPASS_FIFO"}


def test_password_goes_through_session_fifo(kh):
    """decision 0053 r1 (amended): the bytes reach ssh only through the session FIFO."""
    got: list[bytes] = []

    def step(call):
        got.append(_fifo_read(call))
        return Result(0, b"0\n", b"")

    lr = FakeLocalRunner([step])
    s = sess.LoginSession(lr, ADDR, "deploy", Password(bytearray(SENTINEL.encode())), kh)
    d = s.channel.dir
    s.run(["id", "-u"])
    assert got == [SENTINEL.encode() + b"\n"]
    (call,) = lr.calls
    head = [
        "ssh", "-F", "/dev/null",
        "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no",
    ]  # fmt: skip
    assert call.argv[:-1] == head + _common(kh)
    assert "BatchMode=yes" not in call.argv
    assert set(call.env) == ASKPASS_ENV and call.pass_fds == ()
    assert call.env["SSH_ASKPASS"] == str(d / "askpass")
    assert (call.env["SSH_ASKPASS_REQUIRE"], call.env["DISPLAY"]) == ("force", ":0")
    assert call.env["AHF_ASKPASS_FIFO"] == str(d / "pw")
    s.close()
    assert not d.exists()


def test_session_dir_removed_after_exception(kh):
    def boom(call):
        raise RuntimeError("fake runner failed mid-call")

    lr = FakeLocalRunner([boom])
    s = sess.LoginSession(lr, ADDR, "deploy", Password(bytearray(b"pw")), kh)
    d = s.channel.dir
    with pytest.raises(RuntimeError), s:
        s.run(["id", "-u"])
    assert not d.exists()


def test_bad_password_is_refused_before_any_call(kh):
    lr = FakeLocalRunner([])
    with pytest.raises(ImportRefused) as e:
        sess.LoginSession(lr, ADDR, "deploy", Password(bytearray(b"a\nb")), kh)
    assert e.value.step == "login" and not e.value.did_not_run and lr.calls == []


def test_did_not_run_versus_policy_refusals(store, tmp_path, kh, key):
    """A check that could not run is did_not_run (decision 0021); a refusal is policy."""
    kinds = {}
    for name, lr, wanted in [
        ("rescan", FakeLocalRunner([(KEYSCAN, Result(1, b"", b""))]), FP_A),
        ("mismatch", FakeLocalRunner([_scan(ED_B)]), FP_A),
        ("unrecorded", FakeLocalRunner([]), FP_B),
    ]:
        with pytest.raises(ImportRefused) as e:
            sess.pin_host_key(lr, store, ADDR, wanted, tmp_path / "x")
        kinds[name] = e.value.did_not_run
    for name, res in [
        ("denied", Result(255, b"", f"deploy@{ADDR}: Permission denied (publickey).".encode())),
        ("no_ssh", Result(127, b"", b"")),
    ]:
        lr = FakeLocalRunner([lambda c, r=res: r])
        with pytest.raises(ImportRefused) as e:
            sess.LoginSession(lr, ADDR, "deploy", LoginKey(key), kh).run(["id"])
        kinds[name] = e.value.did_not_run
    assert kinds == {
        "rescan": True, "mismatch": False, "unrecorded": False, "denied": False, "no_ssh": True,
    }  # fmt: skip


# --- the password never escapes ---------------------------------------------------------


ETH0 = b"2: eth0: <UP> mtu 1500\\    link/ether 02:00:00:00:00:01 brd ff:ff:ff:ff:ff:ff\n"
CONN = f"203.0.113.7 51234 {ADDR} 22\n".encode()
OUT = {
    "id": b"1000\n",
    "cat": b"ID=debian\nVERSION_ID=12\n",
    "$SSH_CONNECTION": CONN,
    "ip": ETH0,
    "true": b"",
}


def _host(sudo_rc=0, sudo_l=b"    (ALL) NOPASSWD: ALL\n", boom_on=None):
    got: list[bytes] = []

    def step(call):
        got.append(_fifo_read(call))
        argv = _remote_argv(call)
        if argv[-1] == boom_on:
            raise RuntimeError("fake runner failed mid-call")
        if argv == ["sudo", "-n", "true"]:
            return Result(sudo_rc, b"", b"sudo: a password is required" if sudo_rc else b"")
        if argv == ["sudo", "-n", "-l"]:
            return Result(0, sudo_l, b"")
        key = argv[0] if argv[0] in OUT else argv[-1]
        return Result(0, OUT[key], b"")

    return got, step


def _login_failure(call):
    return Result(255, b"", f"deploy@{ADDR}: Permission denied (password).\r\n".encode())


SCENARIOS = {
    "success": lambda: _host(),
    "auth_failure": lambda: ([], _login_failure),
    "privilege_failure": lambda: _host(sudo_l=b"    (ALL) NOPASSWD: /usr/bin/apt-get\n"),
    "exception_mid_call": lambda: _host(boom_on="/etc/os-release"),
}
# What each scenario must end with: (exception type, ImportRefused step) or None.
EXPECTED = {
    "success": None,
    "auth_failure": (ImportRefused, "login"),
    "privilege_failure": (ImportRefused, "privilege"),
    "exception_mid_call": (RuntimeError, None),
}


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_password_never_recorded_on_any_path(kh, name):
    """decision 0053 r1, decision 0044: the sentinel password is absent from every argv,
    env value, stdin, the launcher, every exception text and the credential's repr/str,
    on every path; the session directory is gone after close."""
    got, step = SCENARIOS[name]()
    lr = FakeLocalRunner([step] * 8)
    cred = Password(bytearray(SENTINEL.encode()))
    errors: list[BaseException] = []
    s = sess.LoginSession(lr, ADDR, "deploy", cred, kh)
    d = s.channel.dir
    launcher = s.channel.launcher.read_text()
    try:
        f = facts.read(s)
        facts.privilege(s, "deploy", f.uid)
    except Exception as e:  # noqa: BLE001 - every failure is collected and grepped
        errors.append(e)
    finally:
        s.close()
    want = EXPECTED[name]
    if want is None:
        assert errors == []
    else:
        (err,) = errors
        assert type(err) is want[0]
        assert getattr(err, "step", None) == want[1]
    assert not d.exists()
    if name != "auth_failure":
        assert got and all(g == SENTINEL.encode() + b"\n" for g in got)  # it went via the FIFO
    haystack = [repr(cred), str(cred), f"{cred}", f"{cred!r}", launcher]
    for c in lr.calls:
        haystack += [*c.argv, repr(c.argv), repr(c.stdin), repr(c.env)]
        haystack += [str(v) for v in (c.env or {}).values()]
    for e in errors:
        haystack += [str(e), repr(e), repr(e.args)]
    assert not [h for h in haystack if SENTINEL in h]
    assert not any(SENTINEL.encode() in c.stdin for c in lr.calls)
