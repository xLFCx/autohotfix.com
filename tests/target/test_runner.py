# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Runner tests: no network; subprocess.Popen is monkeypatched or a local command is run."""

from __future__ import annotations

import contextlib
import io
import shlex
import subprocess
import sys
import time
from pathlib import Path

import pytest

from autohotfix.config.model import Apt, Host, Windows
from autohotfix.target.runner import FakeRunner, Result, SshRunner, TargetUnreachable

TW = ["sh", "-c", 'timeout -k 5 "$@"; exit $?', "sh", "120"]
PATHV = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def make_host(ssh_user="root", sudo=False, addr="192.0.2.10") -> Host:
    return Host(
        id="web1.example.lan", addr=addr, ssh_user=ssh_user, sudo=sudo, os="debian",
        approved=True, paused_until=None, windows=Windows((), (), "UTC"),
        reboot="ask", reboot_group=None, hypervisor=None,
        apt=Apt(True, (), ()), trees=(), units=(), web=(), low_risk_during_watch=False,
    )  # fmt: skip


@pytest.fixture
def keys(tmp_path):
    k, kh = tmp_path / "id", tmp_path / "known_hosts"
    k.write_text("k")
    k.chmod(0o600)
    kh.write_text("h")
    return k, kh


class _Stdin:
    def __init__(self, cap):
        self.cap = cap

    def write(self, data):
        self.cap.input = (self.cap.input or b"") + data

    def close(self):
        pass


class Capture:
    """Stands in for subprocess.Popen: records the call, serves scripted pipes."""

    def __init__(self, result=None, exc=None):
        self.calls = []
        self.result = result or subprocess.CompletedProcess([], 0, b"out", b"err")
        self.exc = exc
        self.input = None

    def __call__(self, args, **kw):
        self.calls.append((args, kw))
        cap = self
        res = self.result
        if self.exc is not None:
            res = subprocess.CompletedProcess([], -9, self.exc.output or b"", b"")

        class Proc:
            returncode = res.returncode
            stdout = io.BytesIO(res.stdout)
            stderr = io.BytesIO(res.stderr)
            stdin = _Stdin(cap)
            killed = False

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return None

            def wait(self, timeout=None):
                kw["wait_timeout"] = kw.get("wait_timeout", timeout)
                if cap.exc is not None and not self.killed:
                    raise cap.exc
                return self.returncode

            def kill(self):
                self.killed = True

        return Proc()


def patch(monkeypatch, **kw) -> Capture:
    cap = Capture(**kw)
    monkeypatch.setattr(subprocess, "Popen", cap)
    return cap


def prefix(keys, user="root", addr="192.0.2.10"):
    k, kh = keys
    return [
        "ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
        "-o", f"UserKnownHostsFile={kh}", "-o", "GlobalKnownHostsFile=/dev/null",
        "-i", str(k), "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=10",
        "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ProxyCommand=none",
        "-o", "ProxyJump=none", "-o", "PermitLocalCommand=no", "-o", "ClearAllForwardings=yes",
        "-o", "RequestTTY=no", "-l", user, "--", addr,
    ]  # fmt: skip


def test_root_as_user_exact_argv(monkeypatch, keys):
    cap = patch(monkeypatch)
    r = SshRunner(make_host(), *keys).run(["pip", "list"], as_user="appowner")
    args, kw = cap.calls[0]
    remote = shlex.join(["env", "-i", PATHV, "LANG=C.UTF-8", *TW,
                         "runuser", "-u", "appowner", "--", "pip", "list"])  # fmt: skip
    assert args == [*prefix(keys), remote]
    assert kw["stdout"] == subprocess.PIPE and kw["stderr"] == subprocess.PIPE
    assert kw["env"] == {"PATH": kw["env"]["PATH"]} and kw["env"]["PATH"]
    assert r == Result(0, b"out", b"err", False)


def test_nonroot_sudo_as_user(monkeypatch, keys):
    cap = patch(monkeypatch)
    SshRunner(make_host("deploy", True), *keys).run(["id"], as_user="appowner")
    remote = shlex.join(["env", "-i", PATHV, "LANG=C.UTF-8", *TW,
                         "sudo", "-n", "-H", "-u", "appowner", "--", "id"])  # fmt: skip
    assert cap.calls[0][0] == [*prefix(keys, "deploy"), remote]


def test_as_user_none_root(monkeypatch, keys):
    cap = patch(monkeypatch)
    SshRunner(make_host(), *keys).run(["uname", "-r"])
    assert cap.calls[0][0][-1] == shlex.join(
        ["env", "-i", PATHV, "LANG=C.UTF-8", *TW, "uname", "-r"]
    )


def test_nonroot_sudo_no_as_user(monkeypatch, keys):
    cap = patch(monkeypatch)
    SshRunner(make_host("deploy", True), *keys).run(["apt-get", "-s", "upgrade"])
    assert cap.calls[0][0][-1] == shlex.join(
        ["env", "-i", PATHV, "LANG=C.UTF-8", *TW, "sudo", "-n", "--", "apt-get", "-s", "upgrade"]
    )


def test_nonroot_no_sudo_no_as_user_runs_plain(monkeypatch, keys):
    cap = patch(monkeypatch)
    SshRunner(make_host("deploy", False), *keys).run(["id"])
    assert cap.calls[0][0][-1] == shlex.join(["env", "-i", PATHV, "LANG=C.UTF-8", *TW, "id"])


def test_nonroot_no_sudo_as_user_refused(monkeypatch, keys):
    cap = patch(monkeypatch)
    with pytest.raises(PermissionError):
        SshRunner(make_host("deploy", False), *keys).run(["id"], as_user="appowner")
    assert cap.calls == []


def test_home_set_after_user_switch(monkeypatch, keys):
    cap = patch(monkeypatch)
    SshRunner(make_host(), *keys).run(["pip", "-V"], as_user="appowner", home="/srv/appowner")
    assert cap.calls[0][0][-1] == shlex.join(
        ["env", "-i", PATHV, "LANG=C.UTF-8", *TW, "runuser", "-u", "appowner", "--",
         "env", "HOME=/srv/appowner", "pip", "-V"]
    )  # fmt: skip


def test_home_must_be_absolute(monkeypatch, keys):
    cap = patch(monkeypatch)
    with pytest.raises(ValueError):
        SshRunner(make_host(), *keys).run(["id"], home="rel/path")
    assert cap.calls == []


def test_stdin_devnull_when_no_input(monkeypatch, keys):
    cap = patch(monkeypatch)
    SshRunner(make_host(), *keys).run(["id"])
    assert cap.calls[0][1]["stdin"] == subprocess.DEVNULL
    assert cap.input is None


def test_local_timeout_has_margin_and_remote_timeout_exit(monkeypatch, keys):
    cap = patch(monkeypatch)
    SshRunner(make_host(), *keys).run(["id"], timeout=30)
    assert cap.calls[0][1]["wait_timeout"] == 30 + 10 + 5 + 10
    assert shlex.split(cap.calls[0][0][-1])[4:9] == [
        "sh",
        "-c",
        'timeout -k 5 "$@"; exit $?',
        "sh",
        "30",
    ]
    for rc in (124, 137):
        patch(monkeypatch, result=subprocess.CompletedProcess([], rc, b"p", b""))
        r = SshRunner(make_host(), *keys).run(["id"])
        assert r.timed_out and r.rc == -1 and r.stdout == b"p"


@pytest.mark.parametrize("bad", ["Root", "a b", "1x", "a;b", "", "x" * 33, "a$(id)"])
def test_as_user_shape(monkeypatch, keys, bad):
    cap = patch(monkeypatch)
    with pytest.raises(ValueError):
        SshRunner(make_host(), *keys).run(["id"], as_user=bad)
    assert cap.calls == []


@pytest.mark.parametrize("name", ["with space", "pct%x", 'q"uote'])
def test_bad_path_chars(tmp_path, name):
    d = tmp_path / name
    d.mkdir()
    k, kh = d / "id", d / "kh"
    k.write_text("k")
    k.chmod(0o600)
    kh.write_text("h")
    with pytest.raises(ValueError):
        SshRunner(make_host(), k, kh)


def test_tilde_path_rejected(keys):
    k, kh = keys
    with pytest.raises(ValueError):
        SshRunner(make_host(), k, Path("~kh"))
    with pytest.raises(ValueError):
        SshRunner(make_host(), Path("~id"), kh)


def test_key_mode_must_be_600(tmp_path, keys):
    k, kh = keys
    k.chmod(0o644)
    with pytest.raises(ValueError, match="644"):
        SshRunner(make_host(), k, kh)


def test_key_must_be_regular_file(tmp_path, keys):
    _, kh = keys
    with pytest.raises(ValueError):
        SshRunner(make_host(), tmp_path, kh)


HOSTILE = ["; rm -rf /", "$(id)", "a b", "'", "line1\nline2", "`id`", "a'b\"c"]


def test_hostile_args_roundtrip(monkeypatch, keys):
    cap = patch(monkeypatch)
    argv = ["echo", *HOSTILE]
    SshRunner(make_host(), *keys).run(argv, as_user="appowner")
    remote = cap.calls[0][0][-1]
    wrapped = shlex.split(remote)
    assert wrapped[-len(argv) :] == argv
    assert wrapped == ["env", "-i", PATHV, "LANG=C.UTF-8", *TW,
                       "runuser", "-u", "appowner", "--", *argv]  # fmt: skip
    assert "'; rm -rf /'" in remote


def test_hostile_home_roundtrip(monkeypatch, keys):
    cap = patch(monkeypatch)
    SshRunner(make_host(), *keys).run(["id"], as_user="appowner", home="/srv/h $(z)")
    w = shlex.split(cap.calls[0][0][-1])
    assert "HOME=/srv/h $(z)" in w


def test_dash_addr_still_after_double_dash(monkeypatch, keys):
    cap = patch(monkeypatch)
    SshRunner(make_host(addr="-oProxyCommand=evil"), *keys).run(["id"])
    args = cap.calls[0][0]
    assert args[args.index("--") + 1] == "-oProxyCommand=evil"
    assert args.index("--") < args.index("-oProxyCommand=evil")


def test_rc_255_unreachable(monkeypatch, keys):
    patch(monkeypatch, result=subprocess.CompletedProcess([], 255, b"", b"no route"))
    with pytest.raises(TargetUnreachable) as ei:
        SshRunner(make_host(), *keys).run(["id"])
    assert ei.value.host_id == "web1.example.lan"
    assert "no route" in ei.value.stderr


def test_nonzero_rc_returned(monkeypatch, keys):
    patch(monkeypatch, result=subprocess.CompletedProcess([], 3, b"", b"bad"))
    assert SshRunner(make_host(), *keys).run(["false"]).rc == 3


def test_timeout_result(monkeypatch, keys):
    patch(monkeypatch, exc=subprocess.TimeoutExpired(["ssh"], 5, output=b"part", stderr=None))
    r = SshRunner(make_host(), *keys).run(["sleep", "9"], timeout=5)
    assert r.timed_out and r.rc == -1 and r.stdout == b"part" and r.stderr == b"timeout"


def test_timeout_and_input_passed(monkeypatch, keys):
    cap = patch(monkeypatch)
    SshRunner(make_host(), *keys).run(["cat"], input=b"data", timeout=7.5)
    assert cap.calls[0][1]["wait_timeout"] == 7.5 + 10 + 5 + 10 and cap.input == b"data"


def test_local_env_is_path_only(monkeypatch, keys):
    monkeypatch.setenv("SECRET_TOKEN", "x")
    cap = patch(monkeypatch)
    SshRunner(make_host(), *keys).run(["id"])
    assert set(cap.calls[0][1]["env"]) == {"PATH"}


@pytest.mark.parametrize("bad", [[], "ls", ["a\0b"], [1], ["ok", "x\0"]])
def test_bad_argv_valueerror(monkeypatch, keys, bad):
    cap = patch(monkeypatch)
    with pytest.raises(ValueError):
        SshRunner(make_host(), *keys).run(bad)
    assert cap.calls == []


def test_nul_in_as_user_or_home(monkeypatch, keys):
    patch(monkeypatch)
    r = SshRunner(make_host(), *keys)
    with pytest.raises(ValueError):
        r.run(["id"], as_user="a\0b")
    with pytest.raises(ValueError):
        r.run(["id"], home="/a\0b")


def test_missing_key_or_known_hosts(tmp_path, keys):
    k, kh = keys
    with pytest.raises(FileNotFoundError):
        SshRunner(make_host(), tmp_path / "nokey", kh)
    with pytest.raises(FileNotFoundError):
        SshRunner(make_host(), k, tmp_path / "nokh")


def test_connect_timeout_used(monkeypatch, keys):
    cap = patch(monkeypatch)
    SshRunner(make_host(), *keys, connect_timeout=3).run(["id"])
    assert "ConnectTimeout=3" in cap.calls[0][0]


# ---- FakeRunner ----


def test_fake_runner_in_order():
    ok = Result(0, b"a", b"", False)
    f = FakeRunner([(["ls"], None, ok), (["id"], "appowner", Result(1, b"", b"e", False))])
    assert f.run(["ls"]) == ok
    assert f.run(["id"], as_user="appowner").rc == 1
    f.assert_done()
    assert [c.argv for c in f.calls] == [["ls"], ["id"]]


def test_fake_runner_mismatch_argv():
    f = FakeRunner([(["ls"], None, Result(0, b"", b"", False))])
    with pytest.raises(AssertionError, match="expected"):
        f.run(["rm"])


def test_fake_runner_mismatch_user():
    f = FakeRunner([(["ls"], "a", Result(0, b"", b"", False))])
    with pytest.raises(AssertionError):
        f.run(["ls"], as_user="b")


def test_fake_runner_extra_call():
    with pytest.raises(AssertionError, match="unexpected"):
        FakeRunner([]).run(["ls"])


def test_fake_runner_unfinished():
    f = FakeRunner([(["ls"], None, Result(0, b"", b"", False))])
    with pytest.raises(AssertionError):
        f.assert_done()


def test_fake_runner_raises_exception_entry():
    f = FakeRunner([(["ls"], None, TargetUnreachable("h", "down"))])
    with pytest.raises(TargetUnreachable):
        f.run(["ls"])
    f.assert_done()


def test_fake_runner_expected_input():
    ok = Result(0, b"", b"", False)
    f = FakeRunner([(["cat"], None, ok, b"data")])
    f.run(["cat"], input=b"data")
    g = FakeRunner([(["cat"], None, ok, b"data")])
    with pytest.raises(AssertionError):
        g.run(["cat"], input=b"other")


def test_fake_runner_validates_argv():
    with pytest.raises(ValueError):
        FakeRunner([]).run(["a\0"])


def test_timeout_ceil(monkeypatch, keys):
    cap = patch(monkeypatch)
    SshRunner(make_host(), *keys).run(["id"], timeout=2.1)
    assert shlex.split(cap.calls[0][0][-1])[8] == "3"


@pytest.mark.parametrize("bad", [0, -1, float("inf"), float("nan")])
def test_bad_timeout(monkeypatch, keys, bad):
    cap = patch(monkeypatch)
    with pytest.raises(ValueError):
        SshRunner(make_host(), *keys).run(["id"], timeout=bad)
    assert cap.calls == []


def test_255_after_timeout_elapsed_is_timed_out(monkeypatch, keys):
    patch(monkeypatch, result=subprocess.CompletedProcess([], 255, b"o", b"killed"))
    ticks = iter([100.0, 103.5])
    monkeypatch.setattr(time, "monotonic", lambda: next(ticks))
    r = SshRunner(make_host(), *keys).run(["id"], timeout=3)
    assert r.timed_out and r.rc == -1 and r.stdout == b"o"


def test_255_quickly_is_unreachable(monkeypatch, keys):
    patch(monkeypatch, result=subprocess.CompletedProcess([], 255, b"", b"refused"))
    ticks = iter([100.0, 100.2])
    monkeypatch.setattr(time, "monotonic", lambda: next(ticks))
    with pytest.raises(TargetUnreachable):
        SshRunner(make_host(), *keys).run(["id"], timeout=3)


def test_key_mode_0400_ok(keys):
    k, kh = keys
    k.chmod(0o400)
    SshRunner(make_host(), k, kh)


@pytest.mark.parametrize(
    "err",
    [
        b"ssh: connect to host 192.0.2.10 port 22: Connection timed out\n",
        b"ssh: Could not resolve hostname 192.0.2.10: Name or service not known\n",
        b"Connection timed out during banner exchange\n",
        b"kex_exchange_identification: read: Connection reset by peer\n",
        b"warn\nHost key verification failed.\n",
        b"appowner@192.0.2.10: Permission denied (publickey).\n",
        b"warn\nappowner@192.0.2.10: Permission denied (publickey,password).\n",
    ],
)
def test_255_slow_preauth_failure_is_unreachable(monkeypatch, keys, err):
    patch(monkeypatch, result=subprocess.CompletedProcess([], 255, b"", err))
    ticks = iter([100.0, 110.0])
    monkeypatch.setattr(time, "monotonic", lambda: next(ticks))
    with pytest.raises(TargetUnreachable):
        SshRunner(make_host(ssh_user="appowner", sudo=True), *keys).run(["id"], timeout=3)


@pytest.mark.parametrize(
    ("out", "err"),
    [
        (b"", b"Killed\n"),
        (b"", b""),
        # ssh's packet layer prints these at any stage, also when the host drops mid-command.
        (b"", b"Connection reset by 192.0.2.10 port 22\n"),
        (b"", b"Connection closed by 192.0.2.10 port 22\n"),
        (b"", b"No route to host\n"),
        # bare marker without the runner's own user@addr anchor
        (b"", b"Permission denied (publickey).\n"),
        # a marker for ANOTHER host: a nested ssh run by the remote command
        (b"", b"ssh: connect to host 198.51.100.7 port 22: Connection refused\n"),
        (b"", b"ssh: Could not resolve hostname 198.51.100.7: Name or service not known\n"),
        (b"", b"appowner@198.51.100.7: Permission denied (publickey).\n"),
        (b"", b"other@192.0.2.10: Permission denied (publickey).\n"),
        # an anchored marker, but the command produced output: a session ran
        (b"partial\n", b"ssh: connect to host 192.0.2.10 port 22: Connection timed out\n"),
        (b"partial\n", b"appowner@192.0.2.10: Permission denied (publickey).\n"),
        (b"x", b"Host key verification failed.\n"),
    ],
)
def test_255_late_nonmarker_is_timed_out(monkeypatch, keys, out, err):
    patch(monkeypatch, result=subprocess.CompletedProcess([], 255, out, err))
    ticks = iter([100.0, 110.0])
    monkeypatch.setattr(time, "monotonic", lambda: next(ticks))
    r = SshRunner(make_host(ssh_user="appowner", sudo=True), *keys).run(["id"], timeout=3)
    assert r.timed_out and r.rc == -1 and r.stdout == out


def test_255_late_marker_for_prefix_addr_is_timed_out(monkeypatch, keys):
    # host 192.0.2.1 must not match a marker for 192.0.2.10
    err = b"ssh: Could not resolve hostname 192.0.2.10: Name or service not known\n"
    patch(monkeypatch, result=subprocess.CompletedProcess([], 255, b"", err))
    ticks = iter([100.0, 110.0])
    monkeypatch.setattr(time, "monotonic", lambda: next(ticks))
    assert SshRunner(make_host(addr="192.0.2.1"), *keys).run(["id"], timeout=3).timed_out


def test_bool_timeout_rejected(monkeypatch, keys):
    patch(monkeypatch)
    with pytest.raises(ValueError):
        SshRunner(make_host(), *keys).run(["id"], timeout=True)


# ---- bounded output ----


class LocalRunner(SshRunner):
    """Runs a local python instead of ssh; only the executed argv is replaced."""

    code = ""

    def _local_argv(self, cmd):
        return [sys.executable, "-c", self.code]


def local(keys, code, **kw) -> LocalRunner:
    r = LocalRunner(make_host(), *keys, **kw)
    r.code = code
    return r


def test_output_over_cap_is_truncated_and_flagged(keys):
    r = local(keys, "print('x'*5000000)", max_output=1000).run(["id"])
    assert r.rc == 0 and len(r.stdout) == 1000 and r.overflow is True
    assert r.timed_out is False


def test_stderr_over_cap_is_flagged_too(keys):
    code = "import sys; sys.stderr.write('e'*50000)"
    r = local(keys, code, max_output=100).run(["id"])
    assert r.rc == 0 and len(r.stderr) == 100 and r.overflow is True and r.stdout == b""


def test_output_at_cap_is_not_overflow(keys):
    r = local(keys, "import sys; sys.stdout.write('x'*1000)", max_output=1000).run(["id"])
    assert len(r.stdout) == 1000 and r.overflow is False


def test_default_cap_is_32_mib(keys):
    assert SshRunner(make_host(), *keys).max_output == 32 * 1024 * 1024


@pytest.mark.parametrize("bad", [-1, True, 1.5, "9"])
def test_bad_max_output(keys, bad):
    with pytest.raises(ValueError):
        SshRunner(make_host(), *keys, max_output=bad)


def test_input_reaches_stdin_while_output_is_large(keys):
    code = (
        "import sys; d=sys.stdin.buffer.read(); sys.stdout.buffer.write(d[::-1]); "
        "sys.stdout.buffer.write(b'y'*200000)"
    )
    data = b"abc" * 400000  # larger than a pipe buffer
    r = local(keys, code, max_output=1 << 21).run(["cat"], input=data)
    assert r.rc == 0 and r.stdout.startswith(data[::-1]) and len(r.stdout) == len(data) + 200000
    assert r.overflow is False


def test_local_timeout_kills_and_keeps_capped_partial(keys, monkeypatch):
    monkeypatch.setattr("autohotfix.target._capture.JOIN_S", 1.0)
    code = "import sys,time; sys.stdout.write('p'*5000); sys.stdout.flush(); time.sleep(60)"
    run = local(keys, code, max_output=100, connect_timeout=0)
    monkeypatch.setattr(subprocess.Popen, "wait", _wait_short(subprocess.Popen.wait), raising=True)
    t0 = time.monotonic()
    r = run.run(["id"], timeout=1)
    assert time.monotonic() - t0 < 20
    assert r.timed_out and r.rc == -1 and len(r.stdout) == 100 and r.overflow is True


def _wait_short(orig):
    def wait(self, timeout=None):
        return orig(self, timeout=0.5 if timeout and timeout > 5 else timeout)

    return wait


def test_unexpected_exception_during_wait_kills_the_process():
    from autohotfix.target._capture import collect

    class Proc:
        stdout, stderr, stdin = io.BytesIO(b""), io.BytesIO(b""), io.BytesIO()
        killed = False

        def wait(self, timeout=None):
            raise KeyboardInterrupt

        def kill(self):
            self.killed = True

    p = Proc()
    with pytest.raises(KeyboardInterrupt):
        collect(p, None, 100, 1.0)
    assert p.killed is True


def test_reader_still_alive_after_the_join_is_overflow(monkeypatch):
    """Final review M1: a reader still running after its bounded join may have missed
    output; the read counts as could-not-run (overflow), never a short clean read."""
    import threading

    from autohotfix.target._capture import collect

    monkeypatch.setattr("autohotfix.target._capture.JOIN_S", 0.2)
    release = threading.Event()

    class Held:
        """A pipe a stray child keeps open: one chunk, then a read that blocks."""

        def __init__(self):
            self.sent = False

        def read1(self, n):
            if not self.sent:
                self.sent = True
                return b"partial"
            release.wait(10)
            return b""

        read = read1

    class Proc:
        stdout, stderr, stdin = Held(), io.BytesIO(b""), io.BytesIO()
        returncode = 0

        def wait(self, timeout=None):
            return 0

        def kill(self):
            pass

    try:
        got = collect(Proc(), None, 100, 1.0)
    finally:
        release.set()
    assert got.rc == 0 and got.stdout == b"partial"
    assert got.overflow is True


def test_ssh_timeout_returns_promptly_when_a_stray_holds_the_pipes(keys, monkeypatch, tmp_path):
    """G5 fix round 1: the ssh runner shares `collect`, so a stray grandchild holding stdout
    after the timed-out ssh is killed no longer keeps the call (and Popen.__exit__) waiting."""
    pid = tmp_path / "stray.pid"
    code = (
        "import subprocess,sys,time; "
        "p=subprocess.Popen(['sleep','30']); "
        f"open({str(pid)!r},'w').write(str(p.pid)); time.sleep(60)"
    )
    run = local(keys, code, connect_timeout=0)
    monkeypatch.setattr(subprocess.Popen, "wait", _wait_short(subprocess.Popen.wait), raising=True)
    t0 = time.monotonic()
    try:
        r = run.run(["id"], timeout=1)
        took = time.monotonic() - t0
    finally:
        import os
        import signal

        with contextlib.suppress(OSError, ValueError):
            os.kill(int(pid.read_text()), signal.SIGKILL)
    assert r.timed_out and r.rc == -1
    assert took < 4.0, took
