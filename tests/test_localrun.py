# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""LocalRunner seam (decisions 0043, 0044)."""

import sys

from autohotfix.localrun import FakeLocalRunner, SubprocessRunner
from autohotfix.target.runner import Result


def test_subprocess_runner_clean_env_stdin_and_rc():
    r = SubprocessRunner().run(
        [sys.executable, "-c", "import os,sys;print(sorted(os.environ));sys.stdout.write(input())"],
        stdin=b"hi\n",
    )
    assert r.rc == 0 and r.stdout.endswith(b"hi") and b"HOME" not in r.stdout
    assert b"LANG" in r.stdout and b"PATH" in r.stdout


def test_subprocess_runner_timeout_and_missing_tool():
    r = SubprocessRunner().run([sys.executable, "-c", "import time;time.sleep(5)"], timeout=0.2)
    assert (r.rc, r.timed_out) == (124, True)
    m = SubprocessRunner().run(["no-such-tool-xyz"])
    assert m.rc == 127 and b"no-such-tool-xyz" in m.stderr


def test_fake_records_everything_and_checks_script():
    seen = []
    lr = FakeLocalRunner(
        [(["a", "b"], Result(0, b"x", b"")), lambda c: seen.append(c) or Result(1, b"", b"")]
    )
    lr.run(["a", "b"], stdin=b"s", env={"K": "V"}, pass_fds=(7,))
    assert lr.run(["c"]).rc == 1
    assert (
        lr.calls[0].stdin == b"s" and lr.calls[0].env == {"K": "V"} and lr.calls[0].pass_fds == (7,)
    )
    assert seen and lr.calls[1].env is None
    lr.assert_done()


def test_subprocess_runner_exec_permission_error_is_rc_126(monkeypatch):
    import subprocess

    def boom(*a, **k):
        raise PermissionError(13, "denied")

    monkeypatch.setattr(subprocess, "Popen", boom)
    r = SubprocessRunner().run(["tool-x"])
    assert r.rc == 126 and b"tool-x" in r.stderr


def test_subprocess_runner_caps_each_stream_and_notes_it():
    """p27 G5 E: each stream keeps at most MAX_OUTPUT bytes; more sets `overflow` (decision 0021:
    a check that could not run) and the child is still drained, so it never blocks on a full
    pipe. Output under the cap is whole and not flagged."""
    from autohotfix import localrun

    assert localrun.MAX_OUTPUT == 1024 * 1024
    big = localrun.MAX_OUTPUT + 4096
    code = f"import sys;sys.stdout.buffer.write(b'x'*{big});sys.stderr.buffer.write(b'e'*10)"
    r = SubprocessRunner().run([sys.executable, "-c", code], timeout=30.0)
    assert r.rc == 0 and r.overflow is True and not r.timed_out
    assert r.stdout == b"x" * localrun.MAX_OUTPUT and r.stderr == b"e" * 10
    r = SubprocessRunner().run(
        [sys.executable, "-c", f"import sys;sys.stderr.buffer.write(b'e'*{big});print('ok')"],
        timeout=30.0,
    )
    assert r.overflow is True and len(r.stderr) == localrun.MAX_OUTPUT and r.stdout == b"ok\n"
    r = SubprocessRunner().run([sys.executable, "-c", "print('a'*1000)"])
    assert r.overflow is False and r.stdout == b"a" * 1000 + b"\n"


def test_subprocess_runner_passes_fds_and_env():
    import os

    rfd, wfd = os.pipe()
    try:
        r = SubprocessRunner().run(
            [sys.executable, "-c", f"import os;os.write({wfd},b'via fd');print(os.environ['K'])"],
            env={"K": "V", "PATH": "/usr/bin:/bin"},
            pass_fds=(wfd,),
        )
        assert r.rc == 0 and r.stdout == b"V\n"
        assert os.read(rfd, 100) == b"via fd"
    finally:
        os.close(rfd)
        os.close(wfd)


def _kill_pidfile(path):
    import os
    import signal

    try:
        os.kill(int(path.read_text().split()[0]), signal.SIGKILL)
    except (OSError, ValueError, IndexError):
        pass


def test_a_timeout_is_a_real_bound_even_when_a_stray_holds_the_pipes(tmp_path):
    """G5 fix round 1 (review PoC poc_localrun): a stray grandchild keeps stdout/stderr open
    after the timed-out child is killed. The call returns within about the timeout (it took the
    stray's 30 s before), flagged as timed out; the stray's pipe is left to its reader thread."""
    import time

    pid = tmp_path / "stray.pid"
    try:
        t0 = time.monotonic()
        r = SubprocessRunner().run(
            ["sh", "-c", f'sleep 30 & echo $! > "{pid}"; exec sleep 60'], timeout=1.0
        )
        took = time.monotonic() - t0
    finally:
        _kill_pidfile(pid)
    assert (r.rc, r.timed_out) == (124, True)
    assert took < 3.0, took


def test_an_exited_child_whose_stray_holds_stderr_returns_within_the_timeout(tmp_path):
    """PoC poc_localrun2: the child exits at once but a stray keeps stderr open; the output read
    is bounded by the call's own timeout and is flagged as could-not-run (overflow, 0021)."""
    import time

    pid = tmp_path / "stray.pid"
    try:
        t0 = time.monotonic()
        r = SubprocessRunner().run(
            ["sh", "-c", f'sleep 20 >&2 & echo $! > "{pid}"; echo started'], timeout=1.0
        )
        took = time.monotonic() - t0
    finally:
        _kill_pidfile(pid)
    assert r.rc == 0 and r.stdout == b"started\n" and r.overflow is True
    assert took < 3.0, took
