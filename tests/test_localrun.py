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
