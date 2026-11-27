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

    monkeypatch.setattr(subprocess, "run", boom)
    r = SubprocessRunner().run(["tool-x"])
    assert r.rc == 126 and b"tool-x" in r.stderr
