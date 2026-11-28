# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The constant log script run locally with sh on a tmp tree (decision 0056 r4)."""

import os
import subprocess

from autohotfix.observe import logs


def _run(root, cursors="", env=None):
    p = subprocess.run(
        ["sh", "-c", logs.SCRIPT, "sh", str(root)],
        input=cursors,
        env=env,
        capture_output=True,
        text=True,
        check=True,
        cwd=str(root),
    )
    return [ln.split(" ", 3) for ln in p.stdout.splitlines()]


def _dir(root, sub="apache2"):
    d = root / "var" / "log" / sub
    d.mkdir(parents=True, exist_ok=True)
    return d


def _ino(p):
    return os.stat(p).st_ino


def test_first_seen_has_cursor_no_count(tmp_path):
    """decision 0056 r4: first sight records a cursor, counts nothing."""
    f = _dir(tmp_path) / "a-access.log"
    f.write_text("x\ny\n")
    assert _run(tmp_path) == [[str(_ino(f)), "4", "-", "a-access.log"]]


def test_counts_new_lines_since_offset(tmp_path):
    """decision 0056 r4: only lines after the offset count."""
    f = _dir(tmp_path) / "a-access.log"
    f.write_text("x\ny\nz\nw\n")
    out = _run(tmp_path, f"{_ino(f)} 4 a-access.log\n")
    assert out == [[str(_ino(f)), "8", "2", "a-access.log"]]


def test_rotation_counts_new_file(tmp_path):
    """decision 0056 r4: inode changed counts the whole file."""
    f = _dir(tmp_path) / "a-access.log"
    f.write_text("x\ny\nz\n")
    out = _run(tmp_path, f"{_ino(f) + 7} 2 a-access.log\n")
    assert out[0][2] == "3"


def test_truncate_in_place_counts_from_zero(tmp_path):
    """decision 0056 r4: size below the offset counts from zero."""
    f = _dir(tmp_path) / "a-access.log"
    f.write_text("x\n")
    assert _run(tmp_path, f"{_ino(f)} 99 a-access.log\n")[0][2] == "1"


def test_symlink_skipped(tmp_path):
    """decision 0056 r4: symlinks are never followed."""
    d = _dir(tmp_path)
    (tmp_path / "real").write_text("x\n")
    (d / "l-access.log").symlink_to(tmp_path / "real")
    assert _run(tmp_path) == []


def test_bad_basename_skipped(tmp_path):
    """decision 0056 r4: a name outside the allowed set is skipped."""
    (_dir(tmp_path) / "bad name-access.log").write_text("x\n")
    assert _run(tmp_path) == []


def test_cap_64_files(tmp_path):
    """decision 0056 r4: it stops after 64 files."""
    d = _dir(tmp_path)
    for i in range(70):
        (d / f"s{i:02}-access.log").write_text("x\n")
    assert len(_run(tmp_path)) == 64


def test_cursor_input_is_data(tmp_path):
    """decision 0043: stdin data is never executed."""
    f = _dir(tmp_path, "nginx") / "n-access.log"
    f.write_text("x\n")
    _run(tmp_path, f"1 1 $(touch {tmp_path}/pwned)\n`touch {tmp_path}/pwned2` 1 n-access.log\n")
    assert not (tmp_path / "pwned").exists() and not (tmp_path / "pwned2").exists()


def test_failing_read_is_reported_not_zero(tmp_path):
    """decision 0056 r4: a failed tail is a marker line, never a count of 0."""
    f = _dir(tmp_path) / "a-access.log"
    f.write_text("x\ny\n")
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "tail").write_text("#!/bin/sh\nexit 1\n")
    (bin_ / "tail").chmod(0o755)
    env = {"PATH": f"{bin_}:{os.environ['PATH']}"}
    assert _run(tmp_path, f"{_ino(f)} 2 a-access.log\n", env) == [["!", "a-access.log"]]


def test_unreadable_file_is_reported(tmp_path):
    """decision 0056 r4: chmod 000 fails loudly (not testable as root)."""
    import pytest

    if os.geteuid() == 0:
        pytest.skip("root reads everything")
    f = _dir(tmp_path) / "a-access.log"
    f.write_text("x\ny\n")
    f.chmod(0)
    assert _run(tmp_path, f"{_ino(f)} 0 a-access.log\n") == [["!", "a-access.log"]]


def test_healthy_log_never_reports_unreadable_200_runs(tmp_path):
    """decision 0056 r4: rc and count lines are tagged, so their order is irrelevant."""
    f = _dir(tmp_path) / "a-access.log"
    f.write_text("x\n" * 50)
    ino = str(_ino(f))
    for _ in range(200):
        assert _run(tmp_path, f"{ino} 0 a-access.log\n") == [[ino, "100", "50", "a-access.log"]]


def test_sigpipe_shape_counts_right_300_runs(tmp_path):
    """decision 0056 r4: head stops at the stat size while tail has more (rc 141 is fine)."""
    f = _dir(tmp_path) / "a-access.log"
    f.write_text("x\n" * 200000)
    ino = str(_ino(f))
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "stat").write_text(f"#!/bin/sh\necho '{ino} 1000'\n")
    (bin_ / "stat").chmod(0o755)
    env = {"PATH": f"{bin_}:{os.environ['PATH']}"}
    for _ in range(300):
        out = _run(tmp_path, f"{ino} 0 a-access.log\n", env)
        assert out == [[ino, "1000", "500", "a-access.log"]]
