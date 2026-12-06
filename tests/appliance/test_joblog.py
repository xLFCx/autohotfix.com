# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Per-job logs, running markers and run progress (decision 0081 r1): one header line and one
prefixed line per output line, capped at 256 KiB with exactly one `.1`, control characters
neutralised; `read_lines` newest first, an absent log is [], an unreadable one raises."""

from __future__ import annotations

import json
import os
import stat

import pytest

from autohotfix.appliance import joblog

E, S = "2026-12-06T10:00:05Z", "2026-12-06T10:00:00Z"


def test_header_then_prefixed_lines(tmp_path):
    p = tmp_path / "log" / "sample.log"
    assert joblog.append(p, "sample", S, E, 0, "passed", b"one\ntwo\n", b"warn\n") is None
    assert p.read_text().splitlines() == [
        f"{E} sample passed rc=0 started {S}",
        f"{E} sample one",
        f"{E} sample two",
        f"{E} sample warn",
    ]
    assert stat.S_IMODE(p.stat().st_mode) == 0o640


def test_control_characters_are_neutralised(tmp_path):
    p = tmp_path / "run.log"
    joblog.append(p, "run", S, E, 1, "failed", b"a\x1b[31mred\tok\rx\x00y\xff\n", b"")
    body = p.read_text().splitlines()[1]
    assert body == f"{E} run a?[31mred\tok?x?y" + chr(0xFFFD)
    joblog.append(
        p, "run", S, E, 1, "failed", ("b" + chr(0x202E) + "c" + chr(0x2028) + "d").encode(), b""
    )
    assert p.read_text().splitlines()[3] == f"{E} run b?c?d"  # bidi and line separators too


def test_rotation_keeps_exactly_one_dot_1(tmp_path, monkeypatch):
    monkeypatch.setattr(joblog, "CAP", 200)
    p = tmp_path / "notify.log"
    for i in range(20):
        joblog.append(p, "notify", S, E, 0, "passed", f"line {i}\n".encode(), b"")
        assert p.stat().st_size <= 200
    assert sorted(x.name for x in tmp_path.iterdir()) == ["notify.log", "notify.log.1"]
    assert (tmp_path / "notify.log.1").stat().st_size <= 200
    assert joblog.read_lines(p, 1) == [f"{E} notify line 19"]


def test_record_larger_than_cap_keeps_header_and_tail(tmp_path, monkeypatch):
    monkeypatch.setattr(joblog, "CAP", 300)
    p = tmp_path / "run.log"
    out = b"".join(f"out {i:03d}\n".encode() for i in range(100))
    joblog.append(p, "run", S, E, 0, "passed", out, b"")
    lines = p.read_text().splitlines()
    assert p.stat().st_size <= 300
    assert lines[0] == f"{E} run passed rc=0 started {S}"
    assert lines[1].startswith(f"{E} run [") and "earlier output lines cut" in lines[1]
    assert lines[-1] == f"{E} run out 099"


def test_real_cap_is_256_kib():
    assert joblog.CAP == 256 * 1024


def test_write_failure_never_raises_and_says_so(tmp_path, capsys):
    (tmp_path / "log").write_text("a file where the directory should be")
    note = joblog.append(tmp_path / "log" / "x.log", "sample", S, E, 0, "passed", b"x\n", b"")
    assert note is not None and note.startswith("not written: ")
    assert "sample" in capsys.readouterr().err


def test_a_symlink_log_is_not_written_through(tmp_path):
    target = tmp_path / "elsewhere"
    target.write_text("keep\n")
    (tmp_path / "run.log").symlink_to(target)
    note = joblog.append(tmp_path / "run.log", "run", S, E, 0, "passed", b"x\n", b"")
    assert note is not None and target.read_text() == "keep\n"


def test_read_lines_newest_first_across_both_files(tmp_path):
    p = tmp_path / "run.log"
    (tmp_path / "run.log.1").write_text("a\nb\n")
    p.write_text("c\nd\n")
    assert joblog.read_lines(p, 3) == ["d", "c", "b"]
    assert joblog.read_lines(p, 25) == ["d", "c", "b", "a"]
    assert joblog.read_lines(p, 1) == ["d"]


def test_read_lines_absent_is_empty_and_only_dot_1_works(tmp_path):
    p = tmp_path / "run.log"
    assert joblog.read_lines(p, 25) == []
    (tmp_path / "run.log.1").write_text("old\n")
    assert joblog.read_lines(p, 25) == ["old"]


def test_read_lines_unreadable_raises(tmp_path):
    p = tmp_path / "run.log"
    p.mkdir()
    with pytest.raises(OSError):
        joblog.read_lines(p, 25)
    p.rmdir()
    os.mkfifo(p)  # never hangs
    with pytest.raises(OSError):
        joblog.read_lines(p, 25)


def test_marker_written_and_cleared(tmp_path):
    m = tmp_path / "running-run.json"
    joblog.mark_running(m, "run", 4242, S)
    assert json.loads(m.read_text()) == {"job": "run", "pid": 4242, "started": S}
    assert stat.S_IMODE(m.stat().st_mode) == 0o640
    assert [x.name for x in tmp_path.iterdir()] == ["running-run.json"]  # no temp left
    joblog.clear_running(m)
    assert not m.exists()
    joblog.clear_running(m)  # already gone: fine


def test_progress_write(tmp_path):
    p = tmp_path / "progress-run.json"
    joblog.progress_write(p, "web1", "pip", E)
    assert json.loads(p.read_text()) == {"host": "web1", "lane": "pip", "at": E}
    assert stat.S_IMODE(p.stat().st_mode) == 0o640


def test_an_oversized_line_is_cut_and_older_lines_are_kept(tmp_path):
    """Ruling 2 (task 6 review): one line over 2000 characters is cut with ` ...(cut)`; the
    lines before it in the same record stay."""
    p = tmp_path / "sample.log"
    out = b"first\n" + b"x" * 100_000 + b"\nlast\n"
    joblog.append(p, "sample", S, E, 0, "passed", out, b"")
    lines = p.read_text().splitlines()
    assert [ln.split(" ", 2)[2][:5] for ln in lines[1:]] == ["first", "xxxxx", "last"]
    cut = lines[2].split(" ", 2)[2]
    assert cut == "x" * 2000 + " " + chr(0x2026) + "(cut)"


def test_header_reason_suffix(tmp_path):
    """Ruling 3: a did_not_run header carries its reason on the same line."""
    p = tmp_path / "run.log"
    joblog.append(p, "run", S, E, 2, "did_not_run", b"", b"", reason="engine lock busy")
    assert p.read_text().splitlines() == [
        f"{E} run did_not_run rc=2 started {S} reason=engine lock busy"
    ]
