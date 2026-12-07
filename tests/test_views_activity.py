# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Activity's Now table and merged log (decision 0081 r1; 0021 cannot tell)."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
from datetime import UTC, datetime

import pytest

from autohotfix.appliance import joblog, layout
from autohotfix.state.store import Store
from autohotfix.views import activity

NOW = datetime(2026, 12, 6, 10, 3, 30, tzinfo=UTC)


def _L(tmp_path):
    L = layout.under(tmp_path)
    for d in (L.STATUS_DIR, L.ROOT_STATUS):
        d.mkdir(parents=True)
    return L


def _dead_pid() -> int:
    p = subprocess.Popen(["true"])
    p.wait()
    return p.pid


def _put(path, doc):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(doc if isinstance(doc, str) else json.dumps(doc))


def _by_job(L, now=NOW):
    rows = activity.now(L, now)
    assert [r.job for r in rows] == ["sample", "notify", "run", "patch"]
    return {r.job: r for r in rows}


def _log(L, job, started, ended, rc, outcome, out=b"", err=b"", reason=None):
    path = L.PATCH_LOG if job == "patch" else L.JOB_LOG_DIR / f"{job}.log"
    assert joblog.append(path, job, started, ended, rc, outcome, out, err, reason=reason) is None


# ------------------------------------------------------------------ Now


def test_idle_with_last_result(tmp_path):
    L = _L(tmp_path)
    _put(L.STATUS_DIR / "job-sample.json", {"outcome": "passed", "rc": 0, "at": "T1"})
    r = _by_job(L)["sample"]
    assert (r.state, r.last_outcome, r.last_at) == ("idle", "passed", "T1")


def test_running_from_a_live_marker(tmp_path):
    L = _L(tmp_path)
    joblog.mark_running(L.STATUS_DIR / "running-notify.json", "notify", os.getpid(), "T0")
    r = _by_job(L)["notify"]
    assert (r.state, r.since) == ("running", "T0")


def test_stale_marker_reads_ended(tmp_path):
    """0081 r1: a job killed mid-run (marker left, pid gone) is never "running"."""
    L = _L(tmp_path)
    joblog.mark_running(L.STATUS_DIR / "running-run.json", "run", _dead_pid(), "T0")
    _put(L.RUN_PROGRESS, {"host": "web1", "lane": "pip", "at": "T0"})
    r = _by_job(L)["run"]
    assert r.state == "ended without a result"
    assert r.since == "T0"


def test_marker_pid_of_another_user_is_alive(tmp_path, monkeypatch):
    """root's patch process seen by the board user: kill(pid, 0) is EPERM, the pid exists."""
    L = _L(tmp_path)
    joblog.mark_running(L.ROOT_STATUS / "running-patch.json", "patch", 4242, "T0")

    def kill(pid, sig):
        assert (pid, sig) == (4242, 0)
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(activity.os, "kill", kill)
    assert _by_job(L)["patch"].state == "running"


def test_run_progress_named_while_running(tmp_path):
    L = _L(tmp_path)
    joblog.mark_running(L.STATUS_DIR / "running-run.json", "run", os.getpid(), "T0")
    _put(L.RUN_PROGRESS, {"host": "web1", "lane": "/srv/app", "at": "T2"})
    r = _by_job(L)["run"]
    assert r.state == "running"
    assert "web1" in r.detail and "/srv/app" in r.detail and "T2" in r.detail


def test_waiting_before_config(tmp_path):
    L = _L(tmp_path)
    for j in ("sample", "notify", "run"):
        _put(L.STATUS_DIR / f"job-{j}.json", {"outcome": "waiting", "reason": "not set up yet"})
    rows = _by_job(L)
    for j in ("sample", "notify", "run"):
        assert rows[j].state == "waiting"
        assert "not set up yet" in rows[j].detail


def test_never_ran(tmp_path):
    L = _L(tmp_path)
    r = _by_job(L)["notify"]
    assert r.state == "idle" and r.last_outcome == "not run yet" and r.last_at == ""


def test_did_not_run_keeps_its_reason(tmp_path):
    L = _L(tmp_path)
    _put(L.STATUS_DIR / "job-run.json", {"outcome": "did_not_run", "reason": "engine lock busy",
                                         "at": "T1"})  # fmt: skip
    r = _by_job(L)["run"]
    assert r.last_outcome == "did_not_run" and "engine lock busy" in r.detail


def test_patch_status_from_root_status(tmp_path):
    L = _L(tmp_path)
    _put(L.PATCH_STATUS, {"outcome": "failed", "reason": "apk: bad", "at": "T1"})
    r = _by_job(L)["patch"]
    assert (r.last_outcome, r.last_at) == ("failed", "T1") and "apk: bad" in r.detail


@pytest.mark.parametrize("bad", ["{not json", json.dumps([1]), json.dumps({"rc": 0})])
def test_bad_status_is_cannot_tell(tmp_path, bad):
    L = _L(tmp_path)
    _put(L.STATUS_DIR / "job-sample.json", bad)
    r = _by_job(L)["sample"]
    assert r.state == "cannot tell" and "job-sample.json" in r.detail


@pytest.mark.parametrize("bad", ["{not json", json.dumps({"job": "run", "pid": "x"}),
                                 json.dumps({"job": "run", "pid": True, "started": "T"}),
                                 json.dumps({"job": "run", "pid": 0, "started": "T"})])  # fmt: skip
def test_bad_marker_is_cannot_tell(tmp_path, bad):
    L = _L(tmp_path)
    _put(L.STATUS_DIR / "running-run.json", bad)
    r = _by_job(L)["run"]
    assert r.state == "cannot tell" and "running-run.json" in r.detail


def test_linked_status_is_cannot_tell(tmp_path):
    L = _L(tmp_path)
    _put(tmp_path / "elsewhere.json", {"outcome": "passed", "at": "T"})
    (L.STATUS_DIR / "job-notify.json").symlink_to(tmp_path / "elsewhere.json")
    assert _by_job(L)["notify"].state == "cannot tell"


@pytest.mark.parametrize(
    ("job", "want"),
    [("sample", "2026-12-06T10:05:00+00:00"), ("notify", "2026-12-06T10:15:00+00:00"),
     ("run", "2026-12-06T10:07:00+00:00"), ("patch", "2026-12-07T03:40:00+00:00")],
)  # fmt: skip
def test_next_due_from_the_fixed_schedule(job, want):
    assert activity.next_due(job, NOW) == want


def test_next_due_edges():
    at = datetime(2026, 12, 6, 10, 52, 0, tzinfo=UTC)
    assert activity.next_due("run", at) == "2026-12-06T11:07:00+00:00"
    early = datetime(2026, 12, 6, 3, 39, 59, tzinfo=UTC)
    assert activity.next_due("patch", early) == "2026-12-06T03:40:00+00:00"


# ------------------------------------------------------------------ Log


def _store(tmp_path):
    return Store(tmp_path / "s.db")


def test_newest_first_merge(tmp_path):
    L = _L(tmp_path)
    _log(L, "sample", "2026-12-06T10:00:00.000000+00:00", "2026-12-06T10:00:05.000000+00:00", 0,
         "passed", out=b"sampled 2 hosts\n")  # fmt: skip
    _log(L, "run", "2026-12-06T10:07:00.000000+00:00", "2026-12-06T10:08:00.000000+00:00", 0,
         "passed", out=b"err one\nerr two\n", err=b"summary outcome=passed rows=0\n")  # fmt: skip
    _log(L, "patch", "2026-12-06T03:40:00.000000+00:00", "2026-12-06T03:41:00.000000+00:00", 0,
         "passed", out=b"apk upgrade\n")  # fmt: skip
    s = _store(tmp_path)
    try:
        s.ledger_append("host_pause", "web1", {"by": "op", "reason": "maint"})
        lines, problems = activity.log(s, L, set(activity.SOURCES), 25)
    finally:
        s.close()
    assert problems == []
    ats = [ln.at for ln in lines]
    assert ats == sorted(ats, reverse=True)
    run = [ln for ln in lines if ln.source == "run"]
    # one entry: the header first, then its output lines in the order written
    assert [ln.text for ln in run] == [
        "passed rc=0 started 2026-12-06T10:07:00.000000+00:00",
        "err one",
        "err two",
        "summary outcome=passed rows=0",
    ]
    assert lines[0].source == "events"  # written just now: the newest
    assert {ln.source for ln in lines} == set(activity.SOURCES) - {"notify"}  # no notify log


def test_entries_of_one_job_newest_first(tmp_path):
    L = _L(tmp_path)
    for i in range(3):
        _log(
            L,
            "notify",
            f"2026-12-06T10:0{i}:00.000000+00:00",
            f"2026-12-06T10:0{i}:01.000000+00:00",
            0,
            "passed",
            out=f"pass {i}\n".encode(),
        )
    lines, _ = activity.log(None, L, {"notify"}, 25)
    assert [ln.text for ln in lines if not ln.text.startswith("passed")] == [
        "pass 2", "pass 1", "pass 0"]  # fmt: skip
    assert lines[0].text.startswith("passed rc=0")


def test_cut_to_n(tmp_path):
    L = _L(tmp_path)
    for i in range(9):
        _log(
            L,
            "sample",
            f"2026-12-06T10:0{i}:00.000000+00:00",
            f"2026-12-06T10:0{i}:01.000000+00:00",
            0,
            "passed",
            out=b"a\nb\n",
        )
    lines, _ = activity.log(None, L, {"sample"}, 5)
    assert len(lines) == 5
    assert lines[0].at == "2026-12-06T10:08:01.000000+00:00"


def test_sources_filter(tmp_path):
    L = _L(tmp_path)
    _log(L, "sample", "2026-12-06T10:00:00.000000+00:00", "2026-12-06T10:00:01.000000+00:00", 0,
         "passed", out=b"s\n")  # fmt: skip
    _log(L, "notify", "2026-12-06T10:00:00.000000+00:00", "2026-12-06T10:00:02.000000+00:00", 0,
         "passed", out=b"n\n")  # fmt: skip
    s = _store(tmp_path)
    try:
        s.ledger_append("host_pause", "web1", {})
        lines, problems = activity.log(s, L, {"notify"}, 25)
    finally:
        s.close()
    assert problems == [] and {ln.source for ln in lines} == {"notify"}


def test_unreadable_source_named(tmp_path):
    """0081 r1, 0021: a log that cannot be read is named; the other sources still show."""
    L = _L(tmp_path)
    (L.JOB_LOG_DIR / "run.log").mkdir(parents=True)  # present, not a regular file
    _log(L, "sample", "2026-12-06T10:00:00.000000+00:00", "2026-12-06T10:00:01.000000+00:00", 0,
         "passed", out=b"s\n")  # fmt: skip
    lines, problems = activity.log(None, L, set(activity.SOURCES) - {"events"}, 25)
    assert problems == ["cannot read run: OSError"]
    assert {ln.source for ln in lines} == {"sample"}


def test_unreadable_ledger_named(tmp_path):
    L = _L(tmp_path)
    _log(L, "sample", "2026-12-06T10:00:00.000000+00:00", "2026-12-06T10:00:01.000000+00:00", 0,
         "passed", out=b"s\n")  # fmt: skip

    class Broken:
        def ledger_recent(self, n):
            raise sqlite3.OperationalError("disk I/O error")

    lines, problems = activity.log(Broken(), L, {"sample", "events"}, 25)
    assert problems == ["cannot read events: OperationalError"]
    assert [ln.source for ln in lines] == ["sample", "sample"]


def test_no_layout_reads_events_only(tmp_path):
    s = _store(tmp_path)
    try:
        s.ledger_append("host_pause", "web1", {})
        lines, problems = activity.log(s, None, set(activity.SOURCES), 25)
    finally:
        s.close()
    assert problems == [] and [ln.source for ln in lines] == ["events"]


def test_run_summary_event_reads_only_outcome_and_reason(tmp_path):
    s = _store(tmp_path)
    try:
        rid = s.append_run_summary({"outcome": "passed", "reason": "", "rows": [{"x": 1}] * 50},
                                   keep=10)  # fmt: skip
        rows = s.ledger_recent(5)
    finally:
        s.close()
    assert rows[0].id == rid and rows[0].payload == {"outcome": "passed", "reason": ""}


def test_ledger_recent_newest_first(tmp_path):
    s = _store(tmp_path)
    try:
        for i in range(5):
            s.ledger_append("host_pause", "web1", {"n": i})
        got = s.ledger_recent(3)
    finally:
        s.close()
    assert [r.payload["n"] for r in got] == [4, 3, 2]


def test_layout_of_the_status_file(tmp_path):
    L = layout.under(tmp_path)
    got = activity.layout_of(L.PATCH_STATUS)
    assert got is not None and got.STATUS_DIR == L.STATUS_DIR and got.PATCH_LOG == L.PATCH_LOG
    assert activity.layout_of(None) is None
    assert activity.layout_of(tmp_path / "patch.json") is None


def test_malformed_ledger_payload_keeps_the_log(tmp_path):
    """A ledger row whose payload is not a mapping is one line under its kind; the rest stays."""
    s = _store(tmp_path)
    try:
        for bad in ("[1]", "null", '"s"'):
            s._conn.execute(
                "INSERT INTO ledger (at, kind, host_id, payload) VALUES (?, ?, NULL, ?)",
                ("2026-12-06T10:00:00.000000+00:00", "host_pause", bad),
            )
        s.ledger_append("host_pause", "web1", {"by": "op"})
        lines, problems = activity.log(s, None, {"events"}, 25)
    finally:
        s.close()
    assert problems == []
    assert [ln.text for ln in lines][1:] == ["host paused"] * 3
    assert lines[0].text.startswith("host paused web1")
