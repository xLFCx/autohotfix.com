# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The cron job wrapper (decision 0078 r8): waits before config exists, exact argv, engine lock."""

from __future__ import annotations

import fcntl
import json
import os
import re
import stat

import pytest

from autohotfix import cli
from autohotfix.appliance import jobs, layout
from autohotfix.state.init import init_state
from autohotfix.target._ssh_common import Result


class FakeRunner:
    def __init__(self, rc=0, stderr=b"", stdout=b""):
        self.calls = []
        self.rc, self.stderr, self.stdout = rc, stderr, stdout

    def run(self, argv, stdin=b"", timeout=30.0, env=None, pass_fds=()):
        self.calls.append(list(argv))
        return Result(self.rc, self.stdout, self.stderr)


MARKER = "autohotfix-data v2 st_" + "a" * 32 + "\n"


@pytest.fixture
def L(tmp_path):
    L = layout.under(tmp_path / "root")
    L.STATUS_DIR.mkdir(parents=True)
    L.STATE_DIR.mkdir(parents=True)
    L.MARKER.write_text(MARKER)
    init_state(L.STATE, "tester", L.CONFIG)  # a fresh image: state paired, config dir empty
    return L


def status(L, job):
    return json.loads((L.STATUS_DIR / f"job-{job}.json").read_text())


def add_version(L):
    (L.CONFIG / "v1.json").write_text("{}")


def test_under_reroots_every_constant(tmp_path):
    L = layout.under(tmp_path)
    assert L.ENGINE_LOCK == tmp_path / "var/lib/autohotfix/appliance/engine.lock"
    assert L.STATE == tmp_path / "var/lib/autohotfix/state/state.db"
    assert L.KNOWN_HOSTS == tmp_path / "var/lib/autohotfix/ssh/known_hosts"
    assert L.PATCH_STATUS == tmp_path / "var/lib/autohotfix/appliance-root/patch.json"
    assert L.TLS_DIR == tmp_path / "var/lib/autohotfix/tls"
    assert L.JOB_LOG_DIR == tmp_path / "var/lib/autohotfix/appliance/log"
    assert L.PATCH_LOG == tmp_path / "var/lib/autohotfix/appliance-root/patch.log"
    assert L.RUN_PROGRESS == tmp_path / "var/lib/autohotfix/appliance/progress-run.json"
    assert L.FRONT_SOCKET == tmp_path / "run/autohotfix/board.sock"
    assert layout.ENGINE_LOCK == layout.DATA / "appliance/engine.lock"
    assert layout.CONSOLE_RUN.as_posix() == "/run/autohotfix-console"


@pytest.mark.parametrize("job", jobs.JOBS)
def test_waiting_before_first_import_exit_0_silent(L, job, capsys):
    lr = FakeRunner()
    assert jobs.main(job, L, lr) == 0
    cap = capsys.readouterr()
    assert cap.err == "" and cap.out == ""
    assert status(L, job) == {"outcome": "waiting", "reason": "not set up yet"}
    assert lr.calls == []
    assert stat.S_IMODE((L.STATUS_DIR / f"job-{job}.json").stat().st_mode) == 0o640
    assert [p.name for p in L.STATUS_DIR.iterdir()] == [f"job-{job}.json"]  # no temp left


def test_missing_config_dir_is_an_error_not_waiting(tmp_path):
    L = layout.under(tmp_path)
    L.MARKER.parent.mkdir(parents=True)
    L.MARKER.write_text(MARKER)
    lr = FakeRunner()
    assert jobs.main("sample", L, lr) == 2
    assert status(L, "sample")["outcome"] == "did_not_run"
    assert lr.calls == []


def test_runs_exact_argv_after_config(L):
    add_version(L)
    s, c, k = str(L.STATE), str(L.CONFIG), str(L.KEYS)
    kh, sec = str(L.KNOWN_HOSTS), str(L.SECRETS)
    want = {
        "sample": ["autohotfix", "observe", "sample", "--state", s, "--config-dir", c,
                   "--keys-dir", k, "--known-hosts", kh],
        "notify": ["autohotfix", "notify", "send", "--config-dir", c, "--state", s,
                   "--secrets-dir", sec],
        "run": ["autohotfix", "run", "--config-dir", c, "--state", s, "--keys-dir", k,
                "--known-hosts", kh, "--secrets-dir", sec,
                "--progress", str(L.RUN_PROGRESS)],
    }  # fmt: skip
    for job, argv in want.items():
        lr = FakeRunner()
        assert jobs.main(job, L, lr) == 0
        assert lr.calls == [argv]
        doc = status(L, job)
        assert doc["outcome"] == "passed" and doc["rc"] == 0 and doc["at"]


def test_argv_flags_are_accepted_by_the_real_parser(L):
    p = cli._parser()
    for job in jobs.JOBS:
        p.parse_args(jobs.argv(job, L)[1:])


def test_failure_rc_recorded_and_returned(L, capsys):
    add_version(L)
    assert jobs.main("notify", L, FakeRunner(rc=1, stderr=b"boom\n")) == 1
    assert status(L, "notify")["outcome"] == "failed"
    assert capsys.readouterr().err == "boom\n"
    assert jobs.main("notify", L, FakeRunner(rc=2)) == 2
    assert status(L, "notify")["outcome"] == "did_not_run"


def test_run_holds_engine_lock(L):
    add_version(L)
    L.ENGINE_LOCK.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(L.ENGINE_LOCK, os.O_RDWR | os.O_CREAT, 0o640)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        lr = FakeRunner()
        assert jobs.main("run", L, lr, lock_timeout_s=0.2) == 2
        assert lr.calls == []
        doc = status(L, "run")
        assert doc["outcome"] == "did_not_run" and doc["reason"] == "engine lock busy"
        # only `run` takes the lock
        assert jobs.main("sample", L, lr, lock_timeout_s=0.2) == 0
    finally:
        os.close(fd)
    assert jobs.main("run", L, lr, lock_timeout_s=0.2) == 0


def test_lock_is_held_while_the_command_runs(L):
    add_version(L)
    seen = []

    class Probe(FakeRunner):
        def run(self, argv, **kw):
            fd = os.open(L.ENGINE_LOCK, os.O_RDWR)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                seen.append("free")
            except BlockingIOError:
                seen.append("held")
            finally:
                os.close(fd)
            return super().run(argv, **kw)

    assert jobs.main("run", L, Probe()) == 0
    assert seen == ["held"]


def test_cli_registered(L, capsys, monkeypatch):
    monkeypatch.setattr(layout, "CONFIG", L.CONFIG)
    monkeypatch.setattr(layout, "STATUS_DIR", L.STATUS_DIR)
    monkeypatch.setattr(layout, "MARKER", L.MARKER)
    assert cli.main(["appliance", "job", "sample"]) == 0
    assert status(L, "sample")["outcome"] == "waiting"


@pytest.mark.parametrize("job", jobs.JOBS)
def test_no_marker_exits_0_silently_and_writes_nothing(tmp_path, job, capsys):
    L = layout.under(tmp_path)  # a data disk that is not mounted: nothing under DATA exists
    lr = FakeRunner()
    assert jobs.main(job, L, lr) == 0
    cap = capsys.readouterr()
    assert cap.out == "" and cap.err == "" and lr.calls == []
    assert list(tmp_path.rglob("*")) == []


@pytest.mark.parametrize("job", jobs.JOBS)
def test_a_0_1_0_disk_runs_no_job(tmp_path, job):
    """Ruling P1: a v1 marker is not this layout's; no job runs and nothing is written."""
    L = layout.under(tmp_path)
    L.MARKER.parent.mkdir(parents=True)
    L.MARKER.write_text("autohotfix-data v1 st_" + "a" * 32 + "\n")
    lr = FakeRunner()
    assert jobs.main(job, L, lr) == 0 and lr.calls == []
    assert [p.name for p in L.DATA.iterdir()] == [".autohotfix-data"]


def test_notify_status_carries_the_cut_off_hosts(L, monkeypatch):
    """B3: after notify, job-notify.json names the imported hosts cut off by an address change
    (the console's warning); null when that cannot be told; other jobs do not carry it."""
    add_version(L)
    monkeypatch.setattr(jobs, "cut_off", lambda L_, lr: ["h_00000001"])
    assert jobs.main("notify", L, FakeRunner()) == 0
    assert status(L, "notify")["cut_off"] == ["h_00000001"]
    assert jobs.main("sample", L, FakeRunner()) == 0
    assert "cut_off" not in status(L, "sample")


def test_cut_off_reads_the_ledger_and_this_machines_addresses(L, monkeypatch):
    from autohotfix.config.write import load_live  # noqa: F401 - patched below
    from autohotfix.importer import access
    from autohotfix.state.store import Store

    s = Store(L.STATE)
    s.ledger_append(access.IMPORTED, "h_00000001", {"host": "h_00000001", "from_addr": "192.0.2.5"})
    s.close()
    cfg = type("C", (), {"hosts": [type("H", (), {"id": "h_00000001", "addr": "192.0.2.10"})]})
    monkeypatch.setattr(jobs, "load_live", lambda d: (1, cfg))
    monkeypatch.setattr(access, "own_addresses", lambda lr: frozenset({"192.0.2.6"}))
    assert jobs.cut_off(L, FakeRunner()) == ["h_00000001"]
    monkeypatch.setattr(access, "own_addresses", lambda lr: frozenset({"192.0.2.5"}))
    assert jobs.cut_off(L, FakeRunner()) == []
    assert (
        jobs.cut_off(type("X", (), {"CONFIG": L.CONFIG, "STATE": L.STATE / "nope"}), None) is None
    )


# ---- decision 0081 r1: job logs, running markers, run progress ----


def log_lines(L, job):
    return (L.JOB_LOG_DIR / f"{job}.log").read_text().splitlines()


@pytest.mark.parametrize("job", ["sample", "notify"])
def test_job_output_goes_to_its_log(L, job):
    """0081 r1: one header line, then stdout and stderr, each line prefixed."""
    add_version(L)
    assert jobs.main(job, L, FakeRunner(stdout=b"did a thing\n", stderr=b"a warning\n")) == 0
    head, *body = log_lines(L, job)
    assert re.fullmatch(rf"\S+ {job} passed rc=0 started \S+", head)
    assert [b.split(" ", 1)[1] for b in body] == [f"{job} did a thing", f"{job} a warning"]
    assert stat.S_IMODE((L.JOB_LOG_DIR / f"{job}.log").stat().st_mode) == 0o640
    assert "log" not in status(L, job)


def test_marker_exists_while_the_command_runs_and_is_gone_after(L):
    add_version(L)
    seen = []

    class Probe(FakeRunner):
        def run(self, argv, **kw):
            seen.append(json.loads((L.STATUS_DIR / "running-run.json").read_text()))
            return super().run(argv, **kw)

    assert jobs.main("run", L, Probe()) == 0
    (m,) = seen
    assert m["job"] == "run" and m["pid"] == os.getpid() and m["started"]
    assert not (L.STATUS_DIR / "running-run.json").exists()


def test_marker_and_progress_removed_when_the_runner_raises(L):
    add_version(L)

    class Boom(FakeRunner):
        def run(self, argv, **kw):
            L.RUN_PROGRESS.write_text("{}")  # a killed engine left it
            raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        jobs.main("run", L, Boom())
    assert not (L.STATUS_DIR / "running-run.json").exists()
    assert not L.RUN_PROGRESS.exists()


def test_log_write_failure_keeps_the_rc_and_says_so(L, capsys):
    add_version(L)
    L.JOB_LOG_DIR.write_text("not a directory")
    assert jobs.main("notify", L, FakeRunner(rc=1, stderr=b"boom\n")) == 1
    doc = status(L, "notify")
    assert doc["outcome"] == "failed" and doc["rc"] == 1
    assert doc["log"].startswith("not written: ")
    err = capsys.readouterr().err
    assert "boom\n" in err  # cron still mails the failure
    assert jobs.main("sample", L, FakeRunner()) == 0
    assert status(L, "sample")["log"].startswith("not written: ")


def test_engine_lock_busy_logs_one_did_not_run_and_no_marker(L):
    add_version(L)
    L.ENGINE_LOCK.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(L.ENGINE_LOCK, os.O_RDWR | os.O_CREAT, 0o640)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        assert jobs.main("run", L, FakeRunner(), lock_timeout_s=0.1) == 2
    finally:
        os.close(fd)
    (head,) = log_lines(L, "run")  # ruling 3: one line, the reason on it
    assert re.fullmatch(r"\S+ run did_not_run rc=2 started \S+ reason=engine lock busy", head)
    assert not (L.STATUS_DIR / "running-run.json").exists()


@pytest.mark.parametrize("job", jobs.JOBS)
def test_waiting_writes_no_log_and_no_marker(L, job):
    assert jobs.main(job, L, FakeRunner()) == 0
    assert not L.JOB_LOG_DIR.exists()
    assert not (L.STATUS_DIR / f"running-{job}.json").exists()


def test_config_dir_error_header_carries_the_reason(tmp_path):
    L = layout.under(tmp_path)
    L.MARKER.parent.mkdir(parents=True)
    L.MARKER.write_text(MARKER)
    assert jobs.main("sample", L, FakeRunner()) == 2
    (head,) = log_lines(L, "sample")
    assert " sample did_not_run rc=2 started " in head and " reason=config dir: " in head


RUN_OUT = json.dumps({"outcome": "did_not_run", "reason": "x", "changes": [], "rows": [
    {"status": "apply_now"}, {"status": "held_upstream"}, {"status": "apply_now"},
    {"status": "did_not_run"}]}).encode() + b"\n"  # fmt: skip


def test_run_logs_stderr_and_one_summary_not_the_json(L):
    """Ruling 1: `run`'s stdout JSON is not logged; stderr lines, then one summary line."""
    add_version(L)
    assert jobs.main("run", L, FakeRunner(rc=2, stdout=RUN_OUT, stderr=b"autohotfix: run x\n")) == 2
    head, *body = log_lines(L, "run")
    assert " run did_not_run rc=2 started " in head and "reason=" not in head
    assert [b.split(" ", 2)[2] for b in body] == [
        "autohotfix: run x",
        "summary outcome=did_not_run rows=4 apply_now=2 did_not_run=1 held_upstream=1",
    ]


@pytest.mark.parametrize("out", [b"not json\n", b"", b"[1]\n"])
def test_run_summary_unreadable(L, out):
    add_version(L)
    assert jobs.main("run", L, FakeRunner(stdout=out)) == 0
    _, *body = log_lines(L, "run")
    assert len(body) == 1 and body[0].split(" ", 2)[2].startswith("summary unreadable: ")


def test_run_started_is_taken_after_the_engine_lock(L, monkeypatch):
    """Ruling 5: Activity's "running since" is when the lock was taken, not when cron started."""
    add_version(L)
    ticks = iter(f"2026-12-06T10:00:{i:02d}Z" for i in range(60))
    monkeypatch.setattr(jobs, "utc_now_iso", lambda: next(ticks))
    real = jobs._flock
    taken = []

    def flock(path, t):
        fd = real(path, t)
        taken.append(next(ticks))  # every tick before this is before the lock
        return fd

    monkeypatch.setattr(jobs, "_flock", flock)
    seen = []

    class Probe(FakeRunner):
        def run(self, argv, **kw):
            seen.append(json.loads((L.STATUS_DIR / "running-run.json").read_text())["started"])
            return super().run(argv, **kw)

    assert jobs.main("run", L, Probe(stdout=RUN_OUT)) == 0
    assert seen[0] > taken[0]
    head = log_lines(L, "run")[0]
    assert head.endswith(f"started {seen[0]}")
