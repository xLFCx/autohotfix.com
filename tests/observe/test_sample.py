# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""One observe pass over every host (decision 0056 r1, r2, r5, r7, r8)."""

from __future__ import annotations

import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from autohotfix.approve import bootstrap
from autohotfix.config.write import load_live
from autohotfix.inventory import info
from autohotfix.observe import hoststat
from autohotfix.observe import sample as obs
from autohotfix.state import hoststat as hstate
from autohotfix.state import observe
from autohotfix.state.store import Store
from autohotfix.target.runner import Result, TargetUnreachable
from tests.observe.test_hoststat import _text as stat_text

T0 = datetime(2026, 11, 27, 12, 1, tzinfo=UTC)
IP, USER, URL, CMD = "198.51.100.77", "alice-sentinel", "/secret-path?q=1", "hunter2"
NOISE = f"{IP} {USER} {URL} {CMD}".encode()
HOST = {"id": "web1", "addr": "192.0.2.10", "ssh_user": "autohotfix", "os": "debian-12",
        "windows": {"tz": "UTC"}}  # fmt: skip


def ok(out: str, rc: int = 0) -> Result:
    return Result(rc, out.encode(), NOISE, False, False)


def _key(argv: list[str]):
    if argv[0] == "sh" and argv[2] == hoststat.SCRIPT:
        return "hoststat"
    if argv[0] == "sh":
        return "logs"
    if argv[0] == "journalctl":
        return "journal"
    if argv[3:5] == ["systemctl", "show"]:
        return "show"
    return tuple(argv)


def outputs(logs: str = "11 500 - access.log\n", at: datetime = T0) -> dict:
    ts = int(at.timestamp()) - 60
    return {
        ("cat", "/proc/loadavg"): ok(f"0.80 0.50 0.40 2/300 {IP}\n"),
        ("getconf", "_NPROCESSORS_ONLN"): ok("2\n"),
        ("ss", "-Htln"): ok("LISTEN 0 128 0.0.0.0:80 0.0.0.0:*\n"),
        ("ss", "-Htn", "state", "established"): ok(f"0 0 192.0.2.10:80 {IP}:51515\n"),
        ("who",): ok(f"{USER} pts/0 2026-11-27 12:00 ({IP})\n"),
        "logs": ok(logs),
        tuple(info.TIMERS): ok(
            "Fri 2026-11-27 13:00:00 UTC 1h left Fri 2026-11-27 12:00:00 UTC 4min ago "
            f"{CMD}.timer {CMD}.service\n"
        ),
        ("date", "+%s"): ok(f"{ts + 60}\n"),
        "show": ok(
            f"Id={CMD}.service\nExecMainStartTimestamp=@{ts}\n"
            "ExecMainStartTimestampMonotonic=900000000\n"
            "ExecMainExitTimestampMonotonic=950000000\n\n"
        ),
        "journal": ok(
            f"{ts}.0 web1 CRON[4242]: pam_unix(cron:session): session opened for user "
            f"{USER} by (uid=0) {URL} {CMD}\n"
        ),
        "hoststat": ok(stat_text()),
    }


class Fake:
    """An argv-keyed runner, safe across threads; records calls and their timeouts."""

    def __init__(self, out: dict | None = None) -> None:
        self.out = out if out is not None else outputs()
        self.calls: list[tuple[list[str], float]] = []
        self._lock = threading.Lock()

    def run(self, argv, *, as_user=None, input=None, timeout=120.0, home=None):
        with self._lock:
            self.calls.append((list(argv), timeout))
        o = self.out[_key(list(argv))]
        if isinstance(o, Exception):
            raise o
        return o


def config(tmp_path, store, hosts=None):
    d = tmp_path / "cfg"
    bootstrap(d, {"schema": 1, "hosts": hosts or [HOST]}, "op", store)
    return load_live(d)[1]


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "state.db")
    yield s
    s.close()


def run(cfg, store, fakes: dict, at: datetime, **kw):
    def make(host, key):
        return fakes[host.id]

    return obs.sample_all(cfg, store, make, (key_path(), None), lambda: at, **kw)


def key_path():
    return Path("/nonexistent/key")


def rows(store, host="web1"):
    return observe.hours(store, host, T0 - timedelta(days=1))


def kinds(store):
    return [r.kind for r in store.ledger() if r.kind.startswith("observe_")]


def test_first_sample_folds_load_but_no_counts_and_keeps_cursors(tmp_path, store):
    """Ruling B: no previous sample, so no interval: requests and jobs are None, jobs not read."""
    cfg = config(tmp_path, store)
    f = Fake()
    (res,) = run(cfg, store, {"web1": f}, T0)
    assert res == obs.HostSample("web1", "sampled", "")
    (_, doc), = rows(store)  # fmt: skip
    assert doc["samples"] == 1 and doc["load_per_core_sum"] == 0.4
    assert doc["conns"] == {"80": 1} and doc["sessions_max"] == 1
    assert doc["requests_samples"] == 0 and doc["job_starts"] == 0 and doc["missing"] == {}
    assert observe.cursors(store, "web1") == {"access.log": (11, 500)}
    assert not any(c[0][0] == "journalctl" for c in f.calls)
    assert all(t <= 20.0 for _, t in f.calls)


def test_second_sample_within_15_min_counts_requests_and_jobs(tmp_path, store):
    """decision 0056 r5 positive control: a 5-minute interval keeps the counts."""
    cfg = config(tmp_path, store)
    run(cfg, store, {"web1": Fake()}, T0)
    t1 = T0 + timedelta(minutes=5)
    (res,) = run(cfg, store, {"web1": Fake(outputs("11 900 4 access.log\n", t1))}, t1)
    assert res.outcome == "sampled"
    (_, doc), = rows(store)  # fmt: skip
    assert doc["samples"] == 2 and doc["requests"] == {"access.log": 4}
    assert doc["requests_samples"] == 1 and doc["job_starts"] == 2  # one timer, one cron
    assert doc["job_seconds"] == 50.0 + 60.0
    assert observe.cursors(store, "web1") == {"access.log": (11, 900)}


def test_same_slot_folds_once(tmp_path, store):
    """decision 0056 r2: the same 5-minute slot twice folds once and sends nothing."""
    cfg = config(tmp_path, store)
    run(cfg, store, {"web1": Fake()}, T0)
    f = Fake()
    (res,) = run(cfg, store, {"web1": f}, T0 + timedelta(minutes=1))
    assert res == obs.HostSample("web1", "skipped", "already sampled in this slot")
    assert f.calls == [] and rows(store)[0][1]["samples"] == 1


def test_gap_over_15_min_discards_counts(tmp_path, store):
    """decision 0056 r5: counts dropped, cursors kept, load still folds, jobs not read."""
    cfg = config(tmp_path, store)
    run(cfg, store, {"web1": Fake()}, T0)
    t1 = T0 + timedelta(minutes=20)
    f = Fake(outputs("11 900 4 access.log\n", t1))
    (res,) = run(cfg, store, {"web1": f}, t1)
    assert res.outcome == "sampled"
    (_, doc), = rows(store)  # fmt: skip
    assert doc["samples"] == 2 and doc["load_per_core_sum"] == 0.8
    assert doc["requests_samples"] == 0 and doc["requests_total"] == 0
    assert doc["job_starts"] == 0 and doc["job_seconds"] == 0.0
    assert observe.cursors(store, "web1") == {"access.log": (11, 900)}
    assert not any(c[0][0] == "journalctl" for c in f.calls)


def test_unreachable_is_did_not_run_folds_nothing(tmp_path, store):
    """decision 0056 r7: nothing folded, last_error set, one ledger row per transition."""
    cfg = config(tmp_path, store)
    down = outputs()
    down[("cat", "/proc/loadavg")] = TargetUnreachable("web1", f"refused {IP} {CMD}")
    f = Fake(down)
    (res,) = run(cfg, store, {"web1": f}, T0)
    assert res == obs.HostSample("web1", "did_not_run", "unreachable")
    assert len(f.calls) == 1  # nothing more sent after the loss (host status included)
    assert rows(store) == [] and observe.host_state(store, "web1").last_error == "unreachable"
    assert kinds(store) == ["observe_failed"]
    run(cfg, store, {"web1": Fake(down)}, T0 + timedelta(minutes=5))
    assert kinds(store) == ["observe_failed"]
    (res,) = run(cfg, store, {"web1": Fake()}, T0 + timedelta(minutes=10))
    assert res.outcome == "sampled" and observe.host_state(store, "web1").last_error is None
    assert kinds(store) == ["observe_failed", "observe_recovered"]
    assert [r.payload for r in store.ledger() if r.kind.startswith("observe_")] == [
        {"host": "web1", "reason": "unreachable"},
        {"host": "web1"},
    ]
    run(cfg, store, {"web1": Fake()}, T0 + timedelta(minutes=15))
    assert kinds(store) == ["observe_failed", "observe_recovered"]


def test_missing_key_is_did_not_run(tmp_path, store):
    cfg = config(tmp_path, store)
    (res,) = obs.sample_all(cfg, store, lambda h, k: Fake(), (None, tmp_path), lambda: T0)
    assert res == obs.HostSample("web1", "did_not_run", "no key")
    assert kinds(store) == ["observe_failed"]


def test_paused_and_held_hosts_skipped(tmp_path, store):
    """decision 0056 r1: a paused (0033) or held (0026) host is skipped with that reason."""
    paused = {**HOST, "id": "web2", "addr": "192.0.2.12", "paused_until": "2026-11-28T00:00:00Z"}
    held = {**HOST, "id": "web3", "addr": "192.0.2.13"}
    cfg = config(tmp_path, store, [HOST, paused, held])
    store.ledger_append("change_started", "web3", {"host": "web3", "tag": "t1"})
    fakes = {h: Fake() for h in ("web1", "web2", "web3")}
    res = run(cfg, store, fakes, T0)
    assert [(r.host_id, r.outcome) for r in res] == [
        ("web1", "sampled"),
        ("web2", "skipped"),
        ("web3", "skipped"),
    ]
    assert "paused" in res[1].why and res[2].why == "host held (decision 0026)"
    assert fakes["web2"].calls == [] and fakes["web3"].calls == []
    assert observe.host_state(store, "web2") is None and observe.host_state(store, "web3") is None


def test_unapproved_host_is_sampled(tmp_path, store):
    """decision 0056 r1: approved or not."""
    web2 = {**HOST, "id": "web2", "addr": "192.0.2.12", "approved": True}
    cfg = config(tmp_path, store, [HOST, web2])
    assert [h.approved for h in cfg.hosts] == [False, True]
    res = run(cfg, store, {"web1": Fake(), "web2": Fake()}, T0)
    assert [r.outcome for r in res] == ["sampled", "sampled"]


def test_section_failure_counts_missing_others_fold(tmp_path, store):
    """decision 0056 r7: a failed section is counted in missing; a failed log read clears
    the stored cursors (Ruling H)."""
    cfg = config(tmp_path, store)
    run(cfg, store, {"web1": Fake()}, T0)
    t1 = T0 + timedelta(minutes=5)
    bad = outputs(at=t1)
    bad[("who",)] = ok("", rc=1)
    bad["logs"] = ok("", rc=2)
    (res,) = run(cfg, store, {"web1": Fake(bad)}, t1)
    assert res == obs.HostSample("web1", "sampled", "missing: requests, sessions")
    (_, doc), = rows(store)  # fmt: skip
    assert doc["missing"] == {"requests": 1, "sessions": 1}
    assert doc["samples"] == 2 and doc["sessions_sum"] == 1 and doc["load_per_core_sum"] == 0.8
    assert doc["job_starts"] == 2
    assert observe.cursors(store, "web1") == {}  # Ruling H: a failed log read clears them


def test_workers_bounded(tmp_path, store, monkeypatch):
    """decision 0056 r8: at most 8 hosts at once (and they do run at once)."""
    real_pool, sizes = obs.ThreadPoolExecutor, []

    def pool(*a, **kw):
        sizes.append(kw["max_workers"])
        return real_pool(*a, **kw)

    monkeypatch.setattr(obs, "ThreadPoolExecutor", pool)
    hosts = [{**HOST, "id": f"web{i:02d}", "addr": f"192.0.2.{20 + i}"} for i in range(20)]
    cfg = config(tmp_path, store, hosts)
    state = {"active": 0, "max": 0, "seen": set()}
    lock, full = threading.Lock(), threading.Event()

    class Slow(Fake):
        def __init__(self, hid):
            super().__init__()
            self.hid = hid

        def run(self, argv, **kw):
            with lock:
                first = self.hid not in state["seen"]
                state["seen"].add(self.hid)
                state["active"] += 1
                state["max"] = max(state["max"], state["active"])
                if state["active"] >= 8:
                    full.set()
            try:
                if first:
                    full.wait(5)
                return super().run(argv, **kw)
            finally:
                with lock:
                    state["active"] -= 1

    fakes = {h["id"]: Slow(h["id"]) for h in hosts}
    res = run(cfg, store, fakes, T0, workers=20)
    assert [r.host_id for r in res] == sorted(fakes) and {r.outcome for r in res} == {"sampled"}
    assert state["max"] == 8 and sizes == [8]  # 20 asked for, 8 given


def test_store_written_on_the_calling_thread_only(tmp_path, store, monkeypatch):
    main = threading.current_thread()
    seen: list[bool] = []
    real = obs.observe.record

    def spy(*a, **kw):
        seen.append(threading.current_thread() is main)
        return real(*a, **kw)

    monkeypatch.setattr(obs.observe, "record", spy)
    hosts = [{**HOST, "id": f"web{i}", "addr": f"192.0.2.{30 + i}"} for i in range(4)]
    cfg = config(tmp_path, store, hosts)
    run(cfg, store, {h["id"]: Fake() for h in hosts}, T0)
    assert seen == [True] * 4


def test_now_is_taken_when_the_host_is_sampled(tmp_path, store):
    """Ruling: the instant taken as the host's sampling starts is its slot and Sample.at."""
    cfg = config(tmp_path, store)
    times = iter([T0, T0 + timedelta(minutes=4, seconds=30)])
    obs.sample_all(cfg, store, lambda h, k: Fake(), (key_path(), None), lambda: next(times))
    st = observe.host_state(store, "web1")
    assert st.last_at == T0 + timedelta(minutes=4, seconds=30)
    assert st.last_slot == observe.slot_of(st.last_at)


def test_failed_logs_clear_cursors_so_no_long_interval_lands_in_one_hour(tmp_path, store):
    """Ruling H / 0056 r5: 12 failed log reads, then a good one counts nothing (first-seen);
    the next one counts only the lines appended since."""
    cfg = config(tmp_path, store)
    run(cfg, store, {"web1": Fake()}, T0)
    t = T0
    for _ in range(12):
        t += timedelta(minutes=5)
        bad = outputs(at=t)
        bad["logs"] = ok("", rc=2)
        run(cfg, store, {"web1": Fake(bad)}, t)
    t += timedelta(minutes=5)
    (res,) = run(cfg, store, {"web1": Fake(outputs("11 9000 - access.log\n", t))}, t)
    assert res == obs.HostSample("web1", "sampled", "")
    assert observe.cursors(store, "web1") == {"access.log": (11, 9000)}
    docs = [d for _, d in rows(store)]
    assert sum(d["requests_samples"] for d in docs) == 0
    assert sum(d["requests_total"] for d in docs) == 0
    t += timedelta(minutes=5)
    run(cfg, store, {"web1": Fake(outputs("11 9100 5 access.log\n", t))}, t)
    docs = [d for _, d in rows(store)]
    assert sum(d["requests_samples"] for d in docs) == 1
    assert sum(d["requests_total"] for d in docs) == 5


def test_host_with_no_access_logs_counts_a_real_zero(tmp_path, store):
    """Positive control for Ruling H: no logs at all is a counted zero, not a gap."""
    cfg = config(tmp_path, store)
    run(cfg, store, {"web1": Fake(outputs(""))}, T0)
    t1 = T0 + timedelta(minutes=5)
    run(cfg, store, {"web1": Fake(outputs("", t1))}, t1)
    (_, doc), = rows(store)  # fmt: skip
    assert doc["requests_samples"] == 1 and doc["requests_total"] == 0


def test_overlapping_passes_fold_once(tmp_path, store):
    """decision 0056 r2/r5: pass 2 reads the host's state, pass 1 then records it, and pass 2
    (same stale cursors, another slot) records nothing: the log lines are counted once."""
    cfg = config(tmp_path, store)
    run(cfg, store, {"web1": Fake()}, T0)
    t1, t2 = T0 + timedelta(minutes=5), T0 + timedelta(minutes=10)
    lines = "11 900 4 access.log\n"

    def make_second(host, key):  # called after pass 2 read prev and the cursors
        (first,) = run(cfg, store, {"web1": Fake(outputs(lines, t1))}, t1)
        assert first.outcome == "sampled"
        return Fake(outputs(lines, t2))

    (second,) = obs.sample_all(cfg, store, make_second, (key_path(), None), lambda: t2)
    assert second == obs.HostSample("web1", "skipped", "another pass recorded this host")
    (_, doc), = rows(store)  # fmt: skip
    assert doc["samples"] == 2 and doc["requests_total"] == 4
    assert observe.host_state(store, "web1").last_at == t1
    assert kinds(store) == []


def test_overlapping_failure_does_not_overwrite_a_newer_good_sample(tmp_path, store):
    cfg = config(tmp_path, store)
    run(cfg, store, {"web1": Fake()}, T0)
    t1, t2 = T0 + timedelta(minutes=5), T0 + timedelta(minutes=10)
    down = outputs()
    down[("cat", "/proc/loadavg")] = TargetUnreachable("web1", "down")

    def make_second(host, key):
        run(cfg, store, {"web1": Fake(outputs(at=t1))}, t1)
        return Fake(down)

    (second,) = obs.sample_all(cfg, store, make_second, (key_path(), None), lambda: t2)
    assert second == obs.HostSample("web1", "skipped", "another pass recorded this host")
    assert observe.host_state(store, "web1").last_error is None and kinds(store) == []


def test_skipped_slot_next_sample_uncounted(tmp_path, store):
    """decision 0056 r5: a 10-minute-old previous sample (one slot skipped) drops request counts;
    cursors advance and job seconds still fold (the job window keeps the 15-minute gap)."""
    cfg = config(tmp_path, store)
    run(cfg, store, {"web1": Fake()}, T0)
    t1 = T0 + timedelta(minutes=10)
    (res,) = run(cfg, store, {"web1": Fake(outputs("11 900 4 access.log\n", t1))}, t1)
    assert res.outcome == "sampled"
    (_, doc), = rows(store)  # fmt: skip
    assert doc["samples"] == 2 and doc["requests_samples"] == 0 and doc["requests_total"] == 0
    assert doc["job_starts"] == 2 and doc["job_seconds"] == 50.0 + 60.0
    assert observe.cursors(store, "web1") == {"access.log": (11, 900)}
    assert observe.host_state(store, "web1").last_at == t1


def test_overlapping_failing_passes_write_one_failed_row(tmp_path, store):
    """decision 0056 r7: two passes read the same prev and both fail; one observe_failed row and
    the second reports skipped."""
    cfg = config(tmp_path, store)
    run(cfg, store, {"web1": Fake()}, T0)
    t1, t2 = T0 + timedelta(minutes=5), T0 + timedelta(minutes=10)
    down = outputs()
    down[("cat", "/proc/loadavg")] = TargetUnreachable("web1", "down")

    def make_second(host, key):  # after pass 2 read prev: pass 1 fails the host first
        (first,) = run(cfg, store, {"web1": Fake(down)}, t1)
        assert first.outcome == "did_not_run"
        return Fake(down)

    (second,) = obs.sample_all(cfg, store, make_second, (key_path(), None), lambda: t2)
    assert second == obs.HostSample("web1", "skipped", "another pass recorded this host")
    assert kinds(store) == ["observe_failed"]


@pytest.mark.parametrize(
    ("gap", "counted"),
    [(timedelta(minutes=7, seconds=30), True), (timedelta(minutes=7, seconds=31), False)],
)
def test_count_gap_boundary(tmp_path, store, gap, counted):
    """decision 0056 r5: a previous sample exactly 7 min 30 s old still counts requests, one
    second older does not (cursors advance either way)."""
    assert obs.COUNT_GAP == timedelta(minutes=7, seconds=30)
    cfg = config(tmp_path, store)
    run(cfg, store, {"web1": Fake()}, T0)
    t1 = T0 + gap
    (res,) = run(cfg, store, {"web1": Fake(outputs("11 900 4 access.log\n", t1))}, t1)
    assert res.outcome == "sampled"
    (_, doc), = rows(store)  # fmt: skip
    assert doc["requests_samples"] == (1 if counted else 0)
    assert doc["requests_total"] == (4 if counted else 0)
    assert observe.cursors(store, "web1") == {"access.log": (11, 900)}


# --- host status (decision 0079 r1, r4) -------------------------------------------------


def hosts(store):
    return hstate.latest(store)[0]


def test_sampled_host_records_host_status_with_one_extra_call(tmp_path, store):
    """0079 r1: one extra `sh -c SCRIPT sh` call, 20 s cap; the row carries the sample's instant."""
    cfg = config(tmp_path, store)
    f = Fake()
    (res,) = run(cfg, store, {"web1": f}, T0)
    assert res == obs.HostSample("web1", "sampled", "")
    stat_calls = [c for c in f.calls if c[0] == ["sh", "-c", hoststat.SCRIPT, "sh"]]
    assert len(stat_calls) == 1 and stat_calls[0][1] == 20.0
    assert len(f.calls) == 7  # load, cores, listen, established, who, logs + host status
    h = hosts(store)["web1"]
    assert h.ok and h.why == "" and h.at == T0 and h.kernel == "6.1.0-28-amd64"
    assert {u.name for u in hstate.latest(store)[1]["web1"]} == {"shop.service", "report.timer"}


def test_host_status_read_failure_leaves_observation_sampled(tmp_path, store):
    """A failed host-status read never fails the observation sample, and keeps its why."""
    cfg = config(tmp_path, store)
    run(cfg, store, {"web1": Fake()}, T0)
    t1 = T0 + timedelta(minutes=5)
    bad = outputs(at=t1)
    bad["hoststat"] = ok("", rc=3)
    (res,) = run(cfg, store, {"web1": Fake(bad)}, t1)
    assert res == obs.HostSample("web1", "sampled", "")
    assert observe.host_state(store, "web1").last_at == t1
    h = hosts(store)["web1"]
    assert not h.ok and h.why == "rc 3" and h.at == t1
    assert h.kernel == "6.1.0-28-amd64"  # the previous metrics stay
    assert kinds(store) == []


def test_host_status_lost_connection_does_not_fail_the_observation(tmp_path, store):
    """The host is lost on the host-status call only: the observation sample stands."""
    cfg = config(tmp_path, store)
    down = outputs()
    down["hoststat"] = TargetUnreachable("web1", f"refused {IP}")
    (res,) = run(cfg, store, {"web1": Fake(down)}, T0)
    assert res == obs.HostSample("web1", "sampled", "")
    h = hosts(store)["web1"]
    assert not h.ok and h.why == "unreachable"


def test_host_status_unexpected_error_does_not_fail_the_observation(tmp_path, store):
    cfg = config(tmp_path, store)
    down = outputs()
    down["hoststat"] = RuntimeError(f"boom {IP} {CMD}")
    (res,) = run(cfg, store, {"web1": Fake(down)}, T0)
    assert res == obs.HostSample("web1", "sampled", "")
    h = hosts(store)["web1"]
    assert not h.ok and h.why == "read failed (RuntimeError)"


def test_observation_failure_still_records_good_host_status(tmp_path, store):
    """Every observation probe fails; the host status read is good and is recorded."""
    cfg = config(tmp_path, store)
    bad = outputs()
    for k in list(bad):
        if k != "hoststat":
            bad[k] = ok("", rc=1)
    (res,) = run(cfg, store, {"web1": Fake(bad)}, T0)
    assert res.outcome == "sampled" and res.why.startswith("missing: ")
    h = hosts(store)["web1"]
    assert h.ok and h.kernel == "6.1.0-28-amd64"


def test_worker_crash_records_host_status_failure(tmp_path, store, monkeypatch):
    cfg = config(tmp_path, store)

    def crash(*a, **kw):
        raise ValueError(f"{IP} {CMD}")

    monkeypatch.setattr(obs, "_read", crash)
    (res,) = run(cfg, store, {"web1": Fake()}, T0)
    assert res == obs.HostSample("web1", "did_not_run", "sample failed (ValueError)")
    h = hosts(store)["web1"]
    assert not h.ok and h.why == "sample failed (ValueError)"


def test_unreachable_records_host_status_unreachable(tmp_path, store):
    cfg = config(tmp_path, store)
    run(cfg, store, {"web1": Fake()}, T0)
    down = outputs()
    down[("cat", "/proc/loadavg")] = TargetUnreachable("web1", f"refused {IP}")
    t1 = T0 + timedelta(minutes=5)
    f = Fake(down)
    (res,) = run(cfg, store, {"web1": f}, t1)
    assert res == obs.HostSample("web1", "did_not_run", "unreachable")
    assert len(f.calls) == 1  # the host-status script is never sent after the loss
    h = hosts(store)["web1"]
    assert not h.ok and h.why == "unreachable" and h.at == t1
    assert h.kernel == "6.1.0-28-amd64"


def test_paused_held_and_no_key_hosts_record_why(tmp_path, store):
    """0079 r4: a skipped host is "not sampled" with its reason, never healthy."""
    paused = {**HOST, "id": "web2", "addr": "192.0.2.12", "paused_until": "2026-11-28T00:00:00Z"}
    held = {**HOST, "id": "web3", "addr": "192.0.2.13"}
    cfg = config(tmp_path, store, [HOST, paused, held])
    store.ledger_append("change_started", "web3", {"host": "web3", "tag": "t1"})
    fakes = {h: Fake() for h in ("web1", "web2", "web3")}
    run(cfg, store, fakes, T0)
    got = hosts(store)
    assert got["web1"].ok
    assert (got["web2"].ok, got["web2"].why, got["web2"].at) == (False, "paused", T0)
    assert (got["web3"].ok, got["web3"].why) == (False, "held")
    assert got["web2"].kernel is None  # never sampled: every metric unknown


def test_no_key_records_why(tmp_path, store):
    cfg = config(tmp_path, store)
    obs.sample_all(cfg, store, lambda h, k: Fake(), (None, tmp_path), lambda: T0)
    h = hosts(store)["web1"]
    assert (h.ok, h.why) == (False, "no key")


def test_runner_build_failure_records_why(tmp_path, store):
    cfg = config(tmp_path, store)

    def make(host, key):
        raise OSError(f"{IP}")

    (res,) = obs.sample_all(cfg, store, make, (key_path(), None), lambda: T0)
    assert res.why == "runner could not be built (OSError)"
    h = hosts(store)["web1"]
    assert (h.ok, h.why) == (False, "runner could not be built (OSError)")


def test_same_slot_and_other_pass_write_no_host_status(tmp_path, store, monkeypatch):
    cfg = config(tmp_path, store)
    run(cfg, store, {"web1": Fake()}, T0)
    before = hosts(store)["web1"]
    calls: list[tuple] = []
    monkeypatch.setattr(obs.hstat, "record", lambda *a: calls.append(a))
    monkeypatch.setattr(obs.hstat, "record_failure", lambda *a: calls.append(a))
    (res,) = run(cfg, store, {"web1": Fake()}, T0 + timedelta(minutes=1))
    assert res.why == obs.SAME_SLOT and calls == []
    t1, t2 = T0 + timedelta(minutes=5), T0 + timedelta(minutes=10)

    def make_second(host, key):  # pass 1 records the host after pass 2 read its state
        monkeypatch.undo()
        run(cfg, store, {"web1": Fake(outputs(at=t1))}, t1)
        monkeypatch.setattr(obs.hstat, "record", lambda *a: calls.append(a))
        monkeypatch.setattr(obs.hstat, "record_failure", lambda *a: calls.append(a))
        return Fake(outputs(at=t2))

    (second,) = obs.sample_all(cfg, store, make_second, (key_path(), None), lambda: t2)
    assert second.why == obs.OTHER_PASS and calls == []
    assert hosts(store)["web1"].at == t1 and before.at == T0


def test_host_status_write_error_is_reported_and_other_hosts_stored(
    tmp_path, store, monkeypatch, capsys
):
    """A failing host-status write (e.g. a busy database) never aborts the pass; it is
    reported by type only and the next pass retries."""
    web2 = {**HOST, "id": "web2", "addr": "192.0.2.12"}
    cfg = config(tmp_path, store, [HOST, web2])
    real = obs.hstat.record

    def flaky(store_, host_id, at, stat):
        if host_id == "web1":
            raise RuntimeError(f"database is locked {IP}")
        return real(store_, host_id, at, stat)

    monkeypatch.setattr(obs.hstat, "record", flaky)
    res = run(cfg, store, {"web1": Fake(), "web2": Fake()}, T0)
    assert [(r.host_id, r.outcome, r.why) for r in res] == [
        ("web1", "sampled", ""),
        ("web2", "sampled", ""),
    ]
    assert "web1" not in hosts(store) and hosts(store)["web2"].ok
    err = capsys.readouterr().err
    assert "web1" in err and "RuntimeError" in err and IP not in err


def test_host_status_written_on_the_calling_thread_outside_the_observe_write(
    tmp_path, store, monkeypatch
):
    main = threading.current_thread()
    seen: list[tuple[bool, bool]] = []
    inside = {"on": False}
    real_rec, real_stat = obs.observe.record, obs.hstat.record

    def rec(*a, **kw):
        inside["on"] = True
        try:
            return real_rec(*a, **kw)
        finally:
            inside["on"] = False

    def stat(*a, **kw):
        seen.append((threading.current_thread() is main, inside["on"]))
        return real_stat(*a, **kw)

    monkeypatch.setattr(obs.observe, "record", rec)
    monkeypatch.setattr(obs.hstat, "record", stat)
    hosts_ = [{**HOST, "id": f"web{i}", "addr": f"192.0.2.{30 + i}"} for i in range(3)]
    cfg = config(tmp_path, store, hosts_)
    run(cfg, store, {h["id"]: Fake() for h in hosts_}, T0)
    assert seen == [(True, False)] * 3


def test_sentinels_never_reach_host_status_rows(tmp_path, store):
    cfg = config(tmp_path, store)
    down = outputs()
    down["hoststat"] = RuntimeError(f"{IP} {USER} {URL} {CMD}")
    run(cfg, store, {"web1": Fake(down)}, T0)
    with store.transaction() as c:
        dump = repr(c.execute("SELECT * FROM hoststat_hosts").fetchall())
    for s in (IP, USER, URL, CMD):
        assert s not in dump
