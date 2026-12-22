# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Host status storage: latest snapshot, latest units, 24 h restart ring (decision 0079 r5)."""

import sqlite3
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from autohotfix.observe import hoststat as parser
from autohotfix.observe.hoststat import HostStat, UnitStat
from autohotfix.state import hoststat
from autohotfix.state.readonly import open_read_only
from autohotfix.state.store import Store
from tests.observe.test_hoststat import _svc, _text, _timer

H = "web-01"
AT = datetime(2026, 12, 4, 12, 0, tzinfo=UTC)
MIN5 = timedelta(minutes=5)


def _unit(name="shop.service", **kw) -> UnitStat:
    base = {
        "name": name,
        "kind": "timer" if name.endswith(".timer") else "service",
        "active": "active",
        "sub": "running",
        "result": "success",
        "unit_file": "enabled",
        "restarts": 0,
        "memory": 1048576,
        "since_us": int(AT.timestamp() * 1e6) - 3_000_000_000,
        "triggered": False,
        "last_us": None,
        "next_us": None,
    }
    base.update(kw)
    return UnitStat(**base)


def _host(units=(), **kw) -> HostStat:
    base = {
        "cpu_busy": 100,
        "cpu_total": 1000,
        "mem_total": 2_000_000,
        "mem_available": 500_000,
        "load1": 2.0,
        "cores": 4,
        "uptime_s": 3600.0,
        "kernel": "6.1.0-28-amd64",
        "distro": "debian 12",
        "virt": "lxc",
        "reboot_required": False,
        "units": tuple(units) if units else (_unit(),),
        "missing": (),
    }
    base.update(kw)
    return HostStat(**base)


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "state.db")
    yield s
    s.close()


def _units(store, host=H):
    return {u.name: u for u in hoststat.latest(store)[1].get(host, [])}


def test_round_trip_one_host(store):
    """decision 0079 r5: record then latest gives the host snapshot and its units."""
    timer = _unit(
        "report.timer",
        sub="waiting",
        memory=None,
        last_us=int(AT.timestamp() * 1e6) - 3_600_000_000,
        next_us=int(AT.timestamp() * 1e6) + 3_600_000_000,
        count=1,
    )
    hoststat.record(store, H, AT, _host([_unit(), timer], reboot_required=True))
    hosts, units = hoststat.latest(store)
    assert set(hosts) == {H}
    h = hosts[H]
    assert h.host_id == H and h.at == AT and h.ok is True and h.why == ""
    assert h.cpu_pct is None  # first sample: no previous /proc/stat
    assert h.ram_total == 2_000_000 and h.ram_used == 1_500_000
    assert h.ram_pct == pytest.approx(75.0)
    assert h.load_per_core == pytest.approx(0.5)
    assert h.uptime_s == 3600.0 and h.kernel == "6.1.0-28-amd64" and h.distro == "debian 12"
    assert h.virt == "lxc" and h.reboot_required is True
    assert h.truncated is False and h.missing == ()
    by = {u.name: u for u in units[H]}
    shop = by["shop.service"]
    assert shop.host_id == H and shop.kind == "service" and shop.active == "active"
    assert shop.sub == "running" and shop.result == "success" and shop.unit_file == "enabled"
    assert shop.restarts_24h == 0 and shop.memory == 1048576 and shop.count == 1
    assert shop.since_s == pytest.approx(3000.0)  # entered 3000 s before the sample
    assert shop.last is None and shop.next is None and shop.triggered is False
    assert shop.busy_samples == 0
    t = by["report.timer"]
    assert t.last == AT - timedelta(hours=1) and t.next == AT + timedelta(hours=1)
    assert t.memory is None


def test_truncated_and_missing_are_kept(store):
    """decision 0079 r1, r5: "units: truncated" and the unknown sections reach the snapshot."""
    hoststat.record(
        store,
        H,
        AT,
        _host(truncated=True, missing=("mem", "virt"), mem_total=None, mem_available=None),
    )
    h = hoststat.latest(store)[0][H]
    assert h.truncated is True and h.missing == ("mem", "virt")
    assert h.ram_pct is None and h.ram_used is None


def test_cpu_pct_from_previous_sample(store):
    """decision 0079 r5: CPU % is the busy share of the delta against the previous sample."""
    hoststat.record(store, H, AT, _host(cpu_busy=100, cpu_total=1000))
    assert hoststat.latest(store)[0][H].cpu_pct is None
    hoststat.record(store, H, AT + MIN5, _host(cpu_busy=400, cpu_total=2000))
    assert hoststat.latest(store)[0][H].cpu_pct == pytest.approx(30.0)


def test_cpu_pct_none_without_a_positive_delta_or_fields(store):
    """decision 0079 r5 (review focus 5): no division by zero, no 0 % from a missing read."""
    hoststat.record(store, H, AT, _host(cpu_busy=100, cpu_total=1000))
    hoststat.record(store, H, AT + MIN5, _host(cpu_busy=100, cpu_total=1000))
    assert hoststat.latest(store)[0][H].cpu_pct is None
    hoststat.record(store, H, AT + 2 * MIN5, _host(cpu_busy=None, cpu_total=None))
    assert hoststat.latest(store)[0][H].cpu_pct is None
    # the previous sample lacked the fields: still none
    hoststat.record(store, H, AT + 3 * MIN5, _host(cpu_busy=500, cpu_total=3000))
    assert hoststat.latest(store)[0][H].cpu_pct is None
    hoststat.record(store, H, AT + 4 * MIN5, _host(cpu_busy=600, cpu_total=2000))  # reboot
    assert hoststat.latest(store)[0][H].cpu_pct is None


@pytest.mark.parametrize("total", [None, 0])
def test_ram_pct_none_without_mem_total(store, total):
    """decision 0079 r5: a missing or zero MemTotal shows `–`."""
    hoststat.record(store, H, AT, _host(mem_total=total))
    h = hoststat.latest(store)[0][H]
    assert h.ram_pct is None and h.ram_used is None


def test_load_per_core_none_without_cores(store):
    """decision 0079 r5: load/cores needs both."""
    hoststat.record(store, H, AT, _host(cores=None))
    assert hoststat.latest(store)[0][H].load_per_core is None
    hoststat.record(store, H, AT + MIN5, _host(load1=None))
    assert hoststat.latest(store)[0][H].load_per_core is None


def test_restart_deltas_and_drop(store):
    """decision 0079 r4, r5: NRestarts 2 -> 5 adds 3; 5 -> 0 adds 0, never -5."""
    hoststat.record(store, H, AT, _host([_unit(restarts=2)]))
    assert _units(store)["shop.service"].restarts_24h == 0  # first sample: no delta
    hoststat.record(store, H, AT + MIN5, _host([_unit(restarts=5)]))
    assert _units(store)["shop.service"].restarts_24h == 3
    hoststat.record(store, H, AT + 2 * MIN5, _host([_unit(restarts=0)]))
    assert _units(store)["shop.service"].restarts_24h == 3
    hoststat.record(store, H, AT + 3 * MIN5, _host([_unit(restarts=1)]))
    assert _units(store)["shop.service"].restarts_24h == 4


def test_restart_unknown_counter_adds_nothing(store):
    """decision 0079 r4: an old systemd without NRestarts gives no delta."""
    hoststat.record(store, H, AT, _host([_unit(restarts=None)]))
    hoststat.record(store, H, AT + MIN5, _host([_unit(restarts=4)]))
    assert _units(store)["shop.service"].restarts_24h == 0
    hoststat.record(store, H, AT + 2 * MIN5, _host([_unit(restarts=None)]))
    hoststat.record(store, H, AT + 3 * MIN5, _host([_unit(restarts=6)]))
    assert _units(store)["shop.service"].restarts_24h == 0


def test_restart_ring_sums_24h_only(store):
    """decision 0079 r5: an entry older than 24 h is gone after the next sample."""
    hoststat.record(store, H, AT, _host([_unit(restarts=0)]))
    hoststat.record(store, H, AT + MIN5, _host([_unit(restarts=2)]))  # +2 at AT+5m
    t = AT + timedelta(hours=23)
    hoststat.record(store, H, t, _host([_unit(restarts=3)]))  # +1 at AT+23h
    assert _units(store)["shop.service"].restarts_24h == 3
    t = AT + timedelta(hours=25)
    hoststat.record(store, H, t, _host([_unit(restarts=3)]))
    assert _units(store)["shop.service"].restarts_24h == 1
    with store.transaction() as c:
        ats = [r[0] for r in c.execute("SELECT at FROM hoststat_restarts")]
    assert len(ats) == 1  # the 25 h old entry was deleted, not merely ignored


def test_ring_prune_reaches_other_hosts(store):
    """decision 0079 r5: entries older than 24 h are deleted at sample time, any host."""
    hoststat.record(store, "db-01", AT, _host([_unit(restarts=0)]))
    hoststat.record(store, "db-01", AT + MIN5, _host([_unit(restarts=1)]))
    hoststat.record(store, H, AT + timedelta(hours=25), _host())
    with store.transaction() as c:
        assert c.execute("SELECT count(*) FROM hoststat_restarts").fetchone()[0] == 0


def test_template_count_change_records_no_restart(store):
    """decision 0079 r4: instance churn in a collapsed template is not restarts."""
    tmpl = "vpn@….service"
    hoststat.record(store, H, AT, _host([_unit(tmpl, restarts=1, count=2)]))
    hoststat.record(store, H, AT + MIN5, _host([_unit(tmpl, restarts=4, count=3)]))
    assert _units(store)[tmpl].restarts_24h == 0
    hoststat.record(store, H, AT + 2 * MIN5, _host([_unit(tmpl, restarts=6, count=3)]))
    assert _units(store)[tmpl].restarts_24h == 2
    assert _units(store)[tmpl].count == 3


def test_absent_unit_deleted_and_returns_fresh(store):
    """decision 0079 r4, r5: a unit missing from the next sample is deleted; when it comes
    back it starts fresh (no delta against the old counter, no old ring entries)."""
    two = [_unit(restarts=1), _unit("other.service", restarts=0)]
    hoststat.record(store, H, AT, _host(two))
    hoststat.record(store, H, AT + MIN5, _host([_unit(restarts=4), _unit("other.service")]))
    assert _units(store)["shop.service"].restarts_24h == 3
    hoststat.record(store, H, AT + 2 * MIN5, _host([_unit("other.service")]))
    assert set(_units(store)) == {"other.service"}
    hoststat.record(store, H, AT + 3 * MIN5, _host([_unit(restarts=9), _unit("other.service")]))
    assert _units(store)["shop.service"].restarts_24h == 0


def test_units_are_per_host(store):
    """decision 0079 r5: one host's sample never deletes another host's units."""
    hoststat.record(store, H, AT, _host([_unit("shop.service")]))
    hoststat.record(store, "db-01", AT, _host([_unit("pg.service")]))
    units = hoststat.latest(store)[1]
    assert [u.name for u in units[H]] == ["shop.service"]
    assert [u.name for u in units["db-01"]] == ["pg.service"]


def test_busy_samples_counter(store):
    """decision 0079 r4, r5: consecutive activating/reloading samples count; any other resets."""
    seq = [
        ("activating", 1),
        ("reloading", 2),
        ("activating", 3),
        ("active", 0),
        ("activating", 1),
        ("failed", 0),
        ("reloading", 1),
    ]
    for i, (state, want) in enumerate(seq):
        hoststat.record(store, H, AT + i * MIN5, _host([_unit(active=state)]))
        assert _units(store)["shop.service"].busy_samples == want, (i, state)


def test_record_failure_keeps_previous_snapshot(store):
    """decision 0079 r4, r5: a failed read keeps the last data but the host is not ok."""
    hoststat.record(store, H, AT, _host([_unit(restarts=1)], reboot_required=True))
    hoststat.record(store, H, AT + MIN5, _host([_unit(restarts=2)], reboot_required=True))
    before_hosts, before_units = hoststat.latest(store)
    hoststat.record_failure(store, H, AT + 2 * MIN5, "unreachable")
    hosts, units = hoststat.latest(store)
    h = hosts[H]
    assert h.ok is False and h.why == "unreachable"
    want = replace(before_hosts[H], ok=False, why="unreachable", at=h.at)
    assert h == want
    # the units are kept; only their sample time follows the host row (fix wave 1)
    assert units[H] == [replace(u, sampled_at=h.at) for u in before_units[H]]
    # the next good sample deltas against the kept counters
    hoststat.record(store, H, AT + 3 * MIN5, _host([_unit(restarts=5)]))
    h = hoststat.latest(store)[0][H]
    assert h.ok is True and h.why == ""
    assert _units(store)["shop.service"].restarts_24h == 4


def test_units_carry_their_host_sample_time(store):
    """Fix wave 1: each unit carries its host snapshot's `at`, what overdue is judged at."""
    hoststat.record(store, H, AT, _host([_unit()]))
    hosts, units = hoststat.latest(store)
    assert [u.sampled_at for u in units[H]] == [hosts[H].at] == [AT]


def test_record_failure_for_a_host_never_sampled(store):
    """decision 0079 r4: a host never sampled gets a not-ok row with every metric unknown."""
    hoststat.record_failure(store, "db-01", AT, "sample failed: timeout")
    hosts, units = hoststat.latest(store)
    h = hosts["db-01"]
    assert h.ok is False and h.why == "sample failed: timeout" and h.at == AT
    for f in ("cpu_pct", "ram_pct", "ram_used", "ram_total", "load_per_core", "uptime_s",
              "kernel", "distro", "virt"):  # fmt: skip
        assert getattr(h, f) is None, f
    assert h.reboot_required is False and h.truncated is False and h.missing == ()
    assert units.get("db-01", []) == []


def test_naive_time_refused(store):
    """decision 0079 r5: stored times are UTC; a naive time is a caller bug."""
    with pytest.raises(ValueError):
        hoststat.record(store, H, datetime(2026, 12, 4, 12, 0), _host())
    with pytest.raises(ValueError):
        hoststat.record_failure(store, H, datetime(2026, 12, 4, 12, 0), "x")


def test_record_is_one_transaction(store, monkeypatch):
    """decision 0079 r5: a failure mid-record leaves the previous state whole."""
    hoststat.record(store, H, AT, _host([_unit(restarts=1)]))
    before = hoststat.latest(store)
    real = hoststat._write_unit

    def boom(c, host_id, at, u, *rest):
        if u.name == "bad.service":
            raise ValueError("boom")
        return real(c, host_id, at, u, *rest)

    monkeypatch.setattr(hoststat, "_write_unit", boom)
    with pytest.raises(ValueError, match="boom"):
        units = [_unit(restarts=3), _unit("bad.service")]
        hoststat.record(store, H, AT + MIN5, _host(units, cpu_busy=500, cpu_total=2000))
    assert hoststat.latest(store) == before


def test_latest_reads_through_a_read_only_store(tmp_path):
    """decision 0079 r8: the board reads the snapshot without writing."""
    p = tmp_path / "state.db"
    s = Store(p)
    hoststat.record(s, H, AT, _host())
    s.close()
    ro = open_read_only(p)
    try:
        hosts, units = hoststat.latest(ro)
        assert H in hosts and units[H][0].name == "shop.service"
    finally:
        ro.close()


def test_sentinel_instance_names_never_stored(tmp_path):
    """decision 0079 r2: the Task 2 sentinel fixture, recorded, leaves no instance name in any
    table."""
    blocks = [
        _svc("vpn@192.0.2.7.service"),
        _svc("bar@alice@example.com.service"),
        _svc("x@-dev-disk-by\\x2duuid-1234.service"),
        _timer("t@192.0.2.7.timer", "t@192.0.2.7.service"),
    ]
    units = (
        "vpn@192.0.2.7.service loaded active running V\n"
        "bar@alice@example.com.service loaded active running B\n"
        "x@-dev-disk-by\\x2duuid-1234.service loaded active running X"
    )
    p = tmp_path / "state.db"
    s = Store(p)
    stat = parser.parse(_text(blocks, units=units))
    hoststat.record(s, H, AT, stat)
    hoststat.record(s, H, AT + MIN5, stat)
    s.close()
    c = sqlite3.connect(p)
    try:
        dump = "\n".join(c.iterdump())
        tables = [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        rows = [repr(c.execute(f'SELECT * FROM "{t}"').fetchall()) for t in tables]
    finally:
        c.close()
    assert "vpn@….service" in dump  # the premise: the units were stored
    for blob in [dump, *rows]:
        for sentinel in ("192.0.2.7", "alice", "example.com", "x2duuid", "1234"):
            assert sentinel not in blob


@pytest.mark.parametrize("section", ["units", "show"])
def test_missing_units_read_leaves_units_and_ring(store, section):
    """decision 0079 r1, r5: a failed units read is unknown, not "every unit gone": the stored
    units and their ring stay as they were; the host metrics still update."""
    hoststat.record(store, H, AT, _host([_unit(restarts=1, active="activating")]))
    hoststat.record(store, H, AT + MIN5, _host([_unit(restarts=4, active="activating")]))
    before = _units(store)
    hoststat.record(
        store, H, AT + 2 * MIN5, _host([_unit("x.service")], missing=(section,), kernel="6.2")
    )
    after = AT + 2 * MIN5
    assert _units(store) == {k: replace(u, sampled_at=after) for k, u in before.items()}
    assert before["shop.service"].restarts_24h == 3 and before["shop.service"].busy_samples == 2
    h = hoststat.latest(store)[0][H]
    assert h.kernel == "6.2" and h.missing == (section,) and h.ok is True
    hoststat.record(store, H, AT + 3 * MIN5, _host([_unit(restarts=5)]))
    assert _units(store)["shop.service"].restarts_24h == 4  # deltas against the kept counter


def test_truncated_sample_keeps_absent_units(store):
    """decision 0079 r1, r5: units past the cap are unknown, not deleted; present ones update."""
    hoststat.record(store, H, AT, _host([_unit(restarts=0), _unit("tail.service", restarts=0)]))
    hoststat.record(
        store, H, AT + MIN5, _host([_unit(restarts=1), _unit("tail.service", restarts=2)])
    )
    hoststat.record(store, H, AT + 2 * MIN5, _host([_unit(restarts=3)], truncated=True))
    units = _units(store)
    assert set(units) == {"shop.service", "tail.service"}
    assert units["shop.service"].restarts_24h == 3 and units["tail.service"].restarts_24h == 2
