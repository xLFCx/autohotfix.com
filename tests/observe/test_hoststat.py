# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Host status and units parser, appliance side (decision 0079 r1, r2, r3)."""

from autohotfix.inventory.probes import Section
from autohotfix.observe import hoststat
from autohotfix.target.runner import FakeRunner, Result, TargetUnreachable

ARGV = ["sh", "-c", hoststat.SCRIPT, "sh"]

SECTIONS = {
    "stat": "cpu  100 0 50 800 50 0 0 0 0 0",
    "mem": "MemTotal:        2048000 kB\nMemAvailable:    1024000 kB",
    "load": "0.50 0.40 0.30 1/200 12345",
    "cores": "4",
    "uptime": "3600.25 7000.00",
    "kernel": "6.1.0-28-amd64",
    "os": "debian 12",
    "virt": "lxc",
    "reboot": "yes",
    "units": "shop.service loaded active running Shop\nreport.timer loaded active waiting Report",
    "show": "",
    "cap": "complete",
}


def _block(**props: str) -> str:
    return "\n".join(f"{k}={v}" for k, v in props.items())


def _svc(name, active="active", sub="running", result="success", **kw):
    props = {
        "Id": name,
        "ActiveState": active,
        "SubState": sub,
        "Result": result,
        "NRestarts": "0",
        "MemoryCurrent": "1048576",
        "ActiveEnterTimestamp": "Fri 2026-12-04 09:00:00 UTC",
        "UnitFileState": "enabled",
        "TriggeredBy": "",
    }
    props.update(kw)
    return _block(**props)


def _timer(name, unit, **kw):
    props = {
        "Id": name,
        "Unit": unit,
        "ActiveState": "active",
        "SubState": "waiting",
        "Result": "success",
        "UnitFileState": "enabled",
        "TriggeredBy": "",
        "ActiveEnterTimestamp": "Fri 2026-12-04 08:00:00 UTC",
        "LastTriggerUSec": "Fri 2026-12-04 10:00:00 UTC",
        "NextElapseUSecRealtime": "Fri 2026-12-04 11:00:00 UTC",
    }
    props.update(kw)
    return _block(**props)


def _text(blocks=None, **over):
    sec = dict(SECTIONS)
    if blocks is None:
        blocks = [_svc("shop.service"), _timer("report.timer", "report.service")]
    sec["show"] = "\n\n".join(blocks)
    sec.update(over)
    return "".join(f"@@{k}\n{v}\n" if v else f"@@{k}\n" for k, v in sec.items())


def _by_name(hs):
    return {u.name: u for u in hs.units}


def test_cut_instance():
    """decision 0079 r2: the instance is cut at the first @."""
    assert hoststat.cut_instance("vpn@alice.service") == "vpn@….service"
    assert hoststat.cut_instance("getty@tty1.service") == "getty@….service"
    assert hoststat.cut_instance("shop.service") == "shop.service"
    assert hoststat.cut_instance("a@b@c.timer") == "a@….timer"
    assert hoststat.cut_instance("vpn@192.0.2.7.service") == "vpn@….service"
    assert hoststat.cut_instance("bar@alice@example.com.service") == "bar@….service"


def test_parse_full_fixture():
    """decision 0079 r1, r5: every resource section parses; busy = total - idle - iowait."""
    hs = hoststat.parse(_text())
    assert hs.missing == ()
    assert hs.cpu_total == 1000 and hs.cpu_busy == 150
    assert hs.mem_total == 2048000 * 1024 and hs.mem_available == 1024000 * 1024
    assert hs.load1 == 0.5 and hs.cores == 4 and hs.uptime_s == 3600.25
    assert hs.kernel == "6.1.0-28-amd64" and hs.distro == "debian 12"
    assert hs.virt == "lxc" and hs.reboot_required is True and hs.truncated is False
    assert hoststat.parse(_text(virt="kvm")).virt == "vm"
    assert hoststat.parse(_text(virt="none")).virt == "host"
    assert hoststat.parse(_text(reboot="no")).reboot_required is False


def test_unit_fields():
    """decision 0079 r1: the show properties land in UnitStat."""
    u = _by_name(hoststat.parse(_text()))
    shop = u["shop.service"]
    assert (shop.kind, shop.active, shop.sub, shop.result) == (
        "service",
        "active",
        "running",
        "success",
    )
    assert shop.unit_file == "enabled" and shop.restarts == 0 and shop.memory == 1048576
    assert shop.since_us == 1796374800 * 1_000_000 and shop.triggered is False and shop.count == 1
    t = u["report.timer"]
    assert t.kind == "timer" and t.restarts is None and t.memory is None
    assert t.last_us == 1796378400 * 1_000_000 and t.next_us == 1796382000 * 1_000_000


def test_units_parse_and_collapse():
    """decision 0079 r2: instances collapse into one unit, count = N, worst state kept."""
    blocks = [
        _svc("vpn@a.service"),
        _svc("vpn@b.service", active="failed", sub="failed", result="exit-code"),
        _svc("vpn@c.service"),
    ]
    hs = hoststat.parse(_text(blocks))
    (u,) = hs.units
    assert u.name == "vpn@….service" and u.count == 3
    assert u.active == "failed" and u.result == "exit-code"


def test_collapse_order_activating_beats_inactive():
    """decision 0079 r4: activating/reloading rank above inactive, below failed."""
    blocks = [
        _svc("w@a.service", active="inactive", sub="dead", TriggeredBy=""),
        _svc("w@b.service", active="activating", sub="start"),
        _svc("w@c.service"),
    ]
    (u,) = hoststat.parse(_text(blocks)).units
    assert u.active == "activating" and u.count == 3


def test_sentinels_never_survive():
    """decision 0079 r2: instance names reach nothing the parser returns."""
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
    out = repr(hoststat.parse(_text(blocks, units=units)))
    for s in ("192.0.2.7", "alice", "example.com", "x2duuid", "1234"):
        assert s not in out


def test_memory_not_set_is_none():
    """decision 0079 r1 (review focus 3): MemoryCurrent=[not set] is unknown."""
    hs = hoststat.parse(_text([_svc("shop.service", MemoryCurrent="[not set]")]))
    assert hs.units[0].memory is None and hs.missing == ()
    hs = hoststat.parse(_text([_svc("shop.service", MemoryCurrent="18446744073709551615")]))
    assert hs.units[0].memory is None


def test_missing_nrestarts_is_none():
    """decision 0079 r1: an old systemd without NRestarts gives None, not 0."""
    block = "\n".join(ln for ln in _svc("shop.service").splitlines() if "NRestarts" not in ln)
    assert hoststat.parse(_text([block])).units[0].restarts is None


def test_timer_never_ran():
    """decision 0079 r1: LastTriggerUSec n/a or 0 is unknown."""
    t = hoststat.parse(_text([_timer("report.timer", "report.service", LastTriggerUSec="n/a")]))
    assert t.units[0].last_us is None
    t = hoststat.parse(_text([_timer("report.timer", "report.service", LastTriggerUSec="0")]))
    assert t.units[0].last_us is None
    t = hoststat.parse(_text([_timer("report.timer", "report.service", LastTriggerUSec="")]))
    assert t.units[0].last_us is None
    t = hoststat.parse(_text([_timer("report.timer", "report.service", LastTriggerUSec="@1700")]))
    assert t.units[0].last_us == 1700 * 1_000_000


def test_failed_unit_bullet():
    """decision 0079 r1: list-units may prefix a failed unit with a bullet."""
    units = "● shop.service loaded failed failed Shop\nreport.timer loaded active waiting R"
    blocks = [_svc("shop.service", active="failed", sub="failed", result="exit-code")]
    hs = hoststat.parse(_text(blocks, units=units))
    assert hs.missing == () and hs.units[0].active == "failed"


def test_empty_units_section_is_unknown():
    """decision 0079 r1: no systemd -> empty units section -> unknown, not 'no units'."""
    hs = hoststat.parse(_text([], units=""))
    assert hs.units == () and "units" in hs.missing


def test_garbage_in_one_section_only_fails_it():
    """decision 0079 r1: an unparsable section is unknown; the others still parse."""
    hs = hoststat.parse(_text(mem="MemTotal: lots"))
    assert hs.mem_total is None and hs.mem_available is None and hs.missing == ("mem",)
    assert hs.load1 == 0.5 and hs.units
    hs = hoststat.parse(_text(stat="cpu x y z"))
    assert hs.cpu_busy is None and hs.cpu_total is None and hs.missing == ("stat",)
    hs = hoststat.parse(_text(show="garbage without equals"))
    assert hs.units == () and hs.missing == ("show",) and hs.kernel == "6.1.0-28-amd64"
    hs = hoststat.parse(_text(virt="unknown", reboot="maybe", cores="0"))
    assert hs.virt is None and hs.cores is None and not hs.reboot_required
    assert set(hs.missing) == {"virt", "reboot", "cores"}


def test_garbage_never_in_missing_text():
    """decision 0056 r3 / 0079 r2: missing holds section names only, never raw text."""
    hs = hoststat.parse(_text(mem="SECRET-LINE", kernel="SECRET two words"))
    assert "SECRET" not in repr(hs)


def test_missing_header_is_missing():
    """decision 0079 r1: a section whose header never came is unknown."""
    text = _text().replace("@@uptime\n3600.25 7000.00\n", "")
    hs = hoststat.parse(text)
    assert hs.uptime_s is None and hs.missing == ("uptime",)


def test_mem_total_zero_kept_as_zero():
    """decision 0079 r5: MemTotal 0 is a reading (the page shows -), not a parse failure."""
    hs = hoststat.parse(_text(mem="MemTotal: 0 kB\nMemAvailable: 0 kB"))
    assert hs.mem_total == 0 and hs.missing == ()


def test_timer_result_from_activated_service():
    """decision 0079 r4 (ruling R1): a timer's result is its activated service's Result."""
    blocks = [
        _timer("report.timer", "report.service"),
        _svc(
            "report.service",
            active="inactive",
            sub="dead",
            result="exit-code",
            TriggeredBy="report.timer",
        ),
    ]
    u = _by_name(hoststat.parse(_text(blocks)))
    assert u["report.timer"].result == "exit-code"


def test_timer_result_own_when_service_absent():
    """decision 0079 r4: without the service in the output, the timer's own Result counts."""
    blocks = [_timer("report.timer", "report.service", Result="resources")]
    assert hoststat.parse(_text(blocks)).units[0].result == "resources"


def test_workers_only():
    """decision 0079 r3: triggered inactive services are read but are not workers."""
    blocks = [
        _svc("shop.service"),
        _timer("report.timer", "report.service"),
        _svc("report.service", active="inactive", sub="dead", TriggeredBy="report.timer"),
        _svc("shop-idle.service", active="inactive", sub="dead"),
        _svc("off.service", active="inactive", sub="dead", UnitFileState="disabled"),
        _svc("static.service", active="inactive", sub="dead", UnitFileState="static"),
        _svc(
            "boom.service",
            active="failed",
            sub="failed",
            result="exit-code",
            UnitFileState="disabled",
        ),
        _svc("web.service", active="activating", sub="start", TriggeredBy="web.socket"),
    ]
    names = set(_by_name(hoststat.parse(_text(blocks))))
    assert names == {
        "shop.service",
        "report.timer",
        "shop-idle.service",
        "boom.service",
        "web.service",
    }
    assert _by_name(hoststat.parse(_text(blocks)))["web.service"].triggered is True


def test_truncated_flag():
    """decision 0079 r1: the cap marker becomes HostStat.truncated."""
    assert hoststat.parse(_text(cap="truncated")).truncated is True
    hs = hoststat.parse(_text(cap="what"))
    assert hs.truncated is False and "cap" in hs.missing


def test_invalid_unit_id_skipped():
    """decision 0079 r2: a block whose Id is not a unit name is never stored."""
    blocks = [_svc("<script>x</script>.service"), _svc("shop.service")]
    hs = hoststat.parse(_text(blocks))
    assert [u.name for u in hs.units] == ["shop.service"] and "script" not in repr(hs)


def _fake(outcome):
    return FakeRunner([(ARGV, None, outcome)])


def test_read_one_call():
    """decision 0079 r1: exactly one sh -c call with the constant script, 20 s timeout."""
    r = _fake(Result(0, _text().encode(), b"", False, False))
    sec = hoststat.read(r)
    r.assert_done()
    assert len(r.calls) == 1 and r.calls[0].argv == ARGV and r.calls[0].timeout == 20.0
    assert r.calls[0].input is None
    assert sec.ok and isinstance(sec.data, hoststat.HostStat)


def test_read_failures():
    """decision 0079 r4: unreachable, timeout, overflow, rc and no sections are failures."""
    sec = hoststat.read(_fake(TargetUnreachable("web-01", "down")))
    assert sec == Section(False, None, "unreachable")
    sec = hoststat.read(_fake(Result(-1, b"", b"", True, False)))
    assert not sec.ok and sec.why == "timed out"
    sec = hoststat.read(_fake(Result(0, b"", b"", False, True)))
    assert not sec.ok and sec.why == "output larger than the cap"
    sec = hoststat.read(_fake(Result(2, b"SECRET", b"SECRET", False, False)))
    assert not sec.ok and sec.why == "rc 2"
    sec = hoststat.read(_fake(Result(0, b"SECRET only\n", b"", False, False)))
    assert not sec.ok and sec.why == "no sections" and "SECRET" not in repr(sec)


def test_script_is_constant_and_read_only():
    """decision 0079 r1: the script is a fixed string using only the listed reads."""
    s = hoststat.SCRIPT
    for word in ("sudo", "rm ", "kill", "restart", "start ", "stop", "awk", "sed "):
        assert word not in s
    assert "systemctl show" in s and "list-timers" in s and "-p Id," in s and ",Unit," in s
    assert f'"$n" -ge {hoststat.CAP}' in s and hoststat.CAP == 400
