# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Timer and cron job starts and seconds (decision 0056 r3)."""

from datetime import UTC, datetime

from autohotfix.inventory import info
from autohotfix.observe import jobs
from autohotfix.target.runner import FakeRunner, Result, TargetUnreachable

PREV = datetime(2026, 11, 27, 12, 0, 0, tzinfo=UTC)
NOW = datetime(2026, 11, 27, 12, 5, 0, tzinfo=UTC)
P = int(PREV.timestamp())
TIMERS = (
    "Fri 2026-11-27 13:00:00 UTC 1h left Fri 2026-11-27 12:00:00 UTC 4min ago "
    "apt-daily.timer apt-daily.service\n"
)
LT = [*info.TIMERS]
CLOCK = ["date", "+%s"]
BOOT = P + 300 - 1000  # NOW is 1000 s after the boot the monotonic stamps count from
SH = [
    "env",
    "TZ=UTC0",
    "LC_ALL=C",
    "systemctl",
    "show",
    "-p",
    "Id,ExecMainStartTimestamp,ExecMainStartTimestampMonotonic,ExecMainExitTimestampMonotonic",
]
JC = [
    "journalctl",
    "-q",
    "--no-pager",
    "-o",
    "short-unix",
    f"--since=@{P}",
    "--grep=session (opened|closed)",
    "SYSLOG_IDENTIFIER=CRON",
]


def _r(out="", rc=0):
    return Result(rc, out.encode(), b"", False, False)


def _show(unit, start, exit_, stamp=None):
    """``start`` / ``exit_``: monotonic microseconds since BOOT; the wall-clock stamp follows."""
    if stamp is None and isinstance(start, int) and start > 0:
        at = datetime.fromtimestamp(BOOT + start // 1_000_000, tz=UTC)
        stamp = at.strftime("%a %Y-%m-%d %H:%M:%S UTC")
    return (
        f"Id={unit}\nExecMainStartTimestamp={stamp or ''}\n"
        f"ExecMainStartTimestampMonotonic={start}\n"
        f"ExecMainExitTimestampMonotonic={exit_}\n\n"
    )


def _run(show="", cron="", cron_rc=0, timers=TIMERS, clock=f"{P + 300}\n"):
    script = [(LT, None, _r(timers))]
    script += [(CLOCK, None, _r(clock)), ([*SH, "apt-daily.service"], None, _r(show))]
    script += [(JC, None, _r(cron, cron_rc))]
    r = FakeRunner(script)
    return r, jobs.read(r, PREV, NOW)


def test_timer_started_in_window_counts_with_seconds():
    """decision 0056 r3: a start inside (clock - gap, clock] counts, with exit - start."""
    # window (700, 1000] seconds after BOOT; start 800 s, exit 830 s
    r, sec = _run(_show("apt-daily.service", 800_000_000, 830_000_000))
    assert sec.ok and sec.data == (1, 30.0)
    r.assert_done()
    assert all(c.timeout == 20.0 for c in r.calls)


def test_timer_started_before_window_ignored():
    """decision 0056 r3: a start before the window, or never (0), is not counted."""
    _, sec = _run(_show("apt-daily.service", 100_000_000, 130_000_000))
    assert sec.ok and sec.data == (0, 0.0)
    _, sec = _run(_show("apt-daily.service", 0, 0))
    assert sec.ok and sec.data == (0, 0.0)


def test_timer_in_a_container_on_an_older_node_counts():
    """decision 0056 r3 (2026-12-22): in a container the monotonic stamps count from the
    NODE's boot, 30 days ago here; the start is placed by its wall-clock stamp."""
    node = 30 * 86400 * 1_000_000
    stamp = datetime.fromtimestamp(P + 240, tz=UTC).strftime("%a %Y-%m-%d %H:%M:%S UTC")
    _, sec = _run(_show("apt-daily.service", node, node + 30_500_000, stamp))
    assert sec.ok and sec.data == (1, 30.5)


def test_timer_start_time_that_cannot_be_read_fails():
    """decision 0021: a started job with no readable stamp is not "no job"."""
    for stamp in ("n/a", "Fri 2026-11-27 12:01:00 CET"):
        _, sec = _run(_show("apt-daily.service", 800_000_000, 830_000_000, stamp))
        assert not sec.ok and "unparseable start time" in sec.why


def test_timer_still_running_counts_until_now():
    """decision 0056 r3: exit before start means still running: clock - start."""
    _, sec = _run(_show("apt-daily.service", 900_000_000, 500_000_000))
    assert sec.ok and sec.data == (1, 100.0)


def test_cron_pairs_by_pid():
    """decision 0056 r3: opened and closed pair by PID; an unclosed one runs until now."""
    o = P + 10
    cron = (
        f"{o}.1 web1.example CRON[11]: pam_unix(cron:session): session opened for user root\n"
        f"{o + 5}.2 web1.example CRON[22]: pam_unix(cron:session): session opened for user x\n"
        f"{o + 20}.3 web1.example CRON[11]: pam_unix(cron:session): session closed for user root\n"
    )
    _, sec = _run(_show("apt-daily.service", 0, 0), cron)
    # pid 11: 20.2 s; pid 22 open until now (NOW - (o+5.2)) = 300 - 15.2 s
    assert sec.ok and sec.data[0] == 2
    assert abs(sec.data[1] - (20.2 + 284.8)) < 0.01


def test_cron_command_never_kept():
    """decision 0056 r3: nothing after the PID survives, in data or why."""
    o = P + 1
    cron = (
        f"{o}.0 web1.example CRON[5]: pam_unix(cron:session): session opened for user root "
        "CMD (/usr/bin/secret-thing --password=hunter2)\n"
        f"{o + 1}.0 web1.example CRON[5]: pam_unix(cron:session): session closed "
        "CMD (/usr/bin/secret-thing --password=hunter2)\n"
    )
    _, sec = _run(_show("apt-daily.service", 0, 0), cron)
    assert "hunter2" not in repr(sec) and sec.data == (1, 1.0)
    _, bad = _run(_show("apt-daily.service", 0, 0), "CMD (/usr/bin/secret-thing hunter2)\n")
    assert "hunter2" not in repr(bad) and "secret" not in repr(bad)


def test_cron_no_entries_is_zero():
    """decision 0056 r3: empty output, or rc 1 with only 'No entries', is 0 starts."""
    _, sec = _run(_show("apt-daily.service", 0, 0), "")
    assert sec.ok and sec.data == (0, 0.0)
    _, sec = _run(_show("apt-daily.service", 0, 0), "-- No entries --\n", cron_rc=1)
    assert sec.ok and sec.data == (0, 0.0)


def test_journalctl_error_fails_section():
    """decision 0056 r3: a journalctl error fails the cron half; both reasons show."""
    _, sec = _run(_show("apt-daily.service", 800_000_000, 830_000_000), "boom hunter2\n", 4)
    assert not sec.ok and "cron" in sec.why and "hunter2" not in sec.why
    r = FakeRunner([(LT, None, TargetUnreachable("web1.example", "down")), (JC, None, _r("", 4))])
    sec = jobs.read(r, PREV, NOW)
    assert not sec.ok and "list-timers" in sec.why and "cron" in sec.why


def test_bad_unit_name_skipped():
    """decision 0056 r3: a unit name failing the regex never reaches argv."""
    bad = "x" * 300 + ".service"
    timers = f"n/a n/a n/a n/a a.timer {bad}\nn/a n/a n/a n/a b.timer -x.service\n"
    script = [(LT, None, _r(timers)), (CLOCK, None, _r(f"{P + 300}\n")), (JC, None, _r(""))]
    r = FakeRunner(script)
    sec = jobs.read(r, PREV, NOW)
    assert sec.ok and sec.data == (0, 0.0)
    r.assert_done()


def test_timer_units_extracts_activated_names():
    """decision 0056 r3: the ACTIVATES column, once each, no '(other)'."""
    text = TIMERS + TIMERS + "n/a n/a n/a n/a c.timer weird thing\n"
    assert info.timer_units(text) == ["apt-daily.service"]


def _cron_only(cron, rc=0, err=""):
    out = _show("apt-daily.service", 0, 0)
    script = [
        (LT, None, _r(TIMERS)),
        (CLOCK, None, _r(f"{P + 300}\n")),
        ([*SH, "apt-daily.service"], None, _r(out)),
    ]
    script += [(JC, None, Result(rc, cron.encode(), err.encode(), False, False))]
    return jobs.read(FakeRunner(script), PREV, NOW)


def test_cron_rc1_with_stderr_fails_with_fixed_why():
    """decision 0056 r3: rc 1 and empty stdout is a zero only without stderr text."""
    sec = _cron_only("", 1, "unrecognized option --grep hunter2")
    assert not sec.ok and sec.why == "cron: rc 1"
    assert _cron_only("", 1, "").data == (0, 0.0)
    assert _cron_only("", 1, "-- No entries --").data == (0, 0.0)


def _op(ts, pid, what):
    return f"{ts} web1.example CRON[{pid}]: pam_unix(cron:session): session {what} for user root\n"


def test_cron_window_edges():
    """decision 0056 r3: opens count only in (prev, now]; a late close is clamped."""
    n = P + 300
    cron = (
        _op(f"{P}.0", 1, "opened")  # == prev: excluded
        + _op(f"{P + 1}.0", 1, "closed")  # its open was outside: ignored
        + _op(f"{n}.0", 2, "opened")  # == now: counted, 0 s
        + _op(f"{n + 5}.0", 3, "opened")  # after now: excluded
        + _op(f"{P + 290}.0", 4, "opened")
        + _op(f"{n + 50}.0", 4, "closed")  # clamped to now: 10 s
    )
    sec = _cron_only(cron)
    assert sec.ok and sec.data == (2, 10.0)


def test_timer_boundaries_and_unparseable():
    """decision 0056 r3: start == lo excluded, start == clock included; junk fails."""
    # clock 1000 s after BOOT, gap 300 -> lo 700
    _, sec = _run(_show("apt-daily.service", 700_000_000, 700_000_000))
    assert sec.data == (0, 0.0)
    _, sec = _run(_show("apt-daily.service", 1_000_000_000, 1_000_000_000))
    assert sec.data == (1, 0.0)
    _, sec = _run(_show("apt-daily.service", "abc", 0))
    assert not sec.ok and "systemctl show" in sec.why
    r = FakeRunner([(LT, None, _r(TIMERS)), (CLOCK, None, _r("junk\n")), (JC, None, _r(""))])
    sec = jobs.read(r, PREV, NOW)
    assert not sec.ok and "clock" in sec.why
