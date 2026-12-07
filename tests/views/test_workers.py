# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Judgement of workers and hosts (decision 0079 r3, r4, r6, r7)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import get_args

import pytest

from autohotfix.engine.schedule import Status
from autohotfix.state.hoststat import HostSnap, UnitSnap
from autohotfix.views import workers as w

NOW = datetime(2026, 1, 10, 12, 0, tzinfo=UTC)


def unit(**kw) -> UnitSnap:
    base = dict(  # noqa: C408
        host_id="web-01", name="shop.service", kind="service", active="active", sub="running",
        result="success", unit_file="enabled", restarts_24h=0, memory=None, since_s=None,
        last=None, next=None, triggered=False, count=1, busy_samples=0,
        sampled_at=NOW - timedelta(minutes=1),
    )  # fmt: skip
    base.update(kw)
    return UnitSnap(**base)


def timer(**kw) -> UnitSnap:
    base = dict(kind="timer", name="report.timer", sub="waiting", triggered=False)  # noqa: C408
    base.update(kw)
    return unit(**base)


def host(**kw) -> HostSnap:
    base = dict(  # noqa: C408
        host_id="web-01", at=NOW - timedelta(minutes=1), ok=True, why="", cpu_pct=None,
        ram_pct=None, ram_used=None, ram_total=None, load_per_core=None, uptime_s=None,
        kernel=None, distro=None, virt=None, reboot_required=False, truncated=False, missing=(),
    )  # fmt: skip
    base.update(kw)
    return HostSnap(**base)


# --- judge (r4) ---


def test_failed_service():
    """decision 0079 r4: ActiveState failed is failed."""
    assert w.judge(unit(active="failed"), NOW) == "failed"


def test_failed_timer_result():
    """decision 0079 r4: a timer whose result is not success is failed."""
    assert w.judge(timer(result="exit-code"), NOW) == "failed"
    assert w.judge(timer(result="success"), NOW) == "ok"
    assert w.judge(timer(result=""), NOW) == "ok"


def test_restarts_boundary():
    """decision 0079 r4: 2 restarts ok, 3 warning."""
    assert w.judge(unit(restarts_24h=2), NOW) == "ok"
    assert w.judge(unit(restarts_24h=3), NOW) == "warning"


def test_busy_boundary():
    """decision 0079 r4: 2 busy samples ok, 3 warning."""
    assert w.judge(unit(active="activating", busy_samples=2), NOW) == "ok"
    assert w.judge(unit(active="activating", busy_samples=3), NOW) == "warning"


def test_timer_overdue_boundary():
    """decision 0079 r4 (fix wave 1): judged at the sample time; exactly one interval late is
    ok, just over is warning."""
    last = NOW - timedelta(hours=3)
    nxt = NOW - timedelta(hours=2)  # interval 1h
    assert w.judge(timer(last=last, next=nxt, sampled_at=NOW), NOW) == "warning"
    at = nxt + timedelta(hours=1)  # sample time == next + interval
    assert w.judge(timer(last=last, next=nxt, sampled_at=at), NOW) == "ok"
    at = nxt + timedelta(hours=1, seconds=1)
    assert w.judge(timer(last=last, next=nxt, sampled_at=at), NOW) == "warning"


def test_minutely_timer_viewed_after_its_sample_is_ok():
    """Fix wave 1: a 1-minute timer sampled at T (last T-20 s, next T+40 s) viewed at T+4 min
    is ok, and its detail neither says overdue nor goes negative."""
    at = NOW - timedelta(minutes=4)
    t = timer(last=at - timedelta(seconds=20), next=at + timedelta(seconds=40), sampled_at=at)
    assert w.judge(t, NOW) == "ok"
    assert w.detail(t, NOW) == "last ran 4m ago, next due"


def test_timer_overdue_at_sample_time_is_warning():
    """Fix wave 1: a timer already overdue when sampled is warning and says so."""
    at = NOW - timedelta(minutes=4)
    t = timer(last=at - timedelta(hours=3), next=at - timedelta(hours=2), sampled_at=at)
    assert w.judge(t, NOW) == "warning"
    assert w.detail(t, NOW) == "last ran 3h 4m ago, next run overdue"


def test_next_not_after_last_is_never_overdue():
    """Fix wave 1: overdue needs next > last (else the interval is not a duration)."""
    old = NOW - timedelta(days=9)
    for nxt in (old, old - timedelta(hours=1)):
        t = timer(last=old, next=nxt, sampled_at=NOW)
        assert w.judge(t, NOW) == "ok"
        assert "overdue" not in w.detail(t, NOW)


def test_timer_overdue_needs_both_known():
    """decision 0079 r4: unknown last or next is never overdue."""
    assert w.judge(timer(last=None, next=NOW - timedelta(days=9)), NOW) == "ok"
    assert w.judge(timer(last=NOW - timedelta(days=9), next=None), NOW) == "ok"


def test_failed_beats_warning():
    """decision 0079 r4: a failed unit with 3 restarts is failed."""
    assert w.judge(unit(active="failed", restarts_24h=3), NOW) == "failed"


def test_warning_beats_idle():
    """decision 0079 r4: an enabled inactive unit with 3 restarts is warning."""
    u = unit(active="inactive", sub="dead", restarts_24h=3)
    assert w.judge(u, NOW) == "warning"


def test_idle():
    """decision 0079 r4: enabled, inactive, not triggered is idle."""
    assert w.judge(unit(active="inactive", sub="dead"), NOW) == "idle"
    assert w.judge(unit(active="inactive", triggered=True), NOW) == "ok"
    assert w.judge(unit(active="inactive", unit_file="disabled"), NOW) == "ok"


def test_ok():
    """decision 0079 r4: otherwise ok."""
    assert w.judge(unit(), NOW) == "ok"


# --- severity (r7 of the controller; decision 0079 r4 last bullet) ---


def test_severity_and_worst():
    """decision 0079 r4: failed, not sampled, warning, idle, ok."""
    assert w.SEVERITY == ("failed", "not_sampled", "warning", "idle", "ok")
    assert w.worst([]) is None
    assert w.worst(["ok", "idle", "warning"]) == "warning"
    assert w.worst(["ok", "not_sampled", "idle"]) == "not_sampled"
    assert w.worst(iter(["idle", "failed", "not_sampled"])) == "failed"


# --- is_system (r3) ---


@pytest.mark.parametrize(
    "name",
    [
        "systemd-logind.service", "dbus.service", "dbus-broker.service", "getty@….service",
        "serial-getty@….service", "user@….service", "user-runtime-dir@….service",
        "modprobe@….service", "ssh.service", "sshd.service", "cron.service", "rsyslog.service",
        "polkit.service", "udisks2.service", "unattended-upgrades.service", "apt-daily.timer",
        "apt-daily-upgrade.service", "e2scrub_all.timer", "fstrim.timer", "logrotate.timer",
        "man-db.timer", "dpkg-db-backup.timer", "getty-static.service", "networking.service",
        "ifupdown-wait-online.service", "chrony.service", "chronyd.service",
        "qemu-guest-agent.service", "console-setup.service", "keyboard-setup.service",
        "kmod-static-nodes.service", "plymouth-start.service", "blk-availability.service",
        "lvm2-monitor.service",
    ],
)  # fmt: skip
def test_is_system_listed(name):
    """decision 0079 r3: the System list."""
    assert w.is_system(name)


@pytest.mark.parametrize(
    "name", ["shop.service", "report.timer", "sshfoo.service", "lvm2.service", "cronjob.timer"]
)
def test_is_system_not_listed(name):
    """decision 0079 r3: other names are workers."""
    assert not w.is_system(name)


def test_is_system_without_suffix():
    """decision 0079 r3: the suffix is optional in the match."""
    assert w.is_system("cron") and not w.is_system("shop")


# --- host_sampled (r4) ---


def test_host_sampled():
    """decision 0079 r4: never, unreachable, stale, ok."""
    assert w.host_sampled(None, NOW) == (False, "never sampled")
    assert w.host_sampled(host(ok=False, why="unreachable"), NOW) == (False, "unreachable")
    assert w.host_sampled(host(at=NOW - timedelta(minutes=16)), NOW) == (
        False,
        "stale (last sample 16m ago)",
    )
    assert w.host_sampled(host(at=NOW - timedelta(minutes=15)), NOW) == (True, "")
    assert w.host_sampled(host(at=NOW - timedelta(hours=3, minutes=5)), NOW)[1] == (
        "stale (last sample 3h 5m ago)"
    )


def test_host_sampled_checks_ok_first():
    """decision 0079 r4: a failed and old row says why, not stale."""
    h = host(ok=False, why="unreachable", at=NOW - timedelta(hours=2))
    assert w.host_sampled(h, NOW) == (False, "unreachable")


# --- columns (r6) ---


def test_column_of_every_status():
    """decision 0079 r6: each status lands in exactly one known column."""
    for s in get_args(Status):
        assert w.column_of(s) in w.COLUMNS
    assert w.COLUMNS[-1] == "other"
    for c in w.COLUMNS[:-1]:
        assert w.column_of(c) == c
    assert w.column_of("queued") == "other"
    assert w.column_of("kill_switch") == "other"
    assert w.column_of("never-heard-of") == "other"


# --- host_dot (r6) ---


def row(status, host_id="web-01"):
    return {"host": host_id, "status": status}


def dot(*a):
    return w.host_dot("web-01", *a, NOW)


@pytest.mark.parametrize("st", ["needs_human", "did_not_run", "kill_switch", "breaker"])
def test_dot_red_by_row(st):
    """decision 0079 r6 step 1; the reason names the statuses."""
    assert dot(host(), [], [row(st)]) == ("red", f"{st} in the newest run")


def test_dot_row_red_beats_grey():
    """decision 0079 r6: row red comes before not sampled; the reason says both."""
    assert dot(None, [], [row("breaker"), row("needs_human")]) == (
        "red",
        "breaker, needs_human in the newest run; not sampled: never sampled",
    )


def test_dot_grey_ignores_failed_units():
    """decision 0079 r6: a not-sampled host with a failed stored worker is grey."""
    assert dot(None, [unit(active="failed")], []) == ("grey", "not sampled: never sampled")
    stale = host(at=NOW - timedelta(hours=1))
    assert dot(stale, [unit(active="failed")], []) == (
        "grey",
        "not sampled: stale (last sample 1h ago)",
    )


@pytest.mark.parametrize(
    "why, text",
    [("unreachable", "not sampled: unreachable"), ("paused", "not sampled: paused"),
     ("held", "not sampled: held"), ("ssh: refused", "not sampled: sample failed: ssh: refused")],
)  # fmt: skip
def test_dot_grey_reasons(why, text):
    """decision 0079 r4, R17: fixed words as they are, any other why is `sample failed`."""
    assert dot(host(ok=False, why=why), [], []) == ("grey", text)
    assert w.not_sampled_text(why) == text


def test_no_key_is_a_plain_reason():
    """Fix wave 6: the sample's "no key" reads as a reason, not as a failed sample."""
    assert w.not_sampled_text("no key") == "not sampled: no key"


def test_dot_red_by_failed_unit():
    """decision 0079 r6 step 3."""
    assert dot(host(), [unit(active="failed")], []) == ("red", "1 failed worker")
    two = [unit(active="failed"), unit(name="b.service", active="failed")]
    assert dot(host(), two, []) == ("red", "2 failed workers")


def test_dot_amber_branches():
    """decision 0079 r6 step 4."""
    assert dot(host(), [unit(restarts_24h=3)], []) == ("amber", "1 warning worker")
    for st in ("needs_you", "major", "refused"):
        assert dot(host(), [], [row(st)]) == ("amber", st)
    assert dot(host(reboot_required=True), [], []) == ("amber", "reboot needed")
    both = dot(host(reboot_required=True), [unit(restarts_24h=3)], [row("major")])
    assert both == ("amber", "1 warning worker, major, reboot needed")


def test_held_upstream_has_its_own_column_and_header():
    """Task 5 ruling 3 (0081 r3): held_upstream counts in its own column, headed
    "Held upstream"; every other column keeps its name as its header."""
    assert w.column_of("held_upstream") == "held_upstream"
    assert w.COLUMNS.index("held_upstream") < w.COLUMNS.index("other")
    assert w.header("held_upstream") == "Held upstream"
    assert w.header("needs_you") == "needs_you"


def test_dot_amber_only_for_a_vulnerable_held_upstream_row():
    """Task 5 ruling 3, final review I1: a held_upstream row is amber while it carries a known
    vulnerability, with no fixed release (`unfixed`) or with one (`vulns`: a package hold or a
    pin keeps the fix out); a plain upstream pin keeps the dot green; an older row has neither."""
    plain = row("held_upstream") | {"unfixed": [], "vulns": []}
    old = row("held_upstream")
    vuln = row("held_upstream") | {"unfixed": ["CVE-2099-1"], "vulns": ["CVE-2099-1"]}
    fixable = row("held_upstream") | {"unfixed": [], "vulns": ["CVE-2099-2"]}
    assert dot(host(), [], [plain, old]) == ("green", "ok")
    for v in (vuln, fixable):
        assert dot(host(), [], [plain, v]) == ("amber", "held_upstream with a known vulnerability")
        assert dot(host(), [], [v | {"host": "db-01"}]) == ("green", "ok")


def test_dot_green_and_other_hosts_rows_ignored():
    """decision 0079 r6: rows of other hosts do not count."""
    rows = [row("needs_human", "db-01"), row("apply_now"), row("queued")]
    assert dot(host(), [unit(), unit(active="inactive")], rows) == ("green", "ok")


def test_compact_is_public():
    """The duration format the pages share (uptime, stale age)."""
    assert w.compact(3 * 86400 + 7200) == "3d 2h" and w.compact(59) == "59s"


# --- level ---


def test_level():
    """decision 0079 r6: bars amber at 80, red at 95."""
    assert w.level(None) == "none"
    assert w.level(79.9) == "ok"
    assert w.level(80) == "amber"
    assert w.level(94.9) == "amber"
    assert w.level(95) == "red"


# --- detail ---


def test_detail_service():
    """decision 0079 r7: running, since, memory (binary units)."""
    u = unit(since_s=2 * 3600 + 3 * 60 + 5, memory=int(37.4 * 1024 * 1024))
    assert w.detail(u, NOW) == "running · 2h 3m · 37.4 MiB"
    assert w.detail(unit(), NOW) == "running"
    assert w.detail(unit(memory=3 * 1024**3), NOW) == "running · 3.0 GiB"
    assert w.detail(unit(since_s=45), NOW) == "running · 45s"
    assert w.detail(unit(since_s=3 * 86400 + 4 * 3600), NOW) == "running · 3d 4h"
    assert w.detail(unit(since_s=51 * 60), NOW) == "running · 51m"


def test_detail_failed_idle():
    """decision 0079 r7."""
    assert w.detail(unit(active="failed", since_s=600), NOW) == "failed · 10m"
    assert w.detail(unit(active="failed"), NOW) == "failed"
    assert w.detail(unit(active="inactive"), NOW) == "idle"


def test_detail_timer():
    """decision 0079 r7."""
    t = timer(last=NOW - timedelta(minutes=51), next=NOW + timedelta(minutes=8))
    assert w.detail(t, NOW) == "last ran 51m ago, next in 8m"
    assert w.detail(timer(last=None, next=NOW + timedelta(hours=1)), NOW) == "never ran"
    t2 = timer(last=NOW - timedelta(hours=1), next=NOW - timedelta(minutes=5))
    assert w.detail(t2, NOW) == "last ran 1h ago, next due"  # late, but not by an interval
    t3 = timer(last=NOW - timedelta(hours=3), next=NOW - timedelta(hours=2), sampled_at=NOW)
    assert w.detail(t3, NOW) == "last ran 3h ago, next run overdue"
    assert w.detail(timer(last=NOW - timedelta(hours=1), next=None), NOW) == "last ran 1h ago"
