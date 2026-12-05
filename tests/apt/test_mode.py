# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""unattended-upgrades mode probe (FakeRunner-scripted; no network)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from autohotfix.apt.mode import AptModeUnknown, read_mode
from autohotfix.apt.probe import ENV
from autohotfix.target.runner import FakeRunner, Result, TargetUnreachable

FIX = Path(__file__).parent / "fixtures" / "mode"
DPKG = ["dpkg-query", "-W", "-f", "${db:Status-Abbrev}", "--", "unattended-upgrades"]
CFG = ["apt-config", "dump"]
TIMER = [
    "TZ=UTC",
    "systemctl",
    "show",
    "-p",
    "UnitFileState",
    "-p",
    "ActiveState",
    "-p",
    "NextElapseUSecRealtime",
    "-p",
    "LastTriggerUSec",
    "--",
    "apt-daily-upgrade.timer",
]


def fx(name):
    return (FIX / name).read_text()


def res(rc=0, out="", err=""):
    return Result(rc, out.encode(), err.encode())


def step(argv, result):
    return (ENV + argv, None, result)


def dpkg(out="ii ", rc=0, err=""):
    return step(DPKG, res(rc, out, err))


def cfg(name="apt_config_on.txt", rc=0):
    return step(CFG, res(rc, fx(name)))


def timer(name="timer_on.txt", rc=0):
    return step(TIMER, res(rc, fx(name)))


def test_all_on_is_watch():
    m = read_mode(FakeRunner([dpkg(), cfg(), timer()]))
    assert m.watch and m.why == "unattended-upgrades on"


def test_full_dump_is_parsed_by_key():
    r = FakeRunner([dpkg(), cfg("apt_config_full_dump.txt"), timer()])
    assert read_mode(r).watch


def test_not_installed_is_install():
    r = FakeRunner([dpkg("", 1, "dpkg-query: no packages found matching unattended-upgrades")])
    m = read_mode(r)
    assert not m.watch and m.why == "unattended-upgrades not installed"


def test_dpkg_rc1_without_marker_is_unknown():
    with pytest.raises(AptModeUnknown):
        read_mode(FakeRunner([dpkg("", 1, "something else")]))


def test_periodic_zero_is_install():
    m = read_mode(FakeRunner([dpkg(), cfg("apt_config_uu0.txt")]))
    assert not m.watch and "apt config" in m.why


def test_always_is_watch():
    assert read_mode(FakeRunner([dpkg(), cfg("apt_config_always.txt"), timer()])).watch


def _cfg_val(v):
    return step(
        CFG, res(0, f'APT::Architecture "amd64";\nAPT::Periodic::Unattended-Upgrade "{v}";\n')
    )


@pytest.mark.parametrize("v", ["1", "1d", "12h", "7"])
def test_interval_values_are_watch(v):
    assert read_mode(FakeRunner([dpkg(), _cfg_val(v), timer()])).watch


@pytest.mark.parametrize("v", ["0", "0d"])
def test_zero_in_any_unit_is_install(v):
    assert not read_mode(FakeRunner([dpkg(), _cfg_val(v)])).watch


def test_garbage_interval_is_unknown():
    with pytest.raises(AptModeUnknown):
        read_mode(FakeRunner([dpkg(), _cfg_val("sometimes")]))


def test_no_uu_key_in_full_dump_is_install():
    assert not read_mode(FakeRunner([dpkg(), cfg("apt_config_no_uu.txt")])).watch


@pytest.mark.parametrize("out", ["", 'APT::Periodic::Unattended-Upgrade "1";\n'])
def test_dump_without_architecture_is_unknown(out):
    with pytest.raises(AptModeUnknown):
        read_mode(FakeRunner([dpkg(), step(CFG, res(0, out))]))


@pytest.mark.parametrize("state", ["static", "alias"])
def test_timer_static_alias_is_watch(state):
    t = fx("timer_on.txt").replace("UnitFileState=enabled", f"UnitFileState={state}")
    assert read_mode(FakeRunner([dpkg(), cfg(), step(TIMER, res(0, t))])).watch


def test_timer_failed_is_install():
    t = fx("timer_on.txt").replace("ActiveState=active", "ActiveState=failed")
    m = read_mode(FakeRunner([dpkg(), cfg(), step(TIMER, res(0, t))]))
    assert not m.watch and m.why == "timer failed"


def test_timer_rc_nonzero_is_unknown():
    with pytest.raises(AptModeUnknown):
        read_mode(FakeRunner([dpkg(), cfg(), timer(rc=1)]))


def test_enable_zero_is_install():
    assert not read_mode(FakeRunner([dpkg(), cfg("apt_config_enable0.txt")])).watch


def test_non_integer_value_is_unknown():
    bad = _cfg_val("yes")
    with pytest.raises(AptModeUnknown):
        read_mode(FakeRunner([dpkg(), bad]))


def test_timer_masked_is_install():
    m = read_mode(FakeRunner([dpkg(), cfg(), timer("timer_masked.txt")]))
    assert not m.watch and m.why == "timer masked"


def test_timer_inactive_is_install():
    m = read_mode(FakeRunner([dpkg(), cfg(), timer("timer_inactive.txt")]))
    assert not m.watch and m.why == "timer inactive"


def test_partial_read_is_unknown():
    with pytest.raises(AptModeUnknown):
        read_mode(FakeRunner([dpkg(), cfg(rc=100)]))


def test_garbage_timer_is_unknown():
    with pytest.raises(AptModeUnknown):
        read_mode(FakeRunner([dpkg(), cfg(), timer("timer_garbage.txt")]))


def test_foreign_zone_is_unknown():
    with pytest.raises(AptModeUnknown):
        read_mode(FakeRunner([dpkg(), cfg(), timer("timer_cet.txt")]))


def test_missing_timer_keys_is_unknown():
    short = step(TIMER, res(0, "ActiveState=active\n"))
    with pytest.raises(AptModeUnknown):
        read_mode(FakeRunner([dpkg(), cfg(), short]))


def test_unreachable_is_unknown():
    r = FakeRunner([(ENV + DPKG, None, TargetUnreachable("down", ""))])
    with pytest.raises(AptModeUnknown):
        read_mode(r)


def test_timeout_is_unknown():
    r = FakeRunner([step(DPKG, Result(255, b"", b"", timed_out=True))])
    with pytest.raises(AptModeUnknown):
        read_mode(r)


def test_times_parsed_utc():
    m = read_mode(FakeRunner([dpkg(), cfg(), timer()]))
    assert m.last_run == datetime(2026, 12, 5, 6, 12, 1, tzinfo=UTC)
    assert m.next_run == datetime(2026, 12, 6, 6, 41, 9, tzinfo=UTC)


def test_never_triggered_is_none():
    m = read_mode(FakeRunner([dpkg(), cfg(), timer("timer_never.txt")]))
    assert m.watch and m.last_run is None and m.next_run is None
