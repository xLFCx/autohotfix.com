# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
from datetime import UTC, datetime, timedelta
from typing import get_args
from zoneinfo import ZoneInfo

import pytest

from autohotfix.config.model import Apt, Host, Windows
from autohotfix.engine.schedule import RowPlan, Status, order_disruptive, place

TZ = "America/Los_Angeles"
IN_WIN = datetime(2026, 11, 24, 2, 30, tzinfo=ZoneInfo(TZ))
OUT_WIN = datetime(2026, 11, 24, 12, 0, tzinfo=ZoneInfo(TZ))


def host(deploy=(("02:00", "04:00"),)):
    return Host(
        id="h_7f3a",
        addr="192.0.2.10",
        ssh_user="autohotfix",
        sudo=True,
        os="debian12",
        approved=True,
        paused_until=None,
        windows=Windows(deploy, (), TZ),
        reboot="never",
        reboot_group=None,
        hypervisor=None,
        apt=Apt(False, (), ()),
        trees=(),
        units=(),
        web=(),
        low_risk_during_watch=False,
    )


def row(name="examplepkg", status: Status = "wait"):
    return RowPlan("h_7f3a", "/srv/exampleapp", name, "1.0", "1.1", status, "x", None)


def adm(now, specs):
    return [(row(n), d, now - timedelta(hours=h)) for n, d, h in specs]


def by_name(plans):
    return {p.name: p for p in plans}


def test_in_window_oldest_starved_first_then_oldest():
    now = IN_WIN
    out = place(host(), adm(now, [("a1", True, 1), ("a80", True, 80), ("a10", True, 10)]), now)
    assert [p.name for p in out] == ["a80", "a10", "a1"]
    assert [p.status for p in out] == ["apply_in_window", "queued", "queued"]
    q = out[1]
    assert "one disruptive pickup per host per run (decision 0030)" in q.why
    assert q.when == (now + timedelta(hours=1)).astimezone(UTC).isoformat(timespec="seconds")


def test_starved_beats_older_nonstarved_only_past_72h():
    now = IN_WIN
    rows = [(row("b100"), now - timedelta(hours=100)), (row("b73"), now - timedelta(hours=73))]
    assert [r.name for r in order_disruptive(rows, now)] == ["b100", "b73"]
    rows = [(row("young"), now - timedelta(hours=10)), (row("old"), now - timedelta(hours=73))]
    assert [r.name for r in order_disruptive(rows, now)] == ["old", "young"]


def test_ties_by_tree_then_name():
    now = IN_WIN
    seen = now - timedelta(hours=5)
    rows = [(row("zz"), seen), (row("aa"), seen)]
    assert [r.name for r in order_disruptive(rows, now)] == ["aa", "zz"]


def test_outside_window_all_wait_for_next_start():
    now = OUT_WIN
    out = place(host(), adm(now, [("a", True, 1), ("b", True, 90)]), now)
    want = datetime(2026, 11, 25, 2, 0, tzinfo=ZoneInfo(TZ)).astimezone(UTC)
    assert {p.status for p in out} == {"outside_window"}
    assert {p.when for p in out} == {want.isoformat(timespec="seconds")}
    assert all(p.why for p in out)


def test_non_disruptive_apply_now_outside_window():
    now = OUT_WIN
    out = place(host(), adm(now, [("a", False, 1), ("b", True, 1)]), now)
    d = by_name(out)
    assert d["a"].status == "apply_now" and d["a"].when is None
    assert d["b"].status == "outside_window"


def test_non_disruptive_do_not_use_the_one_slot():
    now = IN_WIN
    out = by_name(place(host(), adm(now, [("a", False, 1), ("b", True, 1), ("c", True, 2)]), now))
    assert out["a"].status == "apply_now"
    assert out["c"].status == "apply_in_window" and out["b"].status == "queued"


def test_no_deploy_windows():
    now = OUT_WIN
    out = place(host(()), adm(now, [("a", True, 1)]), now)
    assert out[0].status == "outside_window" and out[0].when is None
    assert "no deploy window configured" in out[0].why


def test_naive_now_refused():
    with pytest.raises(ValueError):
        place(host(), adm(datetime(2026, 11, 24, 3), [("a", True, 1)]), datetime(2026, 11, 24, 3))


def test_every_placed_status_has_why():
    now = IN_WIN
    out = place(host(), adm(now, [("a", False, 1), ("b", True, 1), ("c", True, 2)]), now)
    assert {p.status for p in out} == {"apply_now", "apply_in_window", "queued"}
    assert all(p.why.strip() for p in out)
    out = place(host(), adm(OUT_WIN, [("a", True, 1)]), OUT_WIN)
    assert all(p.why.strip() for p in out)


def test_held_upstream_is_a_status_and_unfixed_defaults_empty():
    """decision 0081: `held_upstream` is in the closed Status set; a row carries no unfixed
    vulnerabilities unless told."""
    assert "held_upstream" in get_args(Status)
    r = RowPlan("h", "/srv/app", "x", "1.0", None, "held_upstream", "blocked by y", None)
    assert r.unfixed == () and r.vulns == ()
