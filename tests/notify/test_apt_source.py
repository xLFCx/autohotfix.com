# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`apt_security/<host>`: one alert per host while security updates are pending (decision
0080 r5, 0061)."""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import timedelta

import pytest

from autohotfix.engine import run as engine_run
from autohotfix.engine._run_apt import BUSY, CADENCE_WHY, REFRESH
from autohotfix.engine.schedule import RowPlan
from autohotfix.notify import _apt_source as src
from autohotfix.notify import alerts as al
from autohotfix.notify._recovery import OWNED
from autohotfix.state.apt_seen import touch
from tests.notify._alert_fx import CFG, T0, at

SEC, REG, UNC = "security update; ", "regular update; ", "security update (unconfirmed); "


def pkg(name, old, new, status="apt_watch", label=SEC, why="unattended-upgrades will install this",
        host="web1"):  # fmt: skip
    return RowPlan(host, "apt", name, old, new, status, label + why, None)


def hostrow(status, why, host="web1"):
    return RowPlan(host, "apt", "", None, None, status, why, None)


def cadence(host="web1"):
    return hostrow("wait", f"{CADENCE_WHY}; last index refresh 2026-11-24T00:00:00+00:00", host)


def plan(store, *rows, hosts=("web1",)):
    """A completed apt plan: the index refresh evidence, then the run's summary."""
    for h in hosts:
        store.ledger_append(REFRESH, h, {"tree": "apt", "step": {}, "at": "x", "pve_node": None})
    return run(store, *rows)


def run(store, *rows):
    p = {"outcome": "passed", "reason": "r", "kill_switch": None, "breaker": None}
    rows = [asdict(r) for r in rows]
    return store.ledger_append(engine_run.SUMMARY, None, p | {"rows": rows, "changes": []})


def derived(store, minutes=10.0):
    return al.derive(store, CFG, T0 + timedelta(minutes=minutes))


def alerts(store):
    return src.apt_security(store, CFG)[0]


def test_source_registered_and_owned():
    names = [n for n, _ in al.SOURCES]
    assert names.index("apt_security") == names.index("did_not_run") + 1
    assert OWNED["apt_security"] == ("apt_security/",)


def test_open_with_security_rows(store, clock):
    run(store)  # an older summary, so the plan has a neighbour
    plan(store, pkg("zlib1g", "1:1.2.13", "1:1.2.14"), pkg("curl", "8.1", "8.2", label=REG))
    a = derived(store).alerts["apt_security/web1"]
    assert a.title == "1 security updates pending on web1"
    assert a.priority == "high"
    assert "zlib1g 1:1.2.13 → 1:1.2.14" in a.body and "curl" not in a.body
    assert "--host web1" in a.body


def test_unconfirmed_and_every_pending_status_counts(store, clock):
    run(store)  # an older summary: the plan's refresh is above the oldest kept one
    st = ("apt_watch", "needs_you", "apply_in_window", "queued", "outside_window", "reboot_work",
          "held", "needs_human", "refused", "did_not_run", "wait", "watch", "paused")  # fmt: skip
    rows = [pkg(f"p{i}", "1", "2", status=s) for i, s in enumerate(st)]
    plan(store, *rows, pkg("u", "1", "2", label=UNC))
    a = alerts(store)["apt_security/web1"]
    assert a.title == f"{len(st) + 1} security updates pending on web1"


def test_applied_row_is_not_pending(store, clock):
    """An apply_now that passed installed the update; one that failed did not."""
    run(store)  # an older summary: the plan's refresh is above the oldest kept one
    ok = pkg("zlib1g", "1", "2", status="apply_now", why="no restart needed; change t-1 passed")
    bad = pkg("bash", "1", "2", status="apply_now", why="no restart needed; change t-2 failed")
    win = pkg("nginx-x", "1", "2", status="apply_in_window", why="w; change t-3 passed")
    plan(store, ok, bad, win)
    a = alerts(store)["apt_security/web1"]
    assert a.title.startswith("1 security") and "bash 1 → 2" in a.body


def test_removal_rows_never_raise_it(store, clock):
    """R6: only rows with a new version count."""
    run(store)  # an older summary: the plan's refresh is above the oldest kept one
    plan(store, pkg("oldpkg", "1", None, status="needs_you", why="removed"))
    assert alerts(store) == {}


def test_change_set_lists_each_member(store, clock):
    run(store)  # an older summary: the plan's refresh is above the oldest kept one
    plan(store, pkg("a b", "1 3", "2 4", status="apply_in_window", why="risky"))
    a = alerts(store)["apt_security/web1"]
    assert a.title.startswith("2 security") and "a 1 → 2, b 3 → 4" in a.body


def test_cadence_run_keeps_alert_open(store, clock):
    run(store)  # an older summary: the plan's refresh is above the oldest kept one
    plan(store, pkg("zlib1g", "1", "2"))
    first = alerts(store)["apt_security/web1"]
    run(store, cadence())
    run(store, cadence())
    assert alerts(store)["apt_security/web1"] == first


def test_dnr_plan_keeps_previous_state(store, clock):
    run(store)  # an older summary: the plan's refresh is above the oldest kept one
    plan(store, pkg("zlib1g", "1", "2"))
    first = alerts(store)["apt_security/web1"]
    run(store, hostrow("did_not_run", "apt probe failed: x"))
    run(store, hostrow("apt_busy", BUSY))
    run(store)  # the host not planned at all (paused, say): no refresh, no apt rows
    assert alerts(store)["apt_security/web1"] == first
    assert "apt_security/web1" in derived(store).alerts


def test_no_completed_plan_is_unknown_never_recovered(store, clock):
    """No completed plan in the kept summaries: cannot tell, so the key is held back (covered),
    never RECOVERED."""
    run(store, hostrow("did_not_run", "apt probe failed: x"))
    run(store, cadence())
    d = derived(store)
    assert "apt_security/web1" not in d.alerts
    assert "apt_security/web1" in d.covered


def test_recovered_when_none_pending(store, clock):
    run(store)
    plan(store, pkg("zlib1g", "1", "2"))
    assert "apt_security/web1" in alerts(store)
    run(store, cadence())
    plan(store)  # a completed plan with nothing pending: no apt rows, only the refresh
    alerts_, covered = src.apt_security(store, CFG)
    assert alerts_ == {} and "apt_security/web1" not in covered


def test_empty_summary_without_refresh_does_not_recover(store, clock):
    run(store)
    plan(store, pkg("zlib1g", "1", "2"))
    run(store)  # no apt rows, no refresh in between: apt did not plan this run
    assert "apt_security/web1" in alerts(store)


def test_kernel_counts_urgent(store, clock):
    run(store)  # an older summary: the plan's refresh is above the oldest kept one
    plan(store, pkg("linux-image-amd64", "6.1", "6.2", status="reboot_work"),
         pkg("zlib1g", "1", "2"))  # fmt: skip
    a = alerts(store)["apt_security/web1"]
    assert a.priority == "urgent" and a.title.startswith("2 security")


def test_multiarch_priority_package_is_urgent(store, clock):
    run(store)  # an older summary: the plan's refresh is above the oldest kept one
    plan(store, pkg("openssl:amd64", "3.0.1", "3.0.2"))
    assert alerts(store)["apt_security/web1"].priority == "urgent"


def test_regular_only_no_alert(store, clock):
    run(store)  # an older summary: the plan's refresh is above the oldest kept one
    plan(store, pkg("curl", "1", "2", label=REG), pkg("openssl", "1", "2", label=REG))
    assert alerts(store) == {}


def test_unconfigured_host_ignored(store, clock):
    run(store)  # an older summary: the plan's refresh is above the oldest kept one
    plan(store, pkg("zlib1g", "1", "2", host="gone"), hosts=("gone",))
    assert alerts(store) == {}
    assert "apt_security/gone" not in derived(store).covered


def test_hosts_are_separate(store, clock):
    run(store)
    plan(store, pkg("zlib1g", "1", "2"), pkg("curl", "1", "2", label=REG, host="web2"),
         hosts=("web1", "web2"))  # fmt: skip
    assert set(alerts(store)) == {"apt_security/web1"}
    assert src.latest_apt_plan(store, "web2")[1][0]["name"] == "curl"


def test_since_is_earliest_first_seen(store, clock):
    run(store)  # an older summary: the plan's refresh is above the oldest kept one
    at(clock, 0)
    touch(store, "web1", [("zlib1g", "2")], T0 + timedelta(hours=1))
    touch(store, "web1", [("zlib1g", "2"), ("bash", "5")], T0 + timedelta(hours=4))
    plan(store, pkg("zlib1g", "1", "2"), pkg("bash", "4", "5"))
    want = (T0 + timedelta(hours=1)).isoformat(timespec="microseconds")
    assert alerts(store)["apt_security/web1"].since == want


def test_since_falls_back_to_the_streak_start(store, clock):
    """No first-seen (install mode): the oldest completed plan of the unbroken pending streak;
    cadence and did_not_run summaries neither extend nor break it."""
    run(store)
    at(clock, 0)
    plan(store)  # nothing pending: breaks
    at(clock, 10)
    first = plan(store, pkg("zlib1g", "1", "2", status="queued", why="q"))
    at(clock, 20)
    run(store, cadence())
    at(clock, 30)
    run(store, hostrow("did_not_run", "apt probe failed: x"))
    at(clock, 40)
    plan(store, pkg("zlib1g", "1", "2", status="queued", why="q"))
    a = alerts(store)["apt_security/web1"]
    assert a.since == store.ledger_row(first).at


def test_latest_apt_plan(store, clock):
    assert src.latest_apt_plan(store, "web1") is None
    run(store)
    sid = plan(store, pkg("zlib1g", "1", "2"))
    run(store, cadence())
    got = src.latest_apt_plan(store, "web1")
    assert got is not None and got[0].id == sid and [x["name"] for x in got[1]] == ["zlib1g"]
    run(store, hostrow("did_not_run", "x"))
    sid2 = plan(store)
    got = src.latest_apt_plan(store, "web1")
    assert got is not None and got[0].id == sid2 and got[1] == []


def test_refresh_in_an_unfinished_run_is_not_a_plan(store, clock):
    """A refresh with no summary after it (the run is still going) is not yet a plan."""
    run(store)
    sid = plan(store, pkg("zlib1g", "1", "2"))
    run(store)  # the host not planned
    store.ledger_append(REFRESH, "web1", {"tree": "apt", "step": {}, "at": "x", "pve_node": None})
    assert src.latest_apt_plan(store, "web1")[0].id == sid


def test_lost_summary_then_cadence_is_not_an_empty_plan(store, clock):
    """A plan whose own summary was never written leaves a refresh; the next run's cadence
    summary after it is still no plan, so the older plan stands (never a false RECOVERED)."""
    run(store)
    sid = plan(store, pkg("zlib1g", "1", "2"))
    store.ledger_append(REFRESH, "web1", {"tree": "apt", "step": {}, "at": "x", "pve_node": None})
    run(store, cadence())
    assert src.latest_apt_plan(store, "web1")[0].id == sid
    assert "apt_security/web1" in alerts(store)


@pytest.mark.parametrize("bad", [{"tree": 3}, {"name": None}, {"why": None}, {"target": 5}])
def test_bad_row_is_source_failed(store, clock, bad):
    run(store)
    store.ledger_append(REFRESH, "web1", {"tree": "apt", "step": {}, "at": "x", "pve_node": None})
    x = asdict(pkg("zlib1g", "1", "2")) | bad
    p = {"outcome": "passed", "reason": "r", "kill_switch": None, "breaker": None}
    store.ledger_append(engine_run.SUMMARY, None, p | {"rows": [x], "changes": []})
    d = derived(store)
    assert "source_failed/apt_security" in d.alerts
    assert "apt_security/web1" not in d.alerts


def test_first_plan_ever_is_unknown(store, clock):
    """The oldest kept summary may follow a pruned one: a refresh below it is unknown."""
    plan(store)
    assert src.latest_apt_plan(store, "web1") is None
    assert "apt_security/web1" in derived(store).covered


def test_each_plan_reads_one_summary(store, clock, monkeypatch):
    """Summaries that only skipped apt are never decoded (launch review B6)."""
    run(store)
    plan(store, pkg("zlib1g", "1", "2"))
    for _ in range(50):
        run(store, cadence())
    seen = {"n": 0}
    real = json.loads

    def counting(x, *a, **k):
        seen["n"] += isinstance(x, str) and CADENCE_WHY in x
        return real(x, *a, **k)

    monkeypatch.setattr(json, "loads", counting)
    assert "apt_security/web1" in alerts(store)
    assert seen["n"] == 0
    monkeypatch.setattr(json, "loads", real)
    store.ledger()  # positive control: the counter sees a full read
    monkeypatch.setattr(json, "loads", counting)
    store.ledger()
    assert seen["n"] == 50


def test_a_lost_summary_does_not_repeat_the_next_plan(store, clock):
    """A refresh whose summary was never written finds the newer plan's summary: once only."""
    run(store)
    a = plan(store, pkg("zlib1g", "1", "2"))
    store.ledger_append(REFRESH, "web1", {"tree": "apt", "step": {}, "at": "x", "pve_node": None})
    b = plan(store, pkg("zlib1g", "1", "3"))
    assert [s.id for s, _ in src._plans(store, "web1")] == [b, a]
