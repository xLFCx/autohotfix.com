# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The run_summary alert sources: did_not_run/* and no_run (decision 0061)."""

from __future__ import annotations

import pytest

from tests.notify._alert_fx import T0, at, keys, open_, summary


def test_one_did_not_run_run_no_alert(store, clock):
    """decision 0061: one did_not_run run does not alert."""
    summary(store, [("web1", "passed", "ok")])
    summary(store, [("web1", "did_not_run", "unreachable")], outcome="did_not_run")
    assert not [k for k in keys(store) if k.startswith("did_not_run")]


def test_two_did_not_run_runs_alert(store, clock):
    """decision 0061: two did_not_run runs in a row for a host alert, from the first."""
    summary(store, [("web1", "did_not_run", "first")], outcome="did_not_run")
    at(clock, 5)
    summary(store, [("web1", "did_not_run", "unreachable"), ("web2", "passed", "ok")])
    alerts = open_(store)
    assert [k for k in alerts if k.startswith("did_not_run")] == ["did_not_run/web1"]
    a = alerts["did_not_run/web1"]
    assert a.priority == "default" and a.since == T0.isoformat(timespec="microseconds")
    assert "unreachable" in a.body and "--host web1" in a.body


@pytest.mark.parametrize("newest", [[("web1", "passed", "ok")], [("web2", "passed", "ok")]])
def test_did_not_run_clears_on_other_status(store, clock, newest):
    """decision 0061: it clears when the newest summary gives another status or omits the host."""
    for _ in range(2):
        summary(store, [("web1", "did_not_run", "x")], outcome="did_not_run")
    assert "did_not_run/web1" in keys(store)
    summary(store, newest)
    assert "did_not_run/web1" not in keys(store)


def test_lock_busy_counts_as_did_not_run(store, clock):
    """decision 0061: lock_busy counts as did_not_run."""
    summary(store, [("web1", "lock_busy", "held by another run")], outcome="did_not_run")
    summary(store, [("web1", "did_not_run", "x")], outcome="did_not_run")
    assert "did_not_run/web1" in keys(store)


def test_kill_switch_and_breaker_rows_not_did_not_run_alerts(store, clock):
    """decision 0061: kill_switch and breaker rows have their own sources."""
    for st in ("kill_switch", "breaker"):
        summary(store, [("web1", st, "stopped"), ("web2", st, "stopped")], "did_not_run")
    assert not [k for k in keys(store) if k.startswith("did_not_run")]


def test_did_not_run_run_two_empty_summaries(store, clock):
    """decision 0061: did_not_run/run when the two newest summaries are did_not_run, no rows."""
    summary(store, outcome="did_not_run", reason="config: bad")
    assert "did_not_run/run" not in keys(store)
    summary(store, outcome="did_not_run", reason="cannot read the controls: X")
    a = open_(store)["did_not_run/run"]
    assert "cannot read the controls" in a.body and a.priority == "default"
    summary(store, [("web1", "passed", "ok")], outcome="passed")
    assert "did_not_run/run" not in keys(store)


@pytest.mark.parametrize("control", ["kill_switch", "breaker"])
def test_zero_host_kill_or_breaker_summary_is_not_did_not_run_run(store, clock, control):
    """decision 0061: a did_not_run summary with no rows because the kill switch or breaker
    stopped a run selecting no host has its own alert source: no did_not_run/run duplicate."""
    flag = {"since": "2026-11-24T00:00:00+00:00", "by": "op", "reason": "stop"}
    for _ in range(2):
        summary(store, outcome="did_not_run", reason="stopped", **{control: flag})
    assert "did_not_run/run" not in keys(store)


def test_no_run_after_3h(store, clock):
    """decision 0061: no_run when the newest run_summary is more than 3 h old."""
    summary(store)
    assert "no_run" not in keys(store, 180)
    a = open_(store, 181)["no_run"]
    assert a.since == T0.isoformat(timespec="microseconds") and a.priority == "default"
    at(clock, 170)
    summary(store)
    assert "no_run" not in keys(store, 181)


def test_no_run_with_no_summary_counts_from_init(store, clock):
    """decision 0061: with no summary at all, the age comes from the state_init row."""
    store.ledger_append("state_init", None, {"by": "op", "state_id": "x"})
    assert "no_run" not in keys(store, 100)
    assert "no_run" in keys(store, 200)


def test_no_run_with_no_summary_and_no_init_is_source_failed(store, clock):
    """decision 0061 / 0021: no summary and no init row cannot tell: source_failed/no_run."""
    a = open_(store)["source_failed/no_run"]
    assert "no_run" in a.title


def test_apt_busy_not_alerted(store, clock):
    """Decision 0080 r4: a busy dpkg is a quiet skip; two summaries with it raise nothing."""
    summary(store, [("web1", "apt_busy", "apt is busy")])
    summary(store, [("web1", "apt_busy", "apt is busy")])
    assert "did_not_run/web1" not in keys(store)
