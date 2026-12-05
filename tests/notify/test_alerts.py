# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Open alerts derived from the ledger and the controls (decision 0061)."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from autohotfix.engine import run as engine_run
from autohotfix.notify import BODY_MAX, TITLE_MAX
from autohotfix.notify import alerts as al
from autohotfix.state.controls import ControlUnreadable
from tests.notify._alert_fx import CFG, T0, ack, at, failed_change, keys, open_, summary

RLO, LRI = chr(0x202E), chr(0x2066)  # bidi override and isolate


def test_summary_constants_are_the_writers():
    """decision 0061: the readers use the same row kinds the writers record."""
    from autohotfix.notify import _run_sources
    from autohotfix.observe import sample

    assert _run_sources.SUMMARY == engine_run.SUMMARY
    assert (al.FAILED, al.RECOVERED) == (sample.FAILED, sample.RECOVERED)
    assert (al.NO_RUN_AFTER, al.OBSERVE_AFTER) == (timedelta(hours=3), timedelta(minutes=30))
    assert (TITLE_MAX, BODY_MAX) == (200, 2000)


def test_needs_human_opens_and_ack_clears(store, clock):
    """decision 0061: needs_human/<host>/<tag> is high and clears when acked (0023)."""
    summary(store)
    failed_change(store)
    a = open_(store)["needs_human/web1/t1"]
    assert (a.priority, a.title) == ("high", "autohotfix: needs-human web1")
    assert a.since == T0.isoformat(timespec="microseconds")
    ack(store)
    assert "needs_human/web1/t1" not in open_(store)


def test_body_names_closing_command(store, clock):
    """decision 0061: the body holds the exact `needs-human ack` command with host and tag."""
    failed_change(store, host="web2", tag="run-20261124-1")
    body = open_(store)["needs_human/web2/run-20261124-1"].body
    want = (
        "autohotfix needs-human ack --state <state> --host web2 --tag run-20261124-1"
        " --by <who> --reason <why>"
    )
    assert want in body
    assert "failed" in body and T0.isoformat(timespec="microseconds") in body


def test_breaker_opens_and_resume_clears(store, clock):
    """decision 0061: a recorded breaker trip (0025) is high and clears on resume."""
    store.ledger_append("breaker_tripped", None, {"count": 3, "window_h": 24})
    a = open_(store)["breaker"]
    assert a.priority == "high" and "3 needs-human results within 24 h" in a.body
    assert "autohotfix breaker resume --state <state> --config-dir <config-dir>" in a.body
    store.ledger_append("breaker_resume", None, {"by": "op", "reason": "reviewed"})
    assert "breaker" not in open_(store)


def test_hold_opens_and_release_clears(store, clock):
    """decision 0061: hold/<host> (0026) is high and clears on release."""
    store.ledger_append("host_hold", "web1", {"reason": "rollback failed: pip", "tag": "x"})
    a = open_(store)["hold/web1"]
    assert a.priority == "high" and "rollback failed: pip" in a.body
    assert "autohotfix hold release --state <state> --host web1" in a.body
    store.ledger_append("host_hold_release", "web1", {"by": "op", "reason": "checked"})
    assert "hold/web1" not in open_(store)


def test_hold_with_needs_human_tag_is_one_alert(store, clock):
    """decision 0061: a hold whose tag is an open needs-human's tag on that host: one alert."""
    failed_change(store, tag="t1")
    store.ledger_append("host_hold", "web1", {"reason": "rollback failed", "tag": "t1"})
    store.ledger_append("host_hold", "web2", {"reason": "rollback failed", "tag": "t1"})
    got = keys(store)
    assert "needs_human/web1/t1" in got and "hold/web1" not in got
    assert "hold/web2" in got  # same tag, other host: not said by any needs-human alert


def test_kill_switch_alert_low_priority(store, clock):
    """decision 0061: kill_switch (0034) is low and clears when the switch is cleared."""
    store.ledger_append("kill_switch_set", None, {"by": "op", "reason": "maintenance"})
    a = open_(store)["kill_switch"]
    assert a.priority == "low" and "maintenance" in a.body
    assert "autohotfix kill clear --state <state> --by <who> --reason <why>" in a.body
    store.ledger_append("kill_switch_clear", None, {"by": "op", "reason": "done"})
    assert "kill_switch" not in open_(store)


def _obs(store, kind, host="web1", reason="unreachable"):
    p = {"host": host, "reason": reason} if kind == al.FAILED else {"host": host}
    store.ledger_append(kind, host, p)


def test_observe_failed_after_30_min(store, clock):
    """decision 0061 / 0056: observe/<host> once its observe_failed row is 30 min old."""
    summary(store)
    _obs(store, al.FAILED)
    assert "observe/web1" not in keys(store, 29)
    a = open_(store, 30)["observe/web1"]
    assert a.priority == "default" and "unreachable" in a.body


def test_observe_recovered_clears(store, clock):
    """decision 0061: observe_recovered for the same host clears it."""
    _obs(store, al.FAILED)
    _obs(store, al.FAILED, host="web2")
    _obs(store, al.RECOVERED)
    got = keys(store, 60)
    assert "observe/web1" not in got and "observe/web2" in got


def test_observe_host_not_in_config_ignored(store, clock):
    """decision 0061: a host no longer in the live config raises no observe alert."""
    _obs(store, al.FAILED, host="gone1")
    assert "observe/gone1" not in keys(store, 60)


def test_unreadable_control_row_alerts_not_silent(store, clock):
    """decision 0061 / 0021: a malformed needs_human_ack row -> source_failed/needs_human
    naming the row id; the no_run and kill_switch alerts are still there."""
    store.ledger_append("state_init", None, {"by": "op", "state_id": "x"})
    failed_change(store)
    store.ledger_append("kill_switch_set", None, {"by": "op", "reason": "stop"})
    bad = store.ledger_append("needs_human_ack", "web1", {"tag": "t1", "secret": "s3cr3t"})
    alerts = open_(store, 400)
    a = alerts["source_failed/needs_human"]
    assert f"ledger row {bad}" in a.body and "ControlUnreadable" in a.body
    assert "usable" not in a.body  # the exception's own text is never shown
    assert "s3cr3t" not in a.body + a.title
    assert {"no_run", "kill_switch"} <= set(alerts)
    assert list(alerts) == sorted(alerts)


def test_source_failed_without_row_id_names_only_the_type(store, clock, monkeypatch):
    """decision 0061: an exception without a row id gives only its type, never its text."""

    def boom(_store):
        raise RuntimeError("password=hunter2 at 192.0.2.7")

    monkeypatch.setattr(al, "open_holds", boom)
    a = open_(store)["source_failed/hold"]
    assert "RuntimeError" in a.body and "hunter2" not in a.body and "192.0.2" not in a.body


def test_title_body_capped_and_safe(store, clock):
    """decision 0061: every recorded text passes `_text.safe`; title and body are capped."""
    why = "evil" + RLO + "right-to-left " + "x" * 5000
    store.ledger_append("host_hold", "web1", {"reason": why, "tag": "x"})
    store.ledger_append("kill_switch_set", None, {"by": "op" + LRI, "reason": why})
    for a in open_(store).values():
        assert len(a.title) <= TITLE_MAX and len(a.body) <= BODY_MAX
        assert RLO not in a.body and LRI not in a.body
    hold = open_(store)["hold/web1"]
    assert "\\u202e" in hold.body
    assert "autohotfix hold release --state <state> --host web1" in hold.body  # kept


def test_open_alerts_needs_aware_now(store):
    """decision 0061: time is injected and must carry a timezone."""
    with pytest.raises(ValueError):
        al.open_alerts(store, CFG, datetime(2026, 11, 24))


def test_source_failed_since_is_stable_across_passes(store, clock):
    """decision 0061: the same failure gives the same since and body on every pass; a
    ControlUnreadable's since is the offending row's recorded at."""
    at(clock, 7)
    bad = store.ledger_append("needs_human_ack", "web1", {"tag": "t1"})
    first, later = open_(store, 10), open_(store, 500)
    a, b = first["source_failed/needs_human"], later["source_failed/needs_human"]
    assert (a.since, a.body) == (b.since, b.body)
    row = next(r for r in store.ledger() if r.id == bad)
    assert a.since == row.at and f"since: {row.at}" in a.body


def test_source_failed_without_row_id_has_fixed_since(store, clock, monkeypatch):
    """decision 0061: no recorded time: the fixed marker, never the pass's now."""

    def boom(_store):
        raise RuntimeError("x")

    monkeypatch.setattr(al, "open_holds", boom)
    a, b = open_(store, 10)["source_failed/hold"], open_(store, 900)["source_failed/hold"]
    assert a.since == al.UNKNOWN_SINCE and (a.since, a.body) == (b.since, b.body)


def test_source_failed_row_lookup_failure_falls_back(store, clock, monkeypatch):
    """decision 0061: when the offending row cannot be looked up, since is the fixed marker."""
    bad = store.ledger_append("needs_human_ack", "web1", {"tag": "t1"})

    def gone(*a, **k):
        raise OSError("db gone at 192.0.2.7")

    monkeypatch.setattr(store, "ledger", gone)
    monkeypatch.setattr(store, "ledger_row", gone)  # the lookup (launch review B6)
    a = al._failed(store, "needs_human", ControlUnreadable(bad, "payload has no usable 'by'"))
    assert a.since == al.UNKNOWN_SINCE and f"ledger row {bad}" in a.body
    assert "db gone" not in a.body and "usable" not in a.body


def _osv(why="OSV /v1/querybatch: timed out"):
    from autohotfix.engine._run_cve import osv_failed

    return osv_failed(why)


def test_osv_outage_one_alert_for_many_hosts(store, clock):
    """decision 0061 plan 12, decision 0064 r5: an OSV outage on three hosts is exactly one
    `vulnerability_lookup` alert and no `did_not_run/<host>`."""
    rows = [(h, "did_not_run", _osv()) for h in ("web1", "web2", "web3")]
    for _ in range(2):
        at(clock, 0)
        summary(store, rows, outcome="did_not_run")
    alerts = open_(store)
    assert keys(store) == ["vulnerability_lookup"]
    a = alerts["vulnerability_lookup"]
    assert (a.title, a.priority) == ("autohotfix: vulnerability lookup failed", "default")
    assert "OSV /v1/querybatch: timed out" in a.body
    assert "check the route to the vulnerability database (global.cve.osv_url)" in a.body


def test_osv_row_plus_real_failure_still_alerts_host(store, clock):
    """decision 0061 plan 12: a host with a real did_not_run row in both summaries keeps its
    alert, and names that row, not the OSV one; the outage alert is separate."""
    rows = [("web1", "did_not_run", _osv()), ("web1", "did_not_run", "preview did not pass: disk")]
    for _ in range(2):
        summary(store, rows, outcome="did_not_run")
    alerts = open_(store)
    assert sorted(alerts) == ["did_not_run/web1", "vulnerability_lookup"]
    assert "preview did not pass: disk" in alerts["did_not_run/web1"].body
    assert "vulnerability lookup failed" not in alerts["did_not_run/web1"].body


def test_inventory_failure_counts_for_host(store, clock):
    """decision 0064 r5 amended: a tree that could not be listed has its own wording and
    still raises `did_not_run/<host>`, with no `vulnerability_lookup`."""
    from autohotfix.engine._run_cve import unreadable

    for _ in range(2):
        summary(store, [("web1", "did_not_run", unreadable("lock has workspace paths"))])
    alerts = open_(store)
    assert list(alerts) == ["did_not_run/web1"]
    assert "could not read the tree" in alerts["did_not_run/web1"].body


def test_vulnerability_lookup_opens_on_either_summary_since_older(store, clock):
    """decision 0061 plan 12: it opens when either newest summary has the row; since is the
    older summary that carries one (or the only one)."""
    summary(store)
    at(clock, 5)
    summary(store, [("web1", "did_not_run", _osv("first"))], outcome="did_not_run")
    a = open_(store, 6)["vulnerability_lookup"]
    first_at = a.since
    assert "first" in a.body
    at(clock, 20)
    summary(store, [("web1", "did_not_run", _osv("second"))], outcome="did_not_run")
    b = open_(store, 21)["vulnerability_lookup"]
    assert b.since == first_at and "second" in b.body
    summary(store)  # older one still has a row: stays open, older of the carriers
    c = open_(store, 22)["vulnerability_lookup"]
    assert c.since != first_at and "second" in c.body


def test_vulnerability_lookup_clears_and_recovers(store, clock):
    """decision 0061 plan 12, decision 0063: two clean newest summaries close it, and the
    deliver path sends RECOVERED."""
    from autohotfix.config.model import Ntfy
    from autohotfix.notify import deliver as d

    chan = Ntfy("a", "https://ntfy.example", "t", False, None)
    summary(store, [("web1", "did_not_run", _osv())], outcome="did_not_run")
    summary(store, [("web1", "did_not_run", _osv())], outcome="did_not_run")
    alerts = open_(store)
    to, _ = d.due(store, (chan,), alerts, T0, covered=frozenset())
    at(clock, 0)
    d.record(store, to[0], True, "")
    summary(store)
    assert "vulnerability_lookup" in open_(store)
    summary(store)
    now = T0 + timedelta(hours=1)
    assert open_(store, 60) == {}
    to, _ = d.due(store, (chan,), {}, now, covered=frozenset())
    assert [(x.event, x.key) for x in to] == [("recovered", "vulnerability_lookup")]
    assert to[0].title == "autohotfix: vulnerability lookup failed: RECOVERED"
