# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""No RECOVERED for a key whose source could not be read (decisions 0061, 0063, 0021)."""

from __future__ import annotations

from datetime import timedelta

from autohotfix.config.model import Ntfy
from autohotfix.notify import Alert
from autohotfix.notify import alerts as al
from autohotfix.notify import deliver as d
from tests.notify._alert_fx import CFG, T0, at, failed_change, summary

CH = (Ntfy("a", "https://ntfy.example", "t", False, None),)


def _pass(store, clock, minutes: float):
    """One notify pass at T0+minutes: derive, due, record every send as accepted."""
    at(clock, minutes)
    now = T0 + timedelta(minutes=minutes)
    derived = al.derive(store, CFG, now)
    to_send, _ = d.due(store, CH, derived.alerts, now, covered=derived.covered)
    for s in to_send:
        d.record(store, s, True, "")
    return derived.alerts, {(s.key, s.event) for s in to_send}


def _recovered(sent) -> set[str]:
    return {k for k, e in sent if e == "recovered"}


def test_malformed_ack_row_no_recovered_for_needs_human(store, clock):
    """decision 0061 / 0063 / 0021: a malformed ack row makes needs_human unreadable: its open
    key is not RECOVERED; source_failed/needs_human goes out instead."""
    failed_change(store)
    _, sent = _pass(store, clock, 1)
    assert ("needs_human/web1/t1", "alert") in sent
    store.ledger_append("needs_human_ack", "web1", {"tag": "t1"})  # no by / reason
    alerts, sent = _pass(store, clock, 2)
    assert "source_failed/needs_human" in alerts
    assert ("source_failed/needs_human", "alert") in sent
    assert not {k for k in _recovered(sent) if k.startswith("needs_human/")}


def test_malformed_breaker_row_no_recovered_for_breaker(store, clock):
    """decision 0061 / 0063 / 0021: a malformed breaker_tripped row: no RECOVERED for breaker."""
    store.ledger_append("breaker_tripped", None, {"count": 3, "window_h": 24})
    _, sent = _pass(store, clock, 1)
    assert ("breaker", "alert") in sent
    store.ledger_append("breaker_tripped", None, {"count": 3})
    alerts, sent = _pass(store, clock, 2)
    assert "source_failed/breaker" in alerts and "breaker" not in _recovered(sent)


def test_bad_observe_row_no_recovered_for_any_observe_key(store, clock):
    """decision 0061 / 0063 / 0021: one bad observe row: no RECOVERED for any observe/*."""
    for h in ("web1", "web2"):
        store.ledger_append("observe_failed", h, {"host": h, "reason": "unreachable"})
    _, sent = _pass(store, clock, 60)
    assert {("observe/web1", "alert"), ("observe/web2", "alert")} <= sent
    store.ledger_append("observe_failed", None, {"reason": "x"})
    alerts, sent = _pass(store, clock, 61)
    assert "source_failed/observe" in alerts
    assert not {k for k in _recovered(sent) if k.startswith("observe/")}


def test_bad_summary_no_recovered_for_did_not_run(store, clock):
    """decision 0061 / 0063 / 0021: a bad run_summary: no RECOVERED for did_not_run/*."""
    for _ in range(2):
        summary(store, [("web1", "did_not_run", "x")], outcome="did_not_run")
    _, sent = _pass(store, clock, 1)
    assert ("did_not_run/web1", "alert") in sent
    store.ledger_append("run_summary", None, {"outcome": "passed"})  # no rows
    alerts, sent = _pass(store, clock, 2)
    assert "source_failed/did_not_run" in alerts
    assert not {k for k in _recovered(sent) if k.startswith("did_not_run/")}


def test_other_sources_still_recover_while_one_failed(store, clock):
    """decision 0063: only the failed source's keys are held back; others still recover."""
    failed_change(store)
    store.ledger_append("kill_switch_set", None, {"by": "op", "reason": "stop"})
    _pass(store, clock, 1)
    store.ledger_append("kill_switch_clear", None, {"by": "op", "reason": "done"})
    store.ledger_append("needs_human_ack", "web1", {"tag": "t1"})
    _, sent = _pass(store, clock, 2)
    assert _recovered(sent) == {"kill_switch"}


def test_needs_human_unreadable_holds_back_hold_recoveries(store, clock, monkeypatch):
    """decision 0061 / 0063: while needs_human is unreadable every hold alerts, and no hold/*
    is RECOVERED; readable again with the hold folded into the needs-human alert: still no
    RECOVERED for it (it is covered, not cleared); released: RECOVERED goes out."""
    failed_change(store, tag="t1")
    store.ledger_append("host_hold", "web1", {"reason": "rollback failed", "tag": "t1"})
    real = al.open_needs_human

    def boom(store):
        raise RuntimeError("unreadable")

    monkeypatch.setattr(al, "open_needs_human", boom)
    alerts, sent = _pass(store, clock, 1)
    assert {"source_failed/needs_human", "hold/web1"} <= set(alerts)
    assert ("hold/web1", "alert") in sent
    store.ledger_append("host_hold", "web2", {"reason": "rollback failed", "tag": "t9"})
    _pass(store, clock, 2)
    store.ledger_append("host_hold_release", "web2", {"by": "op", "reason": "checked"})
    _, sent = _pass(store, clock, 3)
    assert "hold/web2" not in _recovered(sent)  # needs_human unreadable: held back
    monkeypatch.setattr(al, "open_needs_human", real)
    alerts, sent = _pass(store, clock, 4)
    assert "needs_human/web1/t1" in alerts and "hold/web1" not in alerts
    assert ("needs_human/web1/t1", "alert") in sent
    assert _recovered(sent) == {"source_failed/needs_human", "hold/web2"}
    store.ledger_append("host_hold_release", "web1", {"by": "op", "reason": "checked"})
    _, sent = _pass(store, clock, 5)
    assert _recovered(sent) == {"hold/web1"}


def test_due_derives_the_held_back_keys_from_source_failed(store, clock):
    """decision 0063 / 0021: `due` alone, given only the alerts, holds back the failed
    source's keys (a caller that passes no `covered` still gets no false RECOVERED)."""
    for key in ("needs_human/web1/t1", "observe/web1", "breaker", "no_run"):
        d.record(store, d.Send("a", key, "alert", f"autohotfix: {key}", "b", "", "high"), True, "")
    failed = {
        k: Alert(k, "autohotfix: x", "b", "unknown", "default")
        for k in ("source_failed/needs_human", "source_failed/observe", "source_failed/no_run")
    }
    to_send, _ = d.due(store, CH, failed, T0, covered=frozenset())
    assert {s.key for s in to_send if s.event == "recovered"} == {"breaker"}
