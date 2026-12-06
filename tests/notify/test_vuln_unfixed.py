# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`vuln_unfixed/<host>`: pip/npm vulnerabilities with no fixed release (decision 0081 r5)."""

from __future__ import annotations

from dataclasses import asdict
from datetime import timedelta

import pytest

from autohotfix.engine import run as engine_run
from autohotfix.engine.schedule import RowPlan
from autohotfix.notify import alerts as al
from autohotfix.notify import _vuln_unfixed as src
from autohotfix.notify._recovery import OWNED
from autohotfix.state import seen
from tests.notify._alert_fx import CFG, T0

NOW = T0 + timedelta(minutes=10)


def row(status="held_upstream", why="no fixed release for GHSA-1", unfixed=("GHSA-1",),
        host="web1", tree="pip", name="foo"):  # fmt: skip
    return RowPlan(host, tree, name, "1.0", None, status, why, None, ("GHSA-1",), tuple(unfixed))


def summary(store, *rows, minutes=0.0):
    p = {"outcome": "passed", "reason": "r", "kill_switch": None, "breaker": None}
    p |= {"rows": [asdict(r) for r in rows], "changes": []}
    store.ledger_append(engine_run.SUMMARY, None, p)


def got(store, now=NOW):
    return src.vuln_unfixed(store, CFG, now)


def test_registered_and_owned():
    names = [n for n, _ in al.SOURCES]
    assert names.index("vuln_unfixed") == names.index("apt_unoffered") + 1
    assert OWNED["vuln_unfixed"] == ("vuln_unfixed/",)


def test_alert_for_held_upstream_row(store, clock):
    seen.mark_seen(store, "web1", [("web1", "pip", "foo")], T0 - timedelta(days=2))
    summary(store, row())
    a = al.derive(store, CFG, NOW).alerts["vuln_unfixed/web1"]
    assert a.priority == "high" and "pip foo: GHSA-1" in a.body
    assert a.since == (T0 - timedelta(days=2)).isoformat(timespec="microseconds")
    assert "no fixed release yet" in a.body and "--host web1" in a.body
    assert "vuln_unfixed/web2" not in al.derive(store, CFG, NOW).alerts


def test_alert_for_partial_update_row(store, clock):
    summary(store, row(status="update", why="x; no fixed release for GHSA-1"))
    a, unknown = got(store)
    assert "vuln_unfixed/web1" in a and not unknown
    assert a["vuln_unfixed/web1"].since == "unknown"  # no row_seen record


def test_recovers_when_unfixed_empties(store, clock):
    summary(store, row())
    assert "vuln_unfixed/web1" in got(store)[0]
    summary(store, row(status="update", why="fixed", unfixed=()))
    a, unknown = got(store)
    assert a == {} and not unknown


def test_held_vulnerable_still_alerts(store, clock):
    why = "package hold by op until 2026-12-20: reason"
    summary(store, row(why=why))
    assert "vuln_unfixed/web1" in al.derive(store, CFG, NOW).alerts


def test_older_summary_without_key_reads_empty(store, clock):
    p = {"outcome": "passed", "reason": "r", "kill_switch": None, "breaker": None}
    r = asdict(row())
    del r["unfixed"]
    store.ledger_append(engine_run.SUMMARY, None, p | {"rows": [r], "changes": []})
    assert got(store) == ({}, frozenset())


def test_no_or_stale_summary_is_held_back(store, clock):
    a, unknown = got(store)
    assert a == {} and unknown == {"vuln_unfixed/web1", "vuln_unfixed/web2"}
    summary(store, row())
    a, unknown = got(store, T0 + timedelta(days=8))
    assert a == {} and "vuln_unfixed/web1" in unknown


def test_all_did_not_run_is_unknown(store, clock):
    summary(store, row(status="did_not_run", why="tree unreadable"))
    a, unknown = got(store)
    assert a == {} and unknown == {"vuln_unfixed/web1"}
    summary(store, row(status="did_not_run"), row(status="update", name="bar", why="w"))
    assert "vuln_unfixed/web1" in got(store)[0]  # a read row: not all did_not_run


def test_source_failure_is_source_failed(store, clock):
    summary(store, row())
    store.ledger_append(
        engine_run.SUMMARY, None,
        {"outcome": "passed", "reason": "r", "kill_switch": None, "breaker": None,
         "rows": [{"host": "web1", "status": "update", "unfixed": "GHSA-1"}], "changes": []},
    )  # fmt: skip
    d = al.derive(store, CFG, NOW)
    assert "source_failed/vuln_unfixed" in d.alerts and "vuln_unfixed/web1" not in d.alerts
    assert "vuln_unfixed/" in {p for p in __import__("autohotfix.notify._recovery",
        fromlist=["x"]).held_back(d.alerts)}  # fmt: skip


def test_raising_source_becomes_source_failed(store, clock, monkeypatch):
    def boom(s, c, n):
        raise RuntimeError("x")

    monkeypatch.setattr(
        al, "SOURCES", tuple((n, boom if n == "vuln_unfixed" else f) for n, f in al.SOURCES)
    )
    assert "source_failed/vuln_unfixed" in al.derive(store, CFG, NOW).alerts


@pytest.mark.parametrize("bad", [None, 3, [1]])
def test_wrong_shape_raises(store, clock, bad):
    from autohotfix.state.controls import ControlUnreadable

    store.ledger_append(
        engine_run.SUMMARY, None,
        {"outcome": "passed", "reason": "r", "kill_switch": None, "breaker": None,
         "rows": [{"host": "web1", "status": "update", "unfixed": bad}], "changes": []},
    )  # fmt: skip
    with pytest.raises(ControlUnreadable):
        got(store)
