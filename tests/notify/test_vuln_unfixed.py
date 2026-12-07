# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`vuln_unfixed/<host>`: pip/npm vulnerabilities with no fixed release (decision 0081 r5).

A key is RECOVERED only when the host's trees were READ (`read_trees` of the newest summary,
decision 0021): never inferred from the shape of the rows."""

from __future__ import annotations

from dataclasses import asdict
from datetime import timedelta
from types import SimpleNamespace as NS

import pytest

from autohotfix.engine import run as engine_run
from autohotfix.engine.schedule import RowPlan
from autohotfix.notify import _vuln_unfixed as src
from autohotfix.notify import alerts as al
from autohotfix.notify._recovery import OWNED, held_back, is_held
from autohotfix.state import seen
from autohotfix.state.controls import ControlUnreadable
from tests.notify._alert_fx import T0

NOW = T0 + timedelta(minutes=10)
APP, OTHER = "/srv/app", "/srv/other"


def tree(path, enabled=True):
    return NS(path=path, kind="pip", enabled=enabled)


CFG = NS(
    hosts=(
        NS(id="web1", trees=(tree(APP),)),
        NS(id="web2", trees=(tree(APP),)),
        NS(id="two", trees=(tree(APP), tree(OTHER))),
        NS(id="bare", trees=(tree(OTHER, enabled=False),)),
    )
)


def row(status="held_upstream", why="no fixed release for GHSA-1", unfixed=("GHSA-1",),
        host="web1", tree=APP, name="foo", vulns=("GHSA-1",)):  # fmt: skip
    return RowPlan(host, tree, name, "1.0", None, status, why, None, tuple(vulns), tuple(unfixed))


def hrow(status, host="web1"):
    return RowPlan(host, "", "", None, None, status, "why", None)


def summary(store, *rows, read=(("web1", APP), ("web2", APP), ("two", APP), ("two", OTHER))):
    p = {"outcome": "passed", "reason": "r", "kill_switch": None, "breaker": None}
    p |= {"rows": [asdict(r) for r in rows], "changes": []}
    if read is not None:
        p["read_trees"] = [list(x) for x in read]
    store.ledger_append(engine_run.SUMMARY, None, p)


def got(store, now=NOW):
    return src.vuln_unfixed(store, CFG, now)


def test_registered_and_owned():
    names = [n for n, _ in al.SOURCES]
    assert names.index("vuln_unfixed") == names.index("apt_unoffered") + 1
    assert OWNED["vuln_unfixed"] == ("vuln_unfixed/",)


def test_alert_for_held_upstream_row(store, clock):
    seen.mark_seen(store, "web1", [("web1", "pip", "foo")], T0 - timedelta(days=2))
    seen.mark_seen(store, "web1", [("web1", APP, "foo")], T0 - timedelta(days=2))
    summary(store, row())
    a = al.derive(store, CFG, NOW).alerts["vuln_unfixed/web1"]
    assert a.priority == "high" and f"{APP} foo: GHSA-1" in a.body
    assert a.since == (T0 - timedelta(days=2)).isoformat(timespec="microseconds")
    assert "no fixed release yet" in a.body and "--host web1" in a.body
    assert "vuln_unfixed/web2" not in al.derive(store, CFG, NOW).alerts


def test_alert_for_partial_update_row(store, clock):
    summary(store, row(status="update", why="x; no fixed release for GHSA-1"))
    a, unknown = got(store)
    assert "vuln_unfixed/web1" in a and "vuln_unfixed/web1" not in unknown
    assert a["vuln_unfixed/web1"].since == "unknown"  # no row_seen record


def test_recovers_when_the_row_is_gone_on_a_read_tree(store, clock):
    """positive control: a READ tree with no unfixed row is a real recovery"""
    summary(store, row())
    assert "vuln_unfixed/web1" in got(store)[0]
    summary(store)  # the package was removed; the tree was read, zero rows
    a, unknown = got(store)
    assert a == {} and "vuln_unfixed/web1" not in unknown
    summary(store, row(status="update", why="fixed", unfixed=()))
    assert got(store)[0] == {}


def test_held_vulnerable_still_alerts(store, clock):
    why = "package hold by op until 2026-12-20: reason"
    summary(store, row(why=why))
    assert "vuln_unfixed/web1" in al.derive(store, CFG, NOW).alerts


def test_host_with_no_enabled_tree_has_no_key(store, clock):
    summary(store, row())
    a, unknown = got(store)
    assert not any(k.endswith("/bare") for k in (*a, *unknown))


@pytest.mark.parametrize("status", ["paused", "held", "lock_busy", "kill_switch", "breaker",
                                    "did_not_run"])  # fmt: skip
def test_unread_host_status_keeps_the_open_alert(store, clock, status):
    summary(store, row())
    summary(store, hrow(status), read=())  # nothing was read
    a, unknown = got(store)
    assert a == {} and "vuln_unfixed/web1" in unknown
    assert is_held("vuln_unfixed/web1", frozenset(unknown))


@pytest.mark.parametrize("what", ["config", "controls", "package holds"])
def test_empty_rows_summary_is_held_back(store, clock, what):
    summary(store, row())
    summary(store, read=())  # a run that read nothing writes no rows and no trees
    a, unknown = got(store)
    assert a == {} and {"vuln_unfixed/web1", "vuln_unfixed/web2"} <= unknown


def test_host_not_selected_is_held_back(store, clock):
    summary(store, row())
    summary(store, read=(("web2", APP),))  # web1 was not in this run
    assert "vuln_unfixed/web1" in got(store)[1] and "vuln_unfixed/web2" not in got(store)[1]


def test_one_tree_did_not_run_beside_a_read_tree(store, clock):
    summary(store, row(host="two", tree=OTHER), row(host="two", tree=APP, name="bar",
            unfixed=()))  # fmt: skip
    summary(store, RowPlan("two", OTHER, "", None, None, "did_not_run", "w", None),
            read=(("two", APP),))  # fmt: skip
    a, unknown = got(store)
    assert "vuln_unfixed/two" in unknown and "vuln_unfixed/two" not in a


def test_one_unread_tree_still_holds_back_an_alerting_host(store, clock):
    summary(store, row(host="two", tree=APP), read=(("two", APP),))
    a, unknown = got(store)
    assert "vuln_unfixed/two" in unknown and "vuln_unfixed/two" not in a


def test_summary_without_read_trees_holds_everything_back(store, clock):
    summary(store, row(), read=None)
    a, unknown = got(store)
    assert a == {} and unknown == {"vuln_unfixed/web1", "vuln_unfixed/web2", "vuln_unfixed/two"}


def test_no_or_stale_summary_is_held_back(store, clock):
    a, unknown = got(store)
    assert a == {} and unknown == {"vuln_unfixed/web1", "vuln_unfixed/web2", "vuln_unfixed/two"}
    summary(store, row())
    a, unknown = got(store, T0 + timedelta(days=8))
    assert a == {} and "vuln_unfixed/web1" in unknown


def test_older_summary_without_unfixed_key_reads_empty(store, clock):
    """A 0.1.4 summary: no `unfixed` key and no held_upstream status (its no-fix row was
    needs_you, which the alert does not read for `vulns`)."""
    p = {"outcome": "passed", "reason": "r", "kill_switch": None, "breaker": None}
    r = asdict(row(status="needs_you"))
    del r["unfixed"]
    store.ledger_append(
        engine_run.SUMMARY, None, p | {"rows": [r], "changes": [], "read_trees": [["web1", APP]]}
    )
    assert got(store)[0] == {}


def test_raising_source_becomes_source_failed(store, clock, monkeypatch):
    def boom(s, c, n):
        raise RuntimeError("x")

    monkeypatch.setattr(
        al, "SOURCES", tuple((n, boom if n == "vuln_unfixed" else f) for n, f in al.SOURCES)
    )
    d = al.derive(store, CFG, NOW)
    assert "source_failed/vuln_unfixed" in d.alerts
    assert is_held("vuln_unfixed/web1", held_back(d.alerts))


@pytest.mark.parametrize("bad", ["GHSA-1", 3, [1]])
def test_wrong_shape_is_source_failed(store, clock, bad):
    p = {"outcome": "passed", "reason": "r", "kill_switch": None, "breaker": None}
    rows = [{"host": "web1", "status": "update", "tree": APP, "name": "f", "unfixed": bad}]
    store.ledger_append(
        engine_run.SUMMARY, None, p | {"rows": rows, "changes": [], "read_trees": [["web1", APP]]}
    )
    with pytest.raises(ControlUnreadable):
        got(store)
    d = al.derive(store, CFG, NOW)
    assert "source_failed/vuln_unfixed" in d.alerts and "vuln_unfixed/web1" not in d.alerts


# ---- final review, Review Focus 1: a held row with a FIXABLE vulnerability still alerts ----

HOLD_WHY = "package hold by op until 2026-12-20 12:00 UTC: reason; 2.0 would fix GHSA-2"
PIN_WHY = "blocked by bar 1.0 requires foo<2; 2.0 fixes GHSA-2"


@pytest.mark.parametrize("why", [HOLD_WHY, PIN_WHY])
def test_held_fixable_vulnerable_still_alerts(store, clock, why):
    """0081 r5 "a held package with a known vulnerability still alerts": (a) a package hold on
    a package that then gets a FIXABLE CVE, (b) a pin-blocked vulnerable package. `unfixed` is
    empty, so only the held row's `vulns` can carry it: vuln_unfixed/<host> opens, high, and
    names the ids; it recovers once the read tree no longer has the held vulnerable row."""
    summary(store, row(why=why, unfixed=(), vulns=("GHSA-2",)))
    a = al.derive(store, CFG, NOW).alerts["vuln_unfixed/web1"]
    assert a.priority == "high" and f"{APP} foo: GHSA-2" in a.body
    assert "held back" in a.body
    summary(store, row(status="apply_now", why="2.0 fixes GHSA-2", unfixed=(), vulns=("GHSA-2",)))
    a2, unknown = got(store)
    assert a2 == {} and "vuln_unfixed/web1" not in unknown  # a real recovery


@pytest.mark.parametrize("status", ["apply_now", "wait", "needs_you", "refused", "major"])
def test_fixable_vulnerability_on_a_row_that_is_not_held_raises_no_vuln_unfixed(store, clock,
                                                                               status):  # fmt: skip
    """Only a held row hides its fix; other rows install it or show it in Needs you/Automatic."""
    summary(store, row(status=status, why="fixes GHSA-2", unfixed=(), vulns=("GHSA-2",)))
    assert got(store)[0] == {}


def test_held_row_with_a_wrong_vulns_is_source_failed(store, clock):
    p = {"outcome": "passed", "reason": "r", "kill_switch": None, "breaker": None}
    rows = [{"host": "web1", "status": "held_upstream", "tree": APP, "name": "f", "unfixed": [],
             "vulns": "GHSA-2"}]  # fmt: skip
    store.ledger_append(
        engine_run.SUMMARY, None, p | {"rows": rows, "changes": [], "read_trees": [["web1", APP]]}
    )
    with pytest.raises(ControlUnreadable):
        got(store)


@pytest.mark.parametrize("why", ["release lookup failed: FetchError (decision 0004)",
                                 "preview did not run: x"])  # fmt: skip
def test_did_not_run_row_with_vulns_holds_the_key_back(store, clock, why):
    """Re-review N1 (0021): a did_not_run row with `vulns` on a read tree was not planned to a
    verdict, so whether its fix is still held is unknown: the key is held back, never
    RECOVERED, and never opened from that row alone."""
    summary(store, row(why=HOLD_WHY, unfixed=(), vulns=("GHSA-2",)))
    assert "vuln_unfixed/web1" in got(store)[0]
    summary(store, row(status="did_not_run", why=why, unfixed=(), vulns=("GHSA-2",)))
    a, unknown = got(store)
    assert a == {} and "vuln_unfixed/web1" in unknown
    d = al.derive(store, CFG, NOW)
    assert is_held("vuln_unfixed/web1", held_back(d.alerts, d.covered))


def test_did_not_run_row_beside_an_alerting_row_keeps_the_alert(store, clock):
    summary(store, row(name="bar"), row(status="did_not_run", why="x", unfixed=(),
                                        vulns=("GHSA-2",)))  # fmt: skip
    a, unknown = got(store)
    assert "vuln_unfixed/web1" not in unknown
    assert "vuln_unfixed/web1" in a and "bar: GHSA-1" in a["vuln_unfixed/web1"].body
