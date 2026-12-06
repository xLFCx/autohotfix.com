# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The `apt_outcome` row (decision 0080 r5, ruling R16): written only for a completed apt plan
of a host whose pass raised nothing; `first_seen` carries over per (name, version)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from autohotfix.apt.preview import AptRow
from autohotfix.apt.probe import AptBusy, AptProbeFailed
from autohotfix.engine import _apt_outcome as ao
from autohotfix.engine import _run_host
from autohotfix.engine.schedule import RowPlan
from autohotfix.state.store import Store
from tests.engine.test_run import NOW
from tests.engine.test_run_apt import WATCH, FakeApt, _apt_doc, _auto, _risky, _up, mk  # noqa: F401


def _outcomes(env):
    return [r.payload for r in env.rows(ao.KIND)]


def test_install_mode_applied_is_not_pending_and_needs_you_is(mk):  # noqa: F811
    env = mk(_apt_doc())
    rep = env.run(apt=FakeApt([_auto("examplelib"), _risky("examplesvc")]).fns())
    assert rep.outcome == "passed"
    (p,) = _outcomes(env)
    assert p["host"] == "web1" and p["at"] == NOW.isoformat(timespec="microseconds")
    assert [(x["name"], x["status"], x["label"]) for x in p["pending"]] == [
        ("examplesvc", "needs_you", "unconfirmed")
    ]
    x = p["pending"][0]
    assert (x["installed"], x["version"], x["first_seen"]) == ("1.0-1", "1.0-2", p["at"])


def test_failed_install_stays_pending(mk):  # noqa: F811
    env = mk(_apt_doc())
    env.run(apt=FakeApt([_auto("examplelib")], outcome="failed").fns())
    (p,) = _outcomes(env)
    assert [x["name"] for x in p["pending"]] == ["examplelib"]


def test_watch_mode_rows_are_pending(mk):  # noqa: F811
    env = mk(_apt_doc())
    env.run(apt=FakeApt([_auto("examplelib")], mode=WATCH).fns())
    (p,) = _outcomes(env)
    assert [(x["name"], x["status"]) for x in p["pending"]] == [("examplelib", "apt_watch")]


def test_regular_and_removal_rows_are_not_pending(mk):  # noqa: F811
    env = mk(_apt_doc())
    reg = AptRow(_up("examplereg"), "auto", "", None, security="regular")
    gone = AptRow(_up("examplegone", "1.0-1", ""), "new", "examplegone (removed)",
                  security="security")  # fmt: skip
    env.run(apt=FakeApt([reg, gone], mode=WATCH).fns())
    (p,) = _outcomes(env)
    assert p["pending"] == []


@pytest.mark.parametrize("err", [AptBusy("x"), AptProbeFailed("x")])
def test_no_outcome_when_the_plan_did_not_complete(mk, err):  # noqa: F811
    env = mk(_apt_doc())
    env.run(apt=FakeApt([_auto("examplelib")], raises=err).fns())
    assert _outcomes(env) == []


def test_cadence_run_writes_no_outcome(mk):  # noqa: F811
    env = mk(_apt_doc())
    env.run(apt=FakeApt([_auto("examplelib")], mode=WATCH).fns())
    later = NOW + timedelta(minutes=15)
    env.run(apt=FakeApt([_auto("examplelib")], mode=WATCH).fns(), now=lambda: later)
    assert len(_outcomes(env)) == 1 and len(env.rows("apt_index_refresh")) == 1


def test_an_error_after_the_refresh_writes_no_outcome(mk, monkeypatch):  # noqa: F811
    """C1 path 1: the pass raises after the refresh evidence is recorded; the host's rows
    become one did_not_run and no outcome is written (the previous one stands)."""
    env = mk(_apt_doc())

    def boom(*a, **k):
        raise RuntimeError("prune exploded")

    monkeypatch.setattr(_run_host, "prune_host", boom)
    rep = env.run(apt=FakeApt([_auto("examplelib")], mode=WATCH).fns())
    assert len(env.rows("apt_index_refresh")) == 1
    assert _outcomes(env) == []
    assert any(r.status == "did_not_run" and "prune exploded" in r.why for r in rep.rows)


def test_an_outcome_write_error_fails_the_run(mk, monkeypatch):  # noqa: F811
    env = mk(_apt_doc())

    def boom(*a, **k):
        raise OSError("disk full")

    monkeypatch.setattr(ao, "record", boom)
    rep = env.run(apt=FakeApt([_auto("examplelib")], mode=WATCH).fns())
    assert rep.outcome == "failed" and "apt outcome not recorded" in rep.reason


def _r(name, new, status="apt_watch"):
    return RowPlan("web1", "apt", name, "1", new, status, "security update; x", None)


def test_first_seen_carries_over_and_resets_on_a_new_version(tmp_path):
    s = Store(tmp_path / "s.db")
    t = [datetime(2026, 12, 1, h, tzinfo=UTC) for h in (0, 3, 6)]
    iso = [x.isoformat(timespec="microseconds") for x in t]
    try:
        ao.record(s, "web1", [_r("a", "2"), _r("b", "2")], t[0])
        s.ledger_append(ao.KIND, "web2", {"host": "web2", "at": "x", "pending": []})
        ao.record(s, "web1", [_r("a", "2"), _r("b", "3")], t[1])
        ao.record(s, "web1", [_r("a", "2"), _r("b", "3")], t[2])
        p = s.ledger_newest(ao.KIND, 1, host_id="web1")[0].payload
        assert {x["name"]: x["first_seen"] for x in p["pending"]} == {"a": iso[0], "b": iso[1]}
    finally:
        s.close()


def test_change_set_is_split_and_applied_rows_dropped():
    rows = [
        RowPlan("web1", "apt", "a b", "1 3", "2 4", "apply_in_window",
                "security update; risky; change t-1 failed", None),
        RowPlan("web1", "apt", "c", "1", "2", "apply_now",
                "security update; no restart needed; change t-2 passed", None),
        RowPlan("web1", "apt", "", None, None, "wait", "apt runs every 3 h", None),
        RowPlan("web1", "pip", "d", "1", "2", "needs_you", "security update; x", None),
    ]  # fmt: skip
    got = [(x["name"], x["installed"], x["version"]) for x in ao.pending(rows)]
    assert got == [("a", "1", "2"), ("b", "3", "4")]


def test_outcome_carries_mode_and_counts_for_the_board(mk):  # noqa: F811
    """Ruling R28: `mode` and `counts` ride in the outcome; regular rows are counted, an
    unconfirmed one counts as security, a removal counts nowhere."""
    env = mk(_apt_doc())
    reg = AptRow(_up("examplereg"), "auto", "", None, security="regular")
    env.run(apt=FakeApt([_auto("examplelib"), reg], mode=WATCH).fns())
    (p,) = _outcomes(env)
    assert p["counts"] == {"security": 1, "regular": 1}
    m = p["mode"]
    assert m["watch"] is True and set(m) == {"watch", "why", "last_run", "next_run"}
    assert all(v is None or isinstance(v, str) for k, v in m.items() if k != "watch")
