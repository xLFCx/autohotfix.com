# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The `apt_outcome` row (decision 0080 r5, ruling R16): written only for a completed apt plan
of a host whose pass raised nothing; `first_seen` carries over per (name, version)."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from autohotfix.apt.preview import AptRow
from autohotfix.apt.probe import AptBusy, AptProbeFailed
from autohotfix.engine import _apt_outcome as ao
from autohotfix.engine import _run_host
from autohotfix.engine.schedule import RowPlan
from autohotfix.lanes.result import Step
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


# --- I1: a kernel the same run's reboot change installed never alerts (0080 r5) ----------


def _kernel_run(mk, rig):  # noqa: F811
    """An install-mode host whose apt plan has one security kernel row (reboot_work) and
    whose reboot window is open; the reboot phase runs `rig`'s change."""
    from autohotfix.config.write import load_live
    from tests.engine.test_run_reboot import _cfgdoc, _hostdoc, _run

    env = mk(_cfgdoc([_hostdoc("web1", 101)]))
    k = AptRow(_up("linux-image-amd64"), "reboot_work", "kernel", None, security="security")
    rep = _run(env, rig, apt=FakeApt([k, AptRow(_up("examplereg"), "reboot_work", "kernel",
                                                None, security="regular")]).fns())  # fmt: skip
    return env, rep, load_live(env.cfg)[1]


def _alerts(env, cfg):
    from autohotfix.notify._apt_source import apt_security

    s = env.store()
    try:
        return apt_security(s, cfg, NOW)
    finally:
        s.close()


def test_kernel_installed_by_a_passed_reboot_does_not_alert(mk):  # noqa: F811
    from tests.engine.test_run_reboot import Rig

    rig = Rig()
    env, rep, cfg = _kernel_run(mk, rig)
    assert [c[0] for c in rig.calls] == ["web1"] and rep.outcome == "passed"
    first, after = _outcomes(env)
    assert [x["name"] for x in first["pending"]] == ["linux-image-amd64"]
    assert first["counts"] == {"security": 1, "regular": 1}
    assert after["pending"] == [] and after["counts"] == {"security": 0, "regular": 0}
    assert after["installed_by"] == rig.calls[0][3]
    assert {k: v for k, v in after.items() if k not in ("pending", "counts", "installed_by")} == {
        k: v for k, v in first.items() if k not in ("pending", "counts")
    }
    alerts, covered = _alerts(env, cfg)
    assert alerts == {} and covered == frozenset()


@pytest.mark.parametrize("res", ["failed", "held"])
def test_failed_or_held_reboot_keeps_the_kernel_pending(mk, res):  # noqa: F811
    from tests.engine.test_run_reboot import Rig, _res

    r = _res("failed", hold=True) if res == "held" else _res("failed")
    env, _rep, cfg = _kernel_run(mk, Rig(results={"web1": r}))
    (p,) = _outcomes(env)  # nothing amended
    assert [x["name"] for x in p["pending"]] == ["linux-image-amd64"]
    alerts, _ = _alerts(env, cfg)
    assert list(alerts) == ["apt_security/web1"]
    assert alerts["apt_security/web1"].priority == "urgent"


def test_after_reboot_unit(tmp_path):
    s = Store(tmp_path / "s.db")
    try:
        assert ao.after_reboot(s, "web1", [("a", "2")], "t-1") is None  # no outcome: nothing
        ao.record(s, "web1", [_r("a", "2"), _r("b", "2")], NOW)
        assert ao.after_reboot(s, "web1", [], "t-1") is None  # nothing installed
        ao.after_reboot(s, "web1", [("a", "2"), ("a", "9")], "t-2")
        p = s.ledger_newest(ao.KIND, 1, host_id="web1")[0].payload
        assert [x["name"] for x in p["pending"]] == ["b"] and p["installed_by"] == "t-2"
        assert "counts" not in p  # an outcome without counts gets none invented
    finally:
        s.close()


# --- R29: config-refused security rows count nowhere; held / kept-back / phased do ---------


def test_config_refused_security_rows_count_nowhere(mk):  # noqa: F811
    from autohotfix.config.write import load_live

    env = mk(_apt_doc())
    rows = [
        AptRow(_up("exampleexcl"), "excluded", "excluded by config", security="security"),
        AptRow(_up("exampledock"), "origin_off", "origin Docker switched off",
               security="security"),
        AptRow(_up("examplehold"), "held_back", "held back by apt", security="security"),
        AptRow(_up("examplephase"), "deferred", "phased", security="security"),
    ]  # fmt: skip
    for mode in (WATCH, None):
        e = mk(_apt_doc()) if mode is None else env
        apt = FakeApt(rows) if mode is None else FakeApt(rows, mode=mode)
        rep = e.run(apt=apt.fns())
        listed = {r.name: r.status for r in rep.rows if r.tree == "apt" and r.name}
        assert listed["exampleexcl"] == "refused"  # still listed (host page, explain)
        (p,) = _outcomes(e)
        assert sorted(x["name"] for x in p["pending"]) == ["examplehold", "examplephase"]
        assert p["counts"] == {"security": 2, "regular": 0}
        alerts, _ = _alerts(e, load_live(e.cfg)[1])
        assert alerts["apt_security/web1"].title == "2 security updates pending on web1"


def test_a_refused_change_is_not_config_refused():
    rows = [
        RowPlan("web1", "apt", "a", "1", "2", "refused",
                "security update; unexpected error after a change ran", None),
        RowPlan("web1", "apt", "b", "1", "2", "refused", "security update; excluded by config",
                None),
        RowPlan("web1", "apt", "c", "1", "2", "refused",
                "security update (unconfirmed); origin Docker switched off", None),
    ]  # fmt: skip
    assert [x["name"] for x in ao.pending(rows)] == ["a"]  # R11: a refused change is pending
    assert ao.counts(rows) == {"security": 1, "regular": 0}


class StaleIndexApt(FakeApt):
    """apt exited 0 but kept an old index."""

    def plan(self, runner, host, fetch_copies=True):
        p = super().plan(runner, host, fetch_copies)
        return replace(p, refreshed=Step("index refresh", False, "W: Failed to fetch x"))


def test_a_stale_index_with_nothing_pending_is_did_not_run_and_never_clears(mk):  # noqa: F811
    env = mk(_apt_doc())
    env.run(apt=FakeApt([_auto("examplelib")], mode=WATCH).fns())
    before = _outcomes(env)
    apt = StaleIndexApt([], mode=WATCH)
    for h in (3, 4):  # one hour apart: a stale refresh does not start the 3 h wait
        rep = env.run(apt=apt.fns(), now=lambda h=h: NOW + timedelta(hours=h))
        (r,) = [r for r in rep.rows if r.tree == "apt"]
        assert r.status == "did_not_run" and "W: Failed to fetch x" in r.why
    assert apt.planned == 2 and _outcomes(env) == before


def test_a_stale_index_still_installs_and_records_what_it_lists(mk):  # noqa: F811
    env = mk(_apt_doc())
    apt = StaleIndexApt([_auto("examplelib")])
    rep = env.run(apt=apt.fns())
    assert [names for names, _ in apt.applied] == [("examplelib",)]
    assert "did_not_run" in {r.status for r in rep.rows if r.tree == "apt"}
