# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""apt in `run_once` (engine/_run_apt.py): rows, the window, the fair queue shared with
pip/npm, halt on failure, rollback and holds. Fake apt functions (plan / apply / rollback),
the fake runner, lanes and change of tests/engine/test_run.py, and a real Store in tmp.
Nothing contacts a host or the network."""

from __future__ import annotations

import argparse
from dataclasses import replace
from datetime import timedelta
from fnmatch import fnmatchcase

import pytest

from autohotfix._cli_explain import explain
from autohotfix.apt.mode import AptMode, AptModeUnknown
from autohotfix.apt.parse import AptUpgrade
from autohotfix.apt.preview import AptPlan, AptRow
from autohotfix.apt.probe import AptBusy, AptProbeFailed
from autohotfix.engine._run_apt import AptFns
from autohotfix.engine.run import exit_code
from autohotfix.lanes.result import LaneResult, RollbackResult, Step
from autohotfix.pickup.probe import UnitState
from autohotfix.pickup.run import PickupResult
from autohotfix.state.holds import open_holds
from autohotfix.state.needs_human import open_needs_human
from tests.engine.test_run import (
    APP,
    NOW,
    OLD,
    PKG_HOLD_WHY,
    SVC,
    Env,
    _doc,
    _host,
    _pkg_hold,
    _simple,
)

DEB = "/var/cache/apt/archives/{}_{}_amd64.deb"
NET = {"kind": "proxmox", "cluster": "lab", "vmid": 101, "node": "pve1", "guest_type": "lxc"}
BUSY = "apt is busy (another package manager is running)"
INSTALL = AptMode(False, "unattended-upgrades not installed", None, None)  # decision 0080 r1
WATCH = AptMode(True, "unattended-upgrades on", None, None)
UNCONFIRMED = "security update (unconfirmed); "  # the label of an unlabelled row (R9)


@pytest.fixture
def mk(tmp_path):
    n = iter(range(1000))

    def make(doc):
        d = tmp_path / f"env{next(n)}"
        d.mkdir()
        return Env(d, doc)

    return make


def _up(name, old="1.0-1", new="1.0-2"):
    return AptUpgrade(name, old, new, "amd64", "Debian:12/stable-security")


def _auto(name):
    return AptRow(_up(name), "auto", "", DEB.format(name, "1.0-1"))


def _risky(name, deb=True):
    return AptRow(_up(name), "risky", f"{name} ships a systemd service unit",
                  DEB.format(name, "1.0-1") if deb else None)  # fmt: skip


class FakeApt:
    def __init__(self, rows=(), *, raises=None, outcome="passed", rollback_ok=True, busy=False,
                 mode=INSTALL):  # fmt: skip
        self.rows = tuple(rows)
        self.mode_of = mode  # an AptMode, or an exception the mode read raises (0080 r1)
        self.modes = 0
        self.planned = 0
        self.fetched: list[bool] = []
        self.raises = raises
        self.outcome = outcome
        self.rollback_ok = rollback_ok
        self.busy = busy  # the apply hits the dpkg lock: did_not_run after on_write_start
        self.applied: list[tuple[tuple[str, ...], str]] = []
        self.rolled: list[LaneResult] = []

    def mode(self, runner):
        self.modes += 1
        if isinstance(self.mode_of, BaseException):
            raise self.mode_of
        return self.mode_of

    def plan(self, runner, host, fetch_copies=True):
        self.planned += 1
        self.fetched.append(fetch_copies)  # I2: watch mode fetches no rollback copies
        if self.raises is not None:
            raise self.raises
        return AptPlan(self.rows, Step("apt-get update", True, "W: one warning"), False)

    def apply(self, runner, rows, tag, on_write_start):
        self.applied.append((tuple(r.up.qualified for r in rows), tag))
        on_write_start()
        before = {r.up.qualified: r.up.old for r in rows}
        snap = {"examplelib": "2.0\tii"}
        if self.busy:
            steps = (Step("apt-get install", False, "the apt/dpkg lock is held"),)
            return LaneResult("did_not_run", True, None, steps, (), (), before=before,
                              pkg_snapshot=snap)  # fmt: skip
        ok = self.outcome == "passed"
        steps = (Step("apt-get install", ok, "" if ok else "rc 100: dpkg error"),)
        after = {r.up.qualified: r.up.new for r in rows}
        backups = tuple(r.rollback_deb for r in rows)
        return LaneResult(self.outcome, True, None, steps, backups, (), install_sent=True,
                          before=before, after=after, write_sent=True,
                          pkg_snapshot=snap)  # fmt: skip

    def rollback(self, runner, res):
        self.rolled.append(res)
        ok = self.rollback_ok
        return RollbackResult(ok, True, (Step("versions restored", ok, "" if ok else "x"),))

    def fns(self):
        return AptFns(plan=self.plan, apply=self.apply, rollback=self.rollback, mode=self.mode)


def _apt_doc(hv=None, window=("10:00", "14:00"), trees=(APP,)):
    h = _host("web1", "192.0.2.10", list(trees), window)
    if hv is not None:
        h["hypervisor"] = NET | {"pre_risky": hv}
    return _doc([h])


def _apt_rows(rep):
    return [(r.name, r.status) for r in rep.rows if r.tree == "apt"]


def _row(rep, name):
    return next(r for r in rep.rows if r.tree == "apt" and r.name == name)


def test_auto_rows_are_one_change_with_every_package(mk):
    """decisions 0028, 0029: every auto row goes into ONE apt change (one change_started and
    one change_apt row, tree "apt"); each package keeps its own row with installed/target."""
    env = mk(_apt_doc())
    apt = FakeApt([_auto("examplelib"), _auto("examplepkg")])
    rep = env.run(apt=apt.fns())
    assert [names for names, _ in apt.applied] == [("examplelib", "examplepkg")]
    assert _apt_rows(rep) == [("examplelib", "apply_now"), ("examplepkg", "apply_now")]
    r = _row(rep, "examplepkg")
    assert (r.installed, r.target) == ("1.0-1", "1.0-2") and r.why.endswith("passed")
    (start,) = env.rows("change_started")
    assert start.payload["tree"] == "apt" and start.payload["lane"] == "apt"
    (ch,) = env.rows("change_apt")
    p = ch.payload
    assert p["outcome"] == "passed" and p["all_checks_ran"] is True and p["tree"] == "apt"
    assert p["tag"] == start.payload["tag"] == apt.applied[0][1]
    assert [c["name"] for c in p["changes"]] == ["examplelib", "examplepkg"]
    assert p["pkg_snapshot"]["count"] == 1  # only the digest reaches the ledger
    (refresh,) = env.rows("apt_index_refresh")
    assert refresh.payload["step"] == {"name": "apt-get update", "ok": True,
                                       "detail": "W: one warning"}  # fmt: skip
    assert rep.outcome == "passed" and exit_code(rep) == 0


def test_risky_row_with_no_hypervisor_is_needs_you_and_no_change(mk):
    """decision 0036: a risky package needs the safety net; with none configured it is
    needs_you (not did_not_run: exit 0) and nothing is applied."""
    env = mk(_apt_doc())
    apt = FakeApt([_risky("examplesvc")])
    rep = env.run(apt=apt.fns())
    r = _row(rep, "examplesvc")
    assert r.status == "needs_you" and "set hypervisor.pre_risky" in r.why
    assert apt.applied == [] and env.rows("change_started") == []
    assert rep.outcome == "passed" and exit_code(rep) == 0


def test_risky_row_with_a_net_and_no_secrets_dir_is_needs_you(mk):
    """decisions 0036, 0048, 0050: pre_risky snapshot needs the hypervisor credentials; a run
    without --secrets-dir leaves the risky row needs_you (the net is tests/engine/test_run_net.py)."""
    env = mk(_apt_doc(hv="snapshot"))
    apt = FakeApt([_risky("examplesvc")])
    rep = env.run(apt=apt.fns())
    r = _row(rep, "examplesvc")
    assert r.status == "needs_you" and "run with --secrets-dir" in r.why
    assert "not built yet" not in r.why and apt.applied == []


def test_risky_row_without_a_rollback_copy_is_never_automatic(mk):
    """decision 0028 (Review Focus 2): no way back means a person decides, even with
    pre_risky none."""
    env = mk(_apt_doc(hv="none"))
    apt = FakeApt([_risky("examplesvc", deb=False)])
    rep = env.run(apt=apt.fns())
    assert _row(rep, "examplesvc").status == "needs_you" and apt.applied == []


def test_risky_with_no_net_outside_the_window_waits_for_it(mk):
    """decisions 0029, 0036: pre_risky none, outside the window: outside_window with when."""
    env = mk(_apt_doc(hv="none", window=("20:00", "22:00")))
    apt = FakeApt([_risky("examplesvc")])
    rep = env.run(apt=apt.fns())
    r = _row(rep, "examplesvc")
    assert r.status == "outside_window" and r.when == "2026-11-24T20:00:00+00:00"
    assert apt.applied == []


def test_risky_with_no_net_in_the_window_is_its_own_change(mk):
    """decisions 0029, 0036: in the window the risky row is its own change, after the batch."""
    env = mk(_apt_doc(hv="none"))
    apt = FakeApt([_auto("examplelib"), _risky("examplesvc")])
    rep = env.run(apt=apt.fns())
    assert [n for n, _ in apt.applied] == [("examplelib",), ("examplesvc",)]
    assert _row(rep, "examplesvc").status == "apply_in_window"
    assert len(env.rows("change_apt")) == 2 and rep.outcome == "passed"


def test_window_closing_before_the_risky_change_does_not_start_it(mk):
    """decision 0029 (plan 5 I1): the window is read again right before the risky change."""
    env = mk(_apt_doc(hv="none"))
    clock = [NOW.replace(hour=13, minute=59)]
    apt = FakeApt([_auto("examplelib"), _risky("examplesvc")])
    real = apt.apply

    def slow(*a, **k):
        res = real(*a, **k)
        clock[0] = NOW.replace(hour=14, minute=10)
        return res

    apt.apply = slow
    rep = env.run(apt=apt.fns(), now=lambda: clock[0])
    assert [n for n, _ in apt.applied] == [("examplelib",)]
    r = _row(rep, "examplesvc")
    assert r.status == "outside_window" and r.when == "2026-11-25T10:00:00+00:00"
    assert len(env.rows("change_started")) == 1


def test_disruptive_pip_and_risky_apt_share_one_slot(mk):
    """decision 0030 (ruling R2): one place() call per host, so a disruptive pip row and a
    risky apt row in one window give ONE disruptive change; the other is queued."""
    env = mk(_apt_doc(hv="none", trees=(SVC,)))
    _simple(env, ("examplepkg",), SVC)
    apt = FakeApt([_risky("examplesvc")])
    rep = env.run(apt=apt.fns())
    statuses = {(r.tree, r.name): r.status for r in rep.rows}
    picked = [k for k, s in statuses.items() if s == "apply_in_window"]
    queued = [k for k, s in statuses.items() if s == "queued"]
    assert len(picked) == 1 and len(queued) == 1
    assert set(picked + queued) == {(SVC, "examplepkg"), ("apt", "examplesvc")}
    assert len(env.changes) + len(apt.applied) == 1


def test_the_risky_apt_row_waiting_longest_wins_the_shared_slot(mk):
    """decision 0030: oldest first across pip and apt. The apt row was first seen 28 h
    earlier (outside the window), so it takes the slot over the newer pip row."""
    env = mk(_apt_doc(hv="none", trees=(SVC,)))
    early = FakeApt([_risky("examplesvc")])
    first = env.run(apt=early.fns(), now=lambda: NOW - timedelta(hours=28))
    assert _row(first, "examplesvc").status == "outside_window" and early.applied == []
    _simple(env, ("examplepkg",), SVC)
    apt = FakeApt([_risky("examplesvc")])
    rep = env.run(apt=apt.fns())
    assert _row(rep, "examplesvc").status == "apply_in_window" and env.changes == []
    assert [n for n, _ in apt.applied] == [("examplesvc",)]
    assert next(r for r in rep.rows if r.tree == SVC).status == "queued"


def test_apt_busy_is_one_did_not_run_row_and_exit_2(mk):
    """Review Focus 3, decision 0080 r4: a busy plan twice in a row is did_not_run, nothing
    retried (the first one is the quiet apt_busy skip)."""
    env = mk(_apt_doc())
    env.run(apt=FakeApt(raises=AptBusy("lock-frontend")).fns())
    apt = FakeApt(raises=AptBusy("lock-frontend"))
    rep = env.run(apt=apt.fns())
    (r,) = [r for r in rep.rows if r.tree == "apt"]
    assert (r.name, r.status, r.why) == ("", "did_not_run", BUSY)
    assert apt.applied == [] and rep.outcome == "did_not_run" and exit_code(rep) == 2


def _busy_store(tmp_path, monkeypatch, seq):
    """A state DB with one run summary per entry of `seq` (hourly): 'busy', 'ok' or 'wait'
    (the cadence gate row), then the time of the next run."""
    from datetime import UTC, datetime

    from autohotfix.engine import _run_apt
    from autohotfix.state import store as store_mod
    from autohotfix.state.store import Store

    t0 = datetime(2026, 12, 1, 0, 0, tzinfo=UTC)
    cur = {"t": t0}
    monkeypatch.setattr(store_mod, "_now", lambda: cur["t"].isoformat(timespec="microseconds"))
    st = Store(tmp_path / f"b{len(list(tmp_path.iterdir()))}.db")
    for i, k in enumerate(seq):
        cur["t"] = t0 + timedelta(hours=i)
        row = {"host": "web1", "tree": "apt", "name": "", "installed": None, "target": None}
        row |= {"status": {"busy": "apt_busy", "ok": "passed", "wait": "wait"}[k],
                "why": _run_apt.CADENCE_WHY + "; last" if k == "wait" else "x"}  # fmt: skip
        st.append_run_summary({"outcome": "passed", "rows": [row], "changes": []}, 672)
    return st, t0 + timedelta(hours=len(seq)), _run_apt.busy_status


def test_first_busy_quiet(tmp_path, monkeypatch):
    st, now, busy_status = _busy_store(tmp_path, monkeypatch, ["ok", "ok"])
    assert busy_status(st, "web1", now) == "apt_busy"
    st2, now2, _ = _busy_store(tmp_path, monkeypatch, [])  # no history at all
    assert busy_status(st2, "web1", now2) == "apt_busy"


def test_second_in_a_row_did_not_run(tmp_path, monkeypatch):
    st, now, busy_status = _busy_store(tmp_path, monkeypatch, ["ok", "busy"])
    assert busy_status(st, "web1", now) == "did_not_run"
    # a cadence wait between them is no attempt: still "in a row"
    st2, now2, _ = _busy_store(tmp_path, monkeypatch, ["ok", "busy", "wait", "wait"])
    assert busy_status(st2, "web1", now2) == "did_not_run"


def test_third_in_24h_did_not_run(tmp_path, monkeypatch):
    st, now, busy_status = _busy_store(tmp_path, monkeypatch, ["busy", "ok", "busy", "ok"])
    assert busy_status(st, "web1", now) == "did_not_run"  # the third busy plan in 24 h
    st2, now2, _ = _busy_store(tmp_path, monkeypatch, ["busy", "ok", "ok"])
    assert busy_status(st2, "web1", now2) == "apt_busy"  # only one earlier


def test_busy_outside_24h_does_not_count(tmp_path, monkeypatch):
    seq = ["busy", "ok", "busy", "ok"] + ["ok"] * 22  # the two busy rows are over 24 h old
    st, now, busy_status = _busy_store(tmp_path, monkeypatch, seq)
    assert busy_status(st, "web1", now) == "apt_busy"


def test_stuck_host_stays_did_not_run_and_never_flaps(tmp_path, monkeypatch):
    """Replay an hourly stuck dpkg for 30 plans, feeding each answer back as the stored row:
    apt_busy once, then did_not_run every time, also after the first rows leave the 24 h window."""
    from datetime import UTC, datetime

    from autohotfix.engine import _run_apt
    from autohotfix.state import store as store_mod
    from autohotfix.state.store import Store

    t0 = datetime(2026, 12, 1, 0, 0, tzinfo=UTC)
    cur = {"t": t0}
    monkeypatch.setattr(store_mod, "_now", lambda: cur["t"].isoformat(timespec="microseconds"))
    st = Store(tmp_path / "stuck.db")
    got = []
    for i in range(30):
        cur["t"] = t0 + timedelta(hours=i)
        status = _run_apt.busy_status(st, "web1", cur["t"])
        got.append(status)
        row = {"host": "web1", "tree": "apt", "name": "", "installed": None, "target": None,
               "status": status, "why": _run_apt.BUSY}  # fmt: skip
        st.append_run_summary({"outcome": "x", "rows": [row], "changes": []}, 672)
    assert got == ["apt_busy"] + ["did_not_run"] * 29


def test_other_did_not_run_between_busy_plans_resets_the_streak(tmp_path, monkeypatch):
    st, now, busy_status = _busy_store(tmp_path, monkeypatch, ["busy"])
    row = {"host": "web1", "tree": "apt", "name": "", "installed": None, "target": None,
           "status": "did_not_run", "why": "apt probe failed: rc 100"}  # fmt: skip
    st.append_run_summary({"outcome": "x", "rows": [row], "changes": []}, 672)
    assert busy_status(st, "web1", now) == "apt_busy"  # one busy in 24 h, previous attempt not busy


def test_ok_resets(tmp_path, monkeypatch):
    st, now, busy_status = _busy_store(tmp_path, monkeypatch, ["busy", "ok"])
    assert busy_status(st, "web1", now) == "apt_busy"


def test_other_host_busy_does_not_count(tmp_path, monkeypatch):
    st, now, busy_status = _busy_store(tmp_path, monkeypatch, ["busy"])
    assert busy_status(st, "web2", now) == "apt_busy"


def test_unreadable_ledger_alerts(tmp_path, monkeypatch):
    st, now, busy_status = _busy_store(tmp_path, monkeypatch, ["ok"])
    monkeypatch.setattr(st, "ledger_newest", lambda *a, **k: 1 / 0)
    assert busy_status(st, "web1", now) == "did_not_run"
    st3, now3, _ = _busy_store(tmp_path, monkeypatch, [])
    st3.ledger_append("run_summary", None, {"outcome": "x", "rows": "bad"})
    assert busy_status(st3, "web1", now3) == "did_not_run"


def test_busy_plan_run_first_quiet_then_alerting(mk):
    """Through `run`: the first busy plan is an apt_busy row and exit 0; the next one in a
    row is did_not_run and exit 2."""
    env = mk(_apt_doc())
    first = env.run(apt=FakeApt(raises=AptBusy("lock-frontend")).fns())
    (r,) = [r for r in first.rows if r.tree == "apt"]
    assert (r.status, r.why) == ("apt_busy", BUSY)
    assert first.outcome == "passed" and exit_code(first) == 0
    second = env.run(apt=FakeApt(raises=AptBusy("lock-frontend")).fns())
    (r,) = [r for r in second.rows if r.tree == "apt"]
    assert (r.status, r.why) == ("did_not_run", BUSY) and exit_code(second) == 2


def test_apt_probe_failed_is_did_not_run_with_the_reason(mk):
    env = mk(_apt_doc())
    rep = env.run(apt=FakeApt(raises=AptProbeFailed("apt-get update rc 100")).fns())
    (r,) = [r for r in rep.rows if r.tree == "apt"]
    assert r.status == "did_not_run" and "apt-get update rc 100" in r.why
    assert exit_code(rep) == 2


def test_lock_after_write_start_closes_the_start_row_and_does_not_hold(mk):
    """decision 0026: a did_not_run apply after on_write_start (the lock path) is recorded
    with its result row, so the change_started row is closed and the host is not held.
    Halt on failure: the risky change does not start after a batch that did not pass."""
    env = mk(_apt_doc(hv="none"))
    apt = FakeApt([_auto("examplelib"), _risky("examplesvc")], busy=True)
    rep = env.run(apt=apt.fns())
    (ch,) = env.rows("change_apt")
    assert ch.payload["outcome"] == "did_not_run"
    assert len(env.rows("change_started")) == 1
    s = env.store()
    try:
        assert open_holds(s) == {} and open_needs_human(s) == []
    finally:
        s.close()
    r = _row(rep, "examplelib")
    assert r.status == "did_not_run" and BUSY in r.why
    assert _row(rep, "examplesvc").status == "did_not_run" and len(apt.applied) == 1
    assert exit_code(rep) == 2


def test_failed_apply_rolled_back_is_needs_human_and_blocks_the_next_run(mk):
    """decisions 0028, 0023: a failed apply is rolled back from the saved packages with the
    in-memory result; the change is failed (needs-human) and the next run's apt candidates
    are needs_human. Halt on failure: the risky change of this run does not start."""
    env = mk(_apt_doc(hv="none"))
    apt = FakeApt([_auto("examplelib"), _risky("examplesvc")], outcome="failed")
    rep = env.run(apt=apt.fns())
    assert len(apt.rolled) == 1 and apt.rolled[0].pkg_snapshot == {"examplelib": "2.0\tii"}
    (ch,) = env.rows("change_apt")
    p = ch.payload
    assert p["outcome"] == "failed" and p["rollback"] == "ok" and p["host_hold"] is False
    assert _row(rep, "examplelib").why.endswith("failed")
    assert _row(rep, "examplesvc").status == "needs_human" and len(apt.applied) == 1
    assert rep.outcome == "failed" and exit_code(rep) == 1
    nxt = FakeApt([_auto("examplelib")])
    rep2 = env.run(apt=nxt.fns(), now=lambda: NOW + timedelta(hours=3))  # apt every 3 h (I4)
    r = _row(rep2, "examplelib")
    assert r.status == "needs_human" and "ack it first" in r.why and nxt.applied == []


def test_rollback_not_proven_holds_the_host(mk):
    """decision 0026: an unproven rollback writes the hold row first; the rest of the host
    is held, and the next run does not touch the host."""
    env = mk(_apt_doc(hv="none"))
    apt = FakeApt([_auto("examplelib"), _risky("examplesvc")], outcome="failed",
                  rollback_ok=False)  # fmt: skip
    rep = env.run(apt=apt.fns())
    (hold,) = env.rows("host_hold")
    assert "rollback not proven" in hold.payload["reason"]
    assert env.rows("change_apt")[0].payload["host_hold"] is True
    assert _row(rep, "examplesvc").status == "held"
    rep2 = env.run(apt=apt.fns())
    assert [(r.tree, r.status) for r in rep2.rows] == [("", "held")]
    assert len(apt.applied) == 1


def test_apply_that_raises_after_its_start_holds_the_host(mk):
    """decision 0026: rollback state unknown after a raise past the start row."""
    env = mk(_apt_doc())
    apt = FakeApt([_auto("examplelib")])

    def boom(runner, rows, tag, on_write_start):
        on_write_start()
        raise RuntimeError("connection reset")

    apt.apply = boom
    rep = env.run(apt=apt.fns())
    (hold,) = env.rows("host_hold")
    assert "raised after it started" in hold.payload["reason"]
    assert rep.outcome == "failed" and exit_code(rep) == 1


def _off_doc():
    doc = _apt_doc(hv="none")
    doc["hosts"][0]["apt"] = {"enabled": False}
    return doc


def test_enabled_false_uu_unknown_or_off(mk):
    """decision 0080 r1, R12: `apt.enabled: false` is always watch mode (nothing installs);
    with unattended-upgrades off or its mode unknown, security/unconfirmed rows are
    needs_you with the config-off why and regular ones stay apt_watch. An unknown mode is
    NOT a did_not_run row there, and nothing is recorded in the first-seen store."""
    for m in (INSTALL, AptModeUnknown("rc 2"), OSError("ssh gone")):
        env = mk(_off_doc())
        apt = FakeApt(_labelled(), mode=m)
        apt.apply = apt.rollback = _never
        rep = env.run(apt=apt.fns())
        assert apt.modes == 1 and apt.planned == 1 and apt.applied == []
        assert _row(rep, "examplelib").status == "needs_you"
        assert _row(rep, "examplelib").why == "security update; apt installs off in config"
        assert _row(rep, "examplepkg").status == "apt_watch"
        assert _row(rep, "examplepkg").why == "regular update; apt installs off in config"
        assert not [r for r in rep.rows if r.status == "did_not_run"]
        assert len(env.rows("apt_index_refresh")) == 1 and env.rows("change_started") == []
        assert [r for r in rep.rows if r.tree == "reboot"] == []  # no packages handed on
        assert _seen_pairs(env) == []
        assert rep.outcome == "passed" and exit_code(rep) == 0


def test_enabled_false_uu_on_is_a_normal_watch_host(mk, monkeypatch):
    """R12: with unattended-upgrades on, a config-off host gets the ordinary watch whys and
    the overdue rule."""
    env = mk(_off_doc())
    rows = [_sec("examplelib"), _sec("examplepkg", "regular")]
    rep, _ = _watch_run(env, FakeApt(rows, mode=WATCH), monkeypatch)
    assert _row(rep, "examplelib").why == "security update; unattended-upgrades will install this"
    assert _row(rep, "examplepkg").why.startswith("regular update; unattended-upgrades on this")
    ran = AptMode(True, "unattended-upgrades on", NOW + timedelta(hours=4), None)
    rep, _ = _watch_run(env, FakeApt(rows, mode=ran), monkeypatch,
                        now=lambda: NOW + timedelta(hours=5))  # fmt: skip
    assert _apt_rows(rep) == [("examplelib", "needs_you"), ("examplepkg", "apt_watch")]
    assert _row(rep, "examplelib").why == f"security update; {OVERDUE}"


def test_enabled_false_never_reaches_install_mode(mk, monkeypatch):
    """R12: whatever read_mode says (watch=False), a config-off host never installs: no
    apply, no rollback, nothing reaches place()."""
    env = mk(_off_doc())
    apt = FakeApt([_auto("examplelib"), _risky("examplesvc")], mode=INSTALL)
    rep, placed = _watch_run(env, apt, monkeypatch)
    assert placed == [] and apt.applied == []
    assert {s for _, s in _apt_rows(rep)} <= {"apt_watch", "needs_you"}


def test_first_seen_store_error_is_did_not_run(mk, monkeypatch):
    """R13: a store error from touch() is one apt did_not_run row; the host's other lanes
    still plan."""
    from autohotfix.engine import _run_apt

    def boom(*a, **k):
        raise OSError("disk full")

    monkeypatch.setattr(_run_apt, "touch", boom)
    env = mk(_apt_doc(hv="none"))
    _simple(env, ("examplepkg",), APP, versions={"1.0.0": OLD, "1.1.0": OLD})
    rep, _ = _watch_run(env, FakeApt([_sec("examplelib")], mode=WATCH), monkeypatch)
    (r,) = [r for r in rep.rows if r.tree == "apt"]
    assert (r.name, r.status) == ("", "did_not_run")
    assert r.why == "cannot record first-seen: OSError: disk full"
    assert [r for r in rep.rows if r.tree == APP and r.name == "examplepkg"]  # lane planned


def test_final_row_statuses_from_the_plan(mk):
    """decisions 0035, 0039: reboot work, refusals, held back, new and phased rows each get
    their own status and why; none of them is did_not_run (exit 0)."""
    env = mk(_apt_doc())
    rows = [
        AptRow(_up("linux-image-amd64"), "reboot_work", "kernel/bootloader/microcode: reboot"),
        AptRow(_up("examplepkg"), "excluded", "excluded by config"),
        AptRow(_up("exampledock"), "origin_off", "origin Example switched off"),
        AptRow(_up("examplehold", "", ""), "held_back", "held back by apt"),
        AptRow(_up("examplenew", "", ""), "new", "upgrade would install/remove packages: x"),
        AptRow(_up("examplephase", "", ""), "deferred", "phased update not offered yet"),
        AptRow(_up("exampleunk"), "origin_unknown", "origin unknown: no Origin or Label"),
    ]
    rep = env.run(apt=FakeApt(rows).fns())
    assert _apt_rows(rep) == [
        ("linux-image-amd64", "reboot_work"),
        ("examplepkg", "refused"),
        ("exampledock", "refused"),
        ("examplehold", "needs_you"),
        ("examplenew", "needs_you"),
        ("examplephase", "wait"),
        ("exampleunk", "needs_you"),
    ]
    assert (
        _row(rep, "examplephase").why == f"{UNCONFIRMED}phased update not offered to this host yet"
    )
    assert _row(rep, "examplehold").installed is None
    assert all(r.why for r in rep.rows)
    assert rep.outcome == "passed" and exit_code(rep) == 0


def test_explain_shows_the_apt_rows(mk):
    """decision 0039: explain reads the apt rows of the last run (status, why, when)."""
    env = mk(_apt_doc(hv="none", window=("20:00", "22:00")))
    env.run(apt=FakeApt([_auto("examplelib"), _risky("examplesvc")]).fns())
    a = argparse.Namespace(config_dir=env.cfg, host="web1", name=None)
    s = env.store()
    try:
        out = explain(a, s, NOW)
    finally:
        s.close()
    got = {r["name"]: r for r in out["rows"] if r["tree"] == "apt"}
    assert got["examplelib"]["status"] == "apply_now" and "passed" in got["examplelib"]["why"]
    assert got["examplesvc"]["status"] == "outside_window"
    assert got["examplesvc"]["when"] == "2026-11-24T20:00:00+00:00"
    assert "decision 0029" in got["examplesvc"]["why"]


def test_batch_with_a_non_auto_row_raises_before_any_write():
    """M5 (decisions 0021, 0036): every row of the any-hour batch must be `auto` in the plan."""
    from autohotfix.engine._run_apt_change import batch_rows
    from autohotfix.engine.schedule import RowPlan

    plan = AptPlan((_auto("examplelib"), _risky("examplesvc")), Step("u", True, ""), False)
    ok = RowPlan("web1", "apt", "examplelib", "1.0-1", "1.0-2", "apply_now", "", None)
    assert [a.up.name for a in batch_rows(plan, [ok])] == ["examplelib"]
    bad = RowPlan("web1", "apt", "examplesvc", "1.0-1", "1.0-2", "apply_now", "", None)
    with pytest.raises(ValueError, match="examplesvc"):
        batch_rows(plan, [ok, bad])


def _set(names, deb=True):
    grp = tuple(sorted(names))
    return [AptRow(_up(n), "risky", f"{n} is in the risky package class",
                   DEB.format(n, "1.0-1") if deb or n != names[-1] else None, grp)
            for n in names]  # fmt: skip


def test_lockstep_risky_set_is_one_window_change_with_every_member(mk):
    """C1 (decisions 0029, 0030, 0036): a risky change set takes ONE disruptive slot and is
    applied as one change with every member (each member's .deb goes to the rollback)."""
    env = mk(_apt_doc(hv="none"))
    apt = FakeApt(_set(["nginx", "nginx-common"]))
    rep = env.run(apt=apt.fns())
    assert [n for n, _ in apt.applied] == [("nginx", "nginx-common")]
    assert _apt_rows(rep) == [("nginx nginx-common", "apply_in_window")]
    r = _row(rep, "nginx nginx-common")
    assert (r.installed, r.target) == ("1.0-1 1.0-1", "1.0-2 1.0-2")
    (ch,) = env.rows("change_apt")
    assert [c["name"] for c in ch.payload["changes"]] == ["nginx", "nginx-common"]


def test_risky_set_with_a_member_without_rollback_copy_is_needs_you(mk):
    """C1 (decision 0028): every member needs a way back, else the whole set waits on a person."""
    env = mk(_apt_doc(hv="none"))
    apt = FakeApt(_set(["nginx", "nginx-common"], deb=False))
    rep = env.run(apt=apt.fns())
    assert _apt_rows(rep) == [("nginx nginx-common", "needs_you")]
    assert "no way back" in _row(rep, "nginx nginx-common").why and apt.applied == []


def test_pulls_in_row_is_needs_you_with_its_why(mk):
    """C1: a change set that pulls in a non-candidate is a person's call."""
    env = mk(_apt_doc(hv="none"))
    why = "upgrading examplepkg also upgrades linux-image-amd64 (reboot_work)"
    rep = env.run(apt=FakeApt([AptRow(_up("examplepkg"), "pulls_in", why)]).fns())
    r = _row(rep, "examplepkg")
    assert (r.status, r.why) == ("needs_you", UNCONFIRMED + why) and exit_code(rep) == 0


# --- I1: a risky apt change verifies the services its packages ship (decision 0019) ---

OTHER_UNIT = "exampleother.service"


class FakePickup:
    def __init__(self, ok=True, ran=True):
        self.ok, self.ran, self.calls = ok, ran, []

    def __call__(self, runner, plan, owner, before, health, sleep=None, clock=None,
                 check_ports=False, ports=None):  # fmt: skip
        self.calls.append((plan.unit, plan.action, check_ports, tuple(h.url for h in health)))
        step = Step("unit", self.ok, "" if self.ok else "ActiveState=failed")
        return PickupResult(plan.unit, self.ok and self.ran, self.ran, False, (step,))


def _svc(units, deb=True):
    return AptRow(_up("examplesvc"), "risky", "examplesvc ships a service unit",
                  DEB.format("examplesvc", "1.0-1") if deb else None, units=units)  # fmt: skip


def _states(*seq):
    """A probe returning ActiveState values in order (before, after, ...)."""
    it = iter(seq)

    def probe(runner, unit):
        v = next(it)
        if isinstance(v, Exception):
            raise v
        return UnitState("loaded", v, 7, 1, (), frozenset())

    return probe


def _web_doc():
    doc = _apt_doc(hv="none", trees=(SVC,))
    doc["hosts"][0]["web"] = [{
        "server": "nginx", "configtest": "nginx -t", "reload": "systemctl reload nginx",
        "vhosts": [{"name": "a.example.lan", "health": "https://a.example.lan/health"},
                   {"name": "b.example.lan", "health": "https://b.example.lan/"}],
    }]  # fmt: skip
    doc["hosts"][0]["units"].append({"name": "nginx.service", "pickup": "reload"})
    return doc


def test_risky_change_verifies_each_configured_unit_it_ships(mk):
    """I1 (decision 0019): after the install's checks, each shipped unit in config goes
    through the pickup verify (action none, listeners required, its health)."""
    env = mk(_apt_doc(hv="none", trees=(SVC,)))
    apt, pick = FakeApt([_svc(("exampleapp.service",))]), FakePickup()
    rep = env.run(apt=replace(apt.fns(), pickup=pick))
    assert pick.calls == [("exampleapp.service", "none", True, ())]
    assert _row(rep, "examplesvc").why.endswith("passed") and apt.rolled == []
    (ch,) = env.rows("change_apt")
    assert ch.payload["outcome"] == "passed" and ch.payload["all_checks_ran"] is True


def test_web_server_unit_verify_probes_every_vhost(mk):
    """I1 / spec section 7: after a web-server apt upgrade every vhost health URL is probed."""
    env = mk(_web_doc())
    apt, pick = FakeApt([_svc(("nginx.service",))]), FakePickup()
    env.run(apt=replace(apt.fns(), pickup=pick))
    (call,) = pick.calls
    assert call[3] == ("https://a.example.lan/health", "https://b.example.lan/")


@pytest.mark.parametrize("ok, ran", [(False, True), (True, False)])
def test_unit_verify_failure_or_not_run_fails_and_rolls_back(mk, ok, ran):
    """I1 (decisions 0019, 0021, 0022): a failed verify, or one that could not run, is a
    failed change and is rolled back."""
    env = mk(_apt_doc(hv="none", trees=(SVC,)))
    apt = FakeApt([_svc(("exampleapp.service",))])
    rep = env.run(apt=replace(apt.fns(), pickup=FakePickup(ok=ok, ran=ran)))
    (ch,) = env.rows("change_apt")
    assert ch.payload["outcome"] == "failed" and len(apt.rolled) == 1
    assert ch.payload["all_checks_ran"] is ran and rep.outcome == "failed"


@pytest.mark.parametrize(
    "states, outcome, ran",
    [
        (("active", "active"), "passed", True),
        (("active", "failed", "active"), "failed", True),  # 3rd: after the rollback (r3)
        (("inactive", "inactive"), "passed", True),
        (("active", RuntimeError("ssh dropped"), "active"), "failed", False),
    ],
)
def test_unit_not_in_config_must_stay_active(mk, states, outcome, ran):
    """I1: a shipped unit not in config: active before means active after."""
    env = mk(_apt_doc(hv="none"))
    apt = FakeApt([_svc((OTHER_UNIT,))])
    env.run(apt=replace(apt.fns(), pickup=FakePickup()), probe=_states(*states))
    (ch,) = env.rows("change_apt")
    assert (ch.payload["outcome"], ch.payload["all_checks_ran"]) == (outcome, ran)
    assert len(apt.rolled) == (outcome == "failed")


def test_unknown_listener_owners_install_nothing(mk):
    """decisions 0019, 0021 (2026-12-22): a configured unit the set ships whose port check
    could not run after the install refuses the change before any write."""
    env = mk(_apt_doc(hv="none", trees=(SVC,)))
    apt = FakeApt([_svc(("exampleapp.service",))])
    blind = UnitState("loaded", "active", 7, 1, (), frozenset(), False)
    rep = env.run(apt=apt.fns(), probe=lambda runner, unit: blind)
    r = _row(rep, "examplesvc")
    assert r.status == "did_not_run" and "listener owners unknown" in r.why
    assert env.rows("change_started") == [] and apt.rolled == []


def test_unit_probe_before_the_change_failing_is_did_not_run(mk):
    """I1 (decision 0021): no 'before' state means nothing can be verified: not started."""
    env = mk(_apt_doc(hv="none"))
    apt = FakeApt([_svc((OTHER_UNIT,))])
    rep = env.run(apt=apt.fns(), probe=_states(RuntimeError("no systemctl")))
    assert apt.applied == [] and env.rows("change_started") == []
    r = _row(rep, "examplesvc")
    assert r.status == "did_not_run" and OTHER_UNIT in r.why


def test_r2_a_row_taken_out_of_the_batch_is_needs_you_and_the_rest_apply(mk):
    """R2 (decision 0029): the plan took curl out of the inconsistent batch (`pulls_in`): it
    is a needs_you row naming the package, never a did_not_run every run; the batch that
    is left still applies."""
    env = mk(_apt_doc())
    why = "upgrading curl also changes examplelib, which is not in the any-hour batch"
    apt = FakeApt([AptRow(_up("curl"), "pulls_in", why), _auto("examplepkg")])
    rep = env.run(apt=apt.fns())
    assert _apt_rows(rep) == [("curl", "needs_you"), ("examplepkg", "apply_now")]
    assert _row(rep, "curl").why == UNCONFIRMED + why
    assert [names for names, _ in apt.applied] == [("examplepkg",)]


def _probe_no_templates(seen):
    """systemctl show of a template unit fails (it has no state): never asked."""

    def probe(runner, unit):
        seen.append(unit)
        if unit.endswith("@.service"):
            raise RuntimeError(f"Unit {unit} has no state (template)")
        return UnitState("loaded", "active", 7, 1, (), frozenset())

    return probe


def test_r1_template_unit_files_are_not_verified(mk):
    """R1 (decision 0019): a set shipping `sshd@.service` and `ssh.service` verifies
    `ssh.service` only; the template has no state and never makes the change did_not_run."""
    env = mk(_apt_doc(hv="none"))
    apt, seen = FakeApt([_svc(("ssh.service", "sshd@.service"))]), []
    rep = env.run(apt=replace(apt.fns(), pickup=FakePickup()), probe=_probe_no_templates(seen))
    assert set(seen) == {"ssh.service"} and len(apt.applied) == 1
    (ch,) = env.rows("change_apt")
    assert ch.payload["outcome"] == "passed" and ch.payload["all_checks_ran"] is True
    assert _row(rep, "examplesvc").why.endswith("passed")


def test_r1_a_set_shipping_only_templates_verifies_nothing_extra(mk):
    """R1 (decision 0019): only template unit files shipped: like a package with no unit."""
    env = mk(_apt_doc(hv="none"))
    apt, seen = FakeApt([_svc(("getty@.service", "example@.socket"))]), []
    env.run(apt=replace(apt.fns(), pickup=FakePickup()), probe=_probe_no_templates(seen))
    assert seen == [] and len(apt.applied) == 1
    (ch,) = env.rows("change_apt")
    assert ch.payload["outcome"] == "passed"


# --- I4: apt plans every 3 h (spec section 7); stale detection stays hourly ---


class CountingApt(FakeApt):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.plans = 0

    def plan(self, runner, host, fetch_copies=True):
        self.plans += 1
        return super().plan(runner, host, fetch_copies)


def test_apt_plans_at_most_every_3_hours_and_says_when_next(mk):
    """I4: within 3 h of the host's last recorded index refresh apt is one informational
    `wait` row whose `when` is the next eligible time; nothing is read from the host."""
    env = mk(_apt_doc())
    apt = CountingApt([_auto("examplelib")])
    env.run(apt=apt.fns(), now=lambda: NOW - timedelta(hours=2))
    rep = env.run(apt=apt.fns())
    assert apt.plans == 1 and len(apt.applied) == 1
    (r,) = [r for r in rep.rows if r.tree == "apt"]
    assert (r.name, r.status, r.when) == ("", "wait", "2026-11-24T13:00:00+00:00")
    assert "every 3 h" in r.why and exit_code(rep) == 0
    later = env.run(apt=apt.fns(), now=lambda: NOW + timedelta(hours=1))
    assert apt.plans == 2 and ("examplelib", "apply_now") in _apt_rows(later)


def test_unreadable_ledger_is_did_not_run_for_apt(mk, monkeypatch):
    """I4 (decision 0021): the cadence cannot be read: apt does not plan (fail closed)."""
    from autohotfix.engine import _run_apt

    def boom(store, host_id):
        raise OSError("database is locked")

    monkeypatch.setattr(_run_apt, "last_refresh", boom)
    env = mk(_apt_doc())
    apt = CountingApt([_auto("examplelib")])
    rep = env.run(apt=apt.fns())
    (r,) = [r for r in rep.rows if r.tree == "apt"]
    assert r.status == "did_not_run" and "database is locked" in r.why and apt.plans == 0


def test_r3_a_short_window_missed_by_the_cadence_still_gets_one_plan(mk):
    """R3 (decision 0029): a 1 h deploy window that opens 30 min after a plan would never
    see a risky apt plan under the 3 h cadence; inside it, one plan runs, then the cadence
    applies again (a second run in the same window is gated)."""
    env = mk(_apt_doc(hv="none", window=("12:30", "13:30")))
    apt = CountingApt([_risky("examplesvc")])
    first = env.run(apt=apt.fns())  # 12:00, outside the window: the plan runs
    assert apt.plans == 1 and _apt_rows(first) == [("examplesvc", "outside_window")]
    inside = env.run(apt=apt.fns(), now=lambda: NOW + timedelta(minutes=45))
    assert apt.plans == 2 and _apt_rows(inside) == [("examplesvc", "apply_in_window")]
    again = env.run(apt=apt.fns(), now=lambda: NOW + timedelta(minutes=75))
    (r,) = [r for r in again.rows if r.tree == "apt"]
    assert apt.plans == 2 and (r.status, r.when) == ("wait", "2026-11-24T15:45:00+00:00")


def test_r3_the_wait_row_says_when_the_next_window_opens_when_that_is_sooner(mk):
    """R3 (decision 0039): gated outside a window that opens before the 3 h are up: the
    `when` is that opening, since the plan runs then."""
    env = mk(_apt_doc(window=("12:30", "13:30")))
    apt = CountingApt([_auto("examplelib")])
    env.run(apt=apt.fns())
    rep = env.run(apt=apt.fns(), now=lambda: NOW + timedelta(minutes=10))
    (r,) = [r for r in rep.rows if r.tree == "apt"]
    assert apt.plans == 1 and (r.status, r.when) == ("wait", "2026-11-24T12:30:00+00:00")


def test_r3_unreadable_ledger_inside_a_window_is_did_not_run(mk, monkeypatch):
    """R3 (decision 0021): inside a window the cadence still fails closed."""
    from autohotfix.engine import _run_apt

    def boom(store, host_id):
        raise OSError("database is locked")

    monkeypatch.setattr(_run_apt, "last_refresh", boom)
    env = mk(_apt_doc())  # NOW (12:00) is inside 10:00-14:00
    apt = CountingApt([_auto("examplelib")])
    rep = env.run(apt=apt.fns())
    (r,) = [r for r in rep.rows if r.tree == "apt"]
    assert r.status == "did_not_run" and "database is locked" in r.why and apt.plans == 0


def test_refresh_evidence_records_the_run_time(mk):
    env = mk(_apt_doc())
    env.run(apt=FakeApt([_auto("examplelib")]).fns())
    (row,) = env.rows("apt_index_refresh")
    assert row.payload["at"] == NOW.isoformat(timespec="seconds")


class SeqPickup(FakePickup):
    """The forward verify's result, then the rollback re-verify's (ok, ran) pairs in order."""

    def __init__(self, *seq):
        super().__init__()
        self.seq = list(seq)

    def __call__(self, runner, plan, owner, before, health, sleep=None, clock=None,
                 check_ports=False, ports=None):  # fmt: skip
        self.ok, self.ran = self.seq.pop(0)
        return super().__call__(runner, plan, owner, before, health, sleep, clock,
                                check_ports, ports)  # fmt: skip


def _hold_rows(env):
    return [r.payload for r in env.rows("host_hold")]


def test_r3_apt_rollback_reverifies_a_unit_back_up_and_does_not_hold(mk):
    """launch review r3 (decision 0022 "...then verify again"): after a proven apt rollback the
    units that were active before are checked again on the old packages; back up: rollback ok,
    no hold, the re-verify recorded in the rollback steps."""
    env = mk(_apt_doc(hv="none"))
    apt = FakeApt([_svc((OTHER_UNIT,))])
    env.run(apt=replace(apt.fns(), pickup=FakePickup()),
            probe=_states("active", "failed", "active"))  # fmt: skip
    (ch,) = env.rows("change_apt")
    p = ch.payload
    assert p["outcome"] == "failed" and len(apt.rolled) == 1
    assert p["rollback"] == "ok" and p["host_hold"] is False and p["all_checks_ran"] is True
    assert {"name": f"after rollback: {OTHER_UNIT}: active", "ok": True, "detail": ""} in (
        p["rollback_steps"]
    )
    assert _hold_rows(env) == []


@pytest.mark.parametrize(
    "after, ran",
    [("failed", True), (RuntimeError("ssh dropped"), False)],
)
def test_r3_apt_rollback_with_a_unit_still_down_holds_the_host(mk, after, ran):
    """launch review r3 (decisions 0022, 0026): the packages are back but a unit that was active
    before is still down, or the check could not run: the rollback is not proven, the hold row
    is written first, and the next run does not touch the host."""
    env = mk(_apt_doc(hv="none"))
    apt = FakeApt([_svc((OTHER_UNIT,))])
    rep = env.run(apt=replace(apt.fns(), pickup=FakePickup()),
                  probe=_states("active", "failed", after))  # fmt: skip
    (ch,) = env.rows("change_apt")
    p = ch.payload
    assert p["outcome"] == "failed" and p["rollback"] == "failed" and p["host_hold"] is True
    assert p["all_checks_ran"] is ran
    (hold,) = _hold_rows(env)
    assert hold["reason"].startswith(f"rollback not proven: after rollback: {OTHER_UNIT}: active")
    assert rep.outcome == "failed"
    rep2 = env.run(apt=apt.fns())
    assert [(r.tree, r.status) for r in rep2.rows] == [("", "held")]
    assert len(apt.applied) == 1


@pytest.mark.parametrize("again, hold", [((True, True), False), ((False, True), True),
                                         ((True, False), True)])  # fmt: skip
def test_r3_apt_rollback_reverifies_a_configured_unit_through_the_pickup_verify(mk, again, hold):
    """launch review r3: a configured unit is checked again with the same pickup verify as the
    forward path (action none, listeners required, its health); a failure or a check that could
    not run holds the host (0026)."""
    env = mk(_apt_doc(hv="none", trees=(SVC,)))
    apt = FakeApt([_svc(("exampleapp.service",))])
    pick = SeqPickup((False, True), again)
    env.run(apt=replace(apt.fns(), pickup=pick))
    assert pick.calls == [("exampleapp.service", "none", True, ())] * 2
    (ch,) = env.rows("change_apt")
    p = ch.payload
    assert p["outcome"] == "failed" and p["host_hold"] is hold
    assert p["rollback"] == ("failed" if hold else "ok")
    assert len(_hold_rows(env)) == hold


def test_r3_an_unproven_package_rollback_still_holds_without_a_reverify(mk):
    """decision 0046: a package state that is not proven holds the host as before; nothing is
    probed again on an unknown package state."""
    env = mk(_apt_doc(hv="none"))
    apt = FakeApt([_svc((OTHER_UNIT,))], rollback_ok=False)
    env.run(apt=replace(apt.fns(), pickup=FakePickup()), probe=_states("active", "failed"))
    p = env.rows("change_apt")[0].payload
    assert p["host_hold"] is True and p["rollback"] == "failed"
    assert not any(s["name"].startswith("after rollback") for s in p["rollback_steps"])


# --- decision 0080 r1, r3: watch mode (unattended-upgrades installs, autohotfix watches) ---


def _labelled():
    """One row of every plan status, each labelled (decision 0080 r2), for the golden and
    the watch-mode tests."""

    def s(r, label):
        return replace(r, security=label)

    reboot_why = "kernel/bootloader/microcode: reboot work, not automatic"
    pull_why = "upgrading examplepull also upgrades linux-image-amd64 (reboot_work)"
    return [
        s(_auto("examplelib"), "security"),
        s(_auto("examplepkg"), "regular"),
        s(_risky("examplesvc"), "security"),
        *[s(r, "regular") for r in _set(["nginx", "nginx-common"], deb=False)],
        s(AptRow(_up("linux-image-amd64"), "reboot_work", reboot_why), "security"),
        s(AptRow(_up("exampleexcl"), "excluded", "excluded by config"), "regular"),
        s(AptRow(_up("exampledock"), "origin_off", "origin Example switched off"), "security"),
        s(AptRow(_up("examplehold", "", ""), "held_back", "held back by apt"), "security"),
        s(
            AptRow(_up("examplenew", "", ""), "new", "upgrade would install/remove packages: x"),
            "regular",
        ),
        s(
            AptRow(_up("examplephase", "", ""), "deferred", "phased update not offered yet"),
            "security",
        ),
        AptRow(_up("exampleunk"), "origin_unknown", "origin unknown: no Origin or Label"),
        s(AptRow(_up("examplepull"), "pulls_in", pull_why), "security"),
    ]


def _golden_rows(rep):
    import re

    return [(r.tree, r.name, r.installed, r.target, r.status,
             re.sub(r"run-[0-9-]+", "run-TAG", r.why), r.when)
            for r in rep.rows]  # fmt: skip


_EXC = "no way back without a rollback copy of nginx-common (decision 0028)"
_LXC = ("reboot_work packages (kernel, firmware, microcode, dkms) have no effect in a "
        "container; exclude them: linux-image-amd64")  # fmt: skip
GOLDEN = [
    ("apt", "nginx nginx-common", "1.0-1 1.0-1", "1.0-2 1.0-2", "needs_you",
     f"nginx is in the risky package class; nginx-common is in the risky package class; {_EXC}",
     None),
    ("apt", "linux-image-amd64", "1.0-1", "1.0-2", "reboot_work",
     "kernel/bootloader/microcode: reboot work, not automatic (decision 0035)", None),
    ("apt", "exampleexcl", "1.0-1", "1.0-2", "refused", "excluded by config", None),
    ("apt", "exampledock", "1.0-1", "1.0-2", "refused", "origin Example switched off", None),
    ("apt", "examplehold", None, None, "needs_you", "held back by apt", None),
    ("apt", "examplenew", None, None, "needs_you", "upgrade would install/remove packages: x",
     None),
    ("apt", "examplephase", None, None, "wait", "phased update not offered to this host yet",
     None),
    ("apt", "exampleunk", "1.0-1", "1.0-2", "needs_you", "origin unknown: no Origin or Label",
     None),
    ("apt", "examplepull", "1.0-1", "1.0-2", "needs_you",
     "upgrading examplepull also upgrades linux-image-amd64 (reboot_work)", None),
    ("reboot", "reboot", None, None, "refused", _LXC, None),
    ("apt", "examplelib", "1.0-1", "1.0-2", "apply_now",
     "no restart needed; change run-TAG passed", None),
    ("apt", "examplepkg", "1.0-1", "1.0-2", "apply_now",
     "no restart needed; change run-TAG passed", None),
    ("apt", "examplesvc", "1.0-1", "1.0-2", "apply_in_window",
     "inside the deploy window; change run-TAG passed", None),
]  # fmt: skip


_LABELS = {  # ruling R9: the label each package row of `_labelled()` must carry
    "examplelib": "security update", "examplepkg": "regular update",
    "examplesvc": "security update", "nginx nginx-common": "regular update",
    "linux-image-amd64": "security update", "exampleexcl": "regular update",
    "exampledock": "security update", "examplehold": "security update",
    "examplenew": "regular update", "examplephase": "security update",
    "exampleunk": "security update (unconfirmed)", "examplepull": "security update",
}  # fmt: skip


def test_install_mode_unchanged(mk):
    """decision 0080 (non-goal: install mode changes in no way): the same plan gives exactly
    the rows, changes and reboot hand-off it gave before watch mode existed (golden captured
    from the code before the change); ruling R9: the ONLY difference is the label in front
    of each apt package row's why, whatever status place() or the change gave it."""
    env = mk(_apt_doc(hv="none"))
    apt = FakeApt(_labelled())
    rep = env.run(apt=apt.fns())
    got = _golden_rows(rep)
    stripped = []
    for row in got:
        tree, name, why = row[0], row[1], row[5]
        if tree == "apt" and name:
            prefix = f"{_LABELS[name]}; "
            assert why.startswith(prefix), (name, why)
            row = (*row[:5], why.removeprefix(prefix), row[6])
        stripped.append(row)
    assert stripped == GOLDEN
    assert [n for n, _ in apt.applied] == [("examplelib", "examplepkg"), ("examplesvc",)]
    assert len(env.rows("change_apt")) == 2 and len(env.rows("apt_index_refresh")) == 1
    assert rep.outcome == "passed" and exit_code(rep) == 0


def test_host_level_apt_rows_carry_no_label(mk):
    """ruling R9: a host-level apt row (did_not_run, the cadence wait) has no label."""
    env = mk(_apt_doc())
    rep = env.run(apt=FakeApt([_auto("examplelib")]).fns())
    assert _row(rep, "examplelib").why.startswith("security update (unconfirmed); ")
    later = env.run(apt=FakeApt([_auto("examplelib")]).fns(), now=lambda: NOW + timedelta(hours=1))
    (wait,) = [r for r in later.rows if r.tree == "apt"]
    assert wait.status == "wait" and wait.why.startswith("apt runs every 3 h")
    env2 = mk(_apt_doc())
    busy = env2.run(apt=FakeApt([_auto("examplelib")], raises=AptBusy("lock")).fns())
    assert [r.why for r in busy.rows if r.tree == "apt"] == [BUSY]


def _never(*a, **k):
    raise AssertionError("watch mode must not install or roll back (decision 0080 r3)")


WATCH_STATUS = [
    ("nginx", "apt_watch"),
    ("nginx-common", "apt_watch"),
    ("linux-image-amd64", "apt_watch"),
    ("exampleexcl", "refused"),
    ("exampledock", "refused"),
    ("examplehold", "needs_you"),
    ("examplenew", "needs_you"),
    ("examplephase", "wait"),
    ("exampleunk", "needs_you"),
    ("examplepull", "needs_you"),
]


def _watch_run(env, apt, monkeypatch, **kw):
    """One run in watch mode with every write path wired to fail: apply, rollback, the risky
    net read (`_risky` reads the hypervisor and nets) and any apt row reaching `place()`."""
    from autohotfix.engine import _run_apt, _run_host

    placed = []
    real = _run_host.place

    def spy(host, rows, now):
        placed.extend(r for r, _, _ in rows)
        assert not [r for r, _, _ in rows if r.tree == "apt"], "an apt row reached place()"
        return real(host, rows, now)

    monkeypatch.setattr(_run_host, "place", spy)
    monkeypatch.setattr(_run_apt, "_risky", _never)
    apt.apply = apt.rollback = _never
    return env.run(apt=apt.fns(), **kw), placed


def test_watch_mode_places_nothing(mk, monkeypatch):
    """decision 0080 r3: in watch mode every would-be install (auto, risky, change sets and
    reboot work, ruling R7) is `apt_watch`; refused, wait and needs_you rows are as in install
    mode; nothing reaches place(), apply or rollback; the index refresh is still recorded."""
    env = mk(_apt_doc(hv="none"))
    apt = FakeApt(_labelled(), mode=WATCH)
    rep, placed = _watch_run(env, apt, monkeypatch)
    assert sorted(_apt_rows(rep)) == sorted(
        [("examplelib", "apt_watch"), ("examplepkg", "apt_watch"), ("examplesvc", "apt_watch")]
        + WATCH_STATUS
    )
    assert placed == [] and apt.applied == [] and apt.modes == 1
    assert env.rows("change_started") == [] and env.rows("change_apt") == []
    assert len(env.rows("apt_index_refresh")) == 1
    assert [r for r in rep.rows if r.tree == "reboot"] == []  # reboot work is not handed on
    assert all(r.when is None for r in rep.rows if r.status == "apt_watch")
    assert rep.outcome == "passed" and exit_code(rep) == 0


def test_watch_mode_plan_apt_admits_nothing(mk):
    """decision 0080 r3: `plan_apt` itself returns an empty admissible list and the mode."""
    from types import SimpleNamespace

    from autohotfix.config.write import load_live
    from autohotfix.engine._run_apt import plan_apt
    from autohotfix.engine._run_change import RunState
    from autohotfix.state.store import Store

    env = mk(_apt_doc(hv="none"))
    cfg = load_live(env.cfg)[1]
    apt = FakeApt(_labelled(), mode=WATCH)
    ctx = SimpleNamespace(apt=apt.fns())
    store = Store(env.state)
    try:
        rows, admissible, plan, mode = plan_apt(ctx, cfg, cfg.hosts[0], store, RunState("t"),
                                                None, NOW, None)  # fmt: skip
    finally:
        store.close()
    assert admissible == [] and mode == WATCH and plan is not None
    assert {r.status for r in rows} == {"apt_watch", "refused", "wait", "needs_you"}


def test_label_in_why(mk, monkeypatch):
    """decision 0080 r2, r3: a watch row's why carries its label: a security update says
    unattended-upgrades will install it; a regular one gives the fixed regular why; an
    unlabelled one is `security update (unconfirmed)` (fail toward telling, ruling R9)."""
    env = mk(_apt_doc(hv="none"))
    rows = [*_labelled(), _auto("exampleunlabelled")]  # security "unknown" by default
    rep, _ = _watch_run(env, FakeApt(rows, mode=WATCH), monkeypatch)
    sec = "security update; unattended-upgrades will install this"
    reg = "regular update; unattended-upgrades on this host is not set to install it"
    assert _row(rep, "examplelib").why == sec
    assert _row(rep, "examplesvc").why == sec
    assert _row(rep, "linux-image-amd64").why == sec
    assert _row(rep, "examplepkg").why == reg and _row(rep, "nginx").why == reg
    unk = _row(rep, "exampleunlabelled").why
    assert unk == "security update (unconfirmed); unattended-upgrades will install this"
    assert _row(rep, "exampleexcl").why == "regular update; excluded by config"  # R9


def test_unknown_mode_installs_nothing(mk):
    """decisions 0080 r1, 0021: a mode read that could not run is ONE did_not_run row with
    the mode-unknown why; no index refresh, no plan, nothing installed (exit 2)."""
    for err in (AptModeUnknown("dpkg-query unattended-upgrades: rc 2"), OSError("ssh gone")):
        env = mk(_apt_doc(hv="none"))
        apt = FakeApt([_auto("examplelib")], mode=err)
        apt.apply = apt.rollback = _never
        rep = env.run(apt=apt.fns())
        (r,) = [r for r in rep.rows if r.tree == "apt"]
        assert (r.name, r.status) == ("", "did_not_run")
        assert r.why.startswith("could not tell whether unattended-upgrades is on")
        assert "rc 2" in r.why or "ssh gone" in r.why
        assert apt.planned == 0 and env.rows("apt_index_refresh") == []
        assert rep.outcome == "did_not_run" and exit_code(rep) == 2


def test_cadence_gate_runs_before_the_mode_read(mk):
    """decision 0080 r1 (I4): inside the 3 h the cadence wait row comes first: no mode read."""
    env = mk(_apt_doc())
    env.run(apt=FakeApt([_auto("examplelib")], mode=WATCH).fns())
    apt = FakeApt([_auto("examplelib")], mode=AssertionError("no mode read in the 3 h"))
    rep = env.run(apt=apt.fns(), now=lambda: NOW + timedelta(hours=1))
    assert [r.status for r in rep.rows if r.tree == "apt"] == ["wait"] and apt.modes == 0


def test_watch_mode_ignores_an_open_needs_human(mk, monkeypatch):
    """ruling R8 (decisions 0023, 0080 r3): an open needs-human on apt blocks installs; in
    watch mode nothing installs, so the rows are watch rows, not needs_human."""
    env = mk(_apt_doc(hv="none"))
    env.run(apt=FakeApt([_auto("examplelib")], outcome="failed").fns())
    s = env.store()
    try:
        assert [n.tree for n in open_needs_human(s)] == ["apt"]
    finally:
        s.close()
    apt = FakeApt([replace(_auto("examplelib"), security="security")], mode=WATCH)
    rep, _ = _watch_run(env, apt, monkeypatch, now=lambda: NOW + timedelta(hours=3))
    assert _apt_rows(rep) == [("examplelib", "apt_watch")]


# ----- decision 0080 r3: past the next run -----------------------------------------------

OVERDUE = ("unattended-upgrades has not installed this (held back, filtered by its origins, "
           "or failing); see its log")  # fmt: skip


def _sec(name, label="security"):
    return replace(_auto(name), security=label)


def _seen_pairs(env):
    s = env.store()
    try:
        return s._conn.execute("select name, version, first_seen from apt_seen").fetchall()
    finally:
        s.close()


def test_overdue_security_is_needs_you(mk, monkeypatch):
    """decision 0080 r3: a security (or unconfirmed) update first seen before the timer's
    last run + 1 h is needs_you with the overdue why; the stored why has the label."""
    env = mk(_apt_doc(hv="none"))
    rows = [_sec("examplelib"), _auto("exampleunk")]
    first = _watch_run(env, FakeApt(rows, mode=WATCH), monkeypatch)[0]
    assert {r.status for r in first.rows if r.tree == "apt"} == {"apt_watch"}
    ran = AptMode(True, "unattended-upgrades on", NOW + timedelta(hours=4), None)
    rep, _ = _watch_run(env, FakeApt(rows, mode=ran), monkeypatch,
                        now=lambda: NOW + timedelta(hours=5))  # fmt: skip
    assert _apt_rows(rep) == [("examplelib", "needs_you"), ("exampleunk", "needs_you")]
    assert _row(rep, "examplelib").why == f"security update; {OVERDUE}"
    assert _row(rep, "exampleunk").why == f"security update (unconfirmed); {OVERDUE}"


def test_regular_never_overdue(mk, monkeypatch):
    env = mk(_apt_doc(hv="none"))
    rows = [_sec("examplelib", "regular")]
    _watch_run(env, FakeApt(rows, mode=WATCH), monkeypatch)
    ran = AptMode(True, "unattended-upgrades on", NOW + timedelta(hours=4), None)
    rep, _ = _watch_run(env, FakeApt(rows, mode=ran), monkeypatch,
                        now=lambda: NOW + timedelta(days=9))  # fmt: skip
    assert _apt_rows(rep) == [("examplelib", "apt_watch")]


def test_not_overdue_before_the_timer_ran_and_clocks_kept(mk, monkeypatch):
    """The run after the update appeared has not happened: still apt_watch. A cadence wait
    and install mode do not touch the first-seen store."""
    env = mk(_apt_doc(hv="none"))
    rows = [_sec("examplelib")]
    _watch_run(env, FakeApt(rows, mode=WATCH), monkeypatch)
    (seen,) = _seen_pairs(env)
    assert seen[:2] == ("examplelib", "1.0-2")
    early = AptMode(True, "unattended-upgrades on", NOW - timedelta(hours=1), None)
    rep, _ = _watch_run(env, FakeApt(rows, mode=early), monkeypatch,
                        now=lambda: NOW + timedelta(hours=3))  # fmt: skip
    assert _apt_rows(rep) == [("examplelib", "apt_watch")]
    env.run(apt=FakeApt([], mode=WATCH).fns(), now=lambda: NOW + timedelta(hours=4))  # wait
    assert _seen_pairs(env) == [seen]
    env.run(apt=FakeApt([_auto("other")], mode=INSTALL).fns(),
            now=lambda: NOW + timedelta(hours=7))  # fmt: skip
    assert _seen_pairs(env) == [seen]


def _modes(env):
    return [(r.host_id, r.payload) for r in env.rows("apt_mode")]


def test_apt_mode_row_only_on_a_change(mk):
    """decision 0080 r1: the first real read writes an `apt_mode` row {host, watch, why}; the
    same mode again writes none; a flip writes one. The notice itself is `notify`'s."""
    env = mk(_apt_doc(hv="none"))
    for i, m in enumerate((WATCH, WATCH, INSTALL, INSTALL, WATCH)):
        env.run(apt=FakeApt([], mode=m).fns(), now=lambda i=i: NOW + timedelta(hours=3 * i))
    got = _modes(env)
    assert [p["watch"] for _, p in got] == [True, False, True]
    assert got[0] == ("web1", {"host": "web1", "watch": True, "why": WATCH.why})


def test_no_apt_mode_row_for_config_off_or_unknown(mk):
    """A forced config-off mode and an unknown read are no read: no row."""
    env = mk(_off_doc())
    env.run(apt=FakeApt(_labelled(), mode=INSTALL).fns())
    env2 = mk(_apt_doc(hv="none"))
    env2.run(apt=FakeApt([], mode=AptModeUnknown("rc 2")).fns())
    assert _modes(env) == [] and _modes(env2) == []


def test_watch_mode_plans_without_rollback_copies(mk, monkeypatch):
    """I2 (decision 0080 r3): the plan is asked for rollback copies only in install mode; a
    watch host and a config-off host (whatever its mode read says) never fetch one."""
    cases = [(_apt_doc(hv="none"), WATCH, False), (_off_doc(), INSTALL, False),
             (_off_doc(), WATCH, False), (_apt_doc(hv="none"), INSTALL, True)]  # fmt: skip
    for doc, mode, fetch in cases:
        env = mk(doc)
        apt = FakeApt([_auto("examplelib")], mode=mode)
        if fetch:
            env.run(apt=apt.fns())
        else:
            _watch_run(env, apt, monkeypatch)
        assert apt.fetched == [fetch]


@pytest.mark.parametrize("watch", [None, 0, 1, "no", "false"])
def test_a_non_bool_watch_is_watch_mode(mk, monkeypatch, watch):
    """M1: install mode needs `watch is False` exactly; any other value (None, 0, a string)
    is watch mode: nothing placed, applied or rolled back, no packages handed to a reboot."""
    from autohotfix.engine._run_apt import install_mode

    mode = AptMode(watch, "odd", None, None)
    assert install_mode(mode) is False
    env = mk(_apt_doc(hv="none"))
    apt = FakeApt([_auto("examplelib"), _risky("examplesvc")], mode=mode)
    rep, placed = _watch_run(env, apt, monkeypatch)
    assert placed == [] and apt.applied == [] and apt.fetched == [False]
    assert {s for _, s in _apt_rows(rep)} == {"apt_watch"}
    assert install_mode(INSTALL) is True and install_mode(None) is False


def test_install_then_watch_two_runs_install_nothing(mk, monkeypatch):
    """T5 (decision 0080 r3): run 1 in install mode leaves a risky apt row waiting
    (outside_window, its key marked seen); run 2, the same host now in watch mode, installs
    nothing: no apply, no rollback, no apt row reaches place(), no change row."""
    env = mk(_apt_doc(hv="none", window=("01:00", "02:00")))  # NOW 12:00: window closed
    rows = [_risky("examplesvc"), _auto("examplelib")]
    first = FakeApt(rows)
    rep1 = env.run(apt=first.fns())
    assert dict(_apt_rows(rep1))["examplesvc"] == "outside_window"
    assert [n for n, _ in first.applied] == [("examplelib",)]  # install mode did install
    started = len(env.rows("change_started"))
    second = FakeApt(rows, mode=WATCH)
    rep2, placed = _watch_run(env, second, monkeypatch, now=lambda: NOW + timedelta(hours=4))
    assert second.planned == 1 and second.applied == [] and placed == []
    assert {s for _, s in _apt_rows(rep2)} == {"apt_watch"}
    assert len(env.rows("change_started")) == started and second.fetched == [False]
    assert rep2.outcome == "passed"


# ---- decision 0081 r4: a package hold stops an apt install, never a rollback


class ExcludingApt(FakeApt):
    """FakeApt whose plan honours `host.apt.exclude` as `apt.preview.apt_plan` does (an
    excluded upgrade never reaches the simulate or the rollback copy: `apt.classify`), and
    records what the plan was handed."""

    def __init__(self, rows=(), **kw):
        super().__init__(rows, **kw)
        self.excludes: list[tuple[str, ...]] = []

    def plan(self, runner, host, fetch_copies=True):
        self.excludes.append(host.apt.exclude)
        got = super().plan(runner, host, fetch_copies)
        out = tuple(
            AptRow(r.up, "excluded", "excluded by config")
            if r.status in ("auto", "risky") and any(fnmatchcase(r.up.name, p)
                                                     for p in host.apt.exclude)
            else r
            for r in got.rows
        )  # fmt: skip
        return replace(got, rows=out)


def test_held_apt_package_not_installed(mk):
    """decision 0081 r4: the held apt package is excluded BEFORE the plan simulates (the plan
    never computes a change set containing it); its row is `held_upstream` with the package
    hold's why and the version it would have installed; the other package still applies."""
    env = mk(_apt_doc())
    _pkg_hold(env, "ExamplePkg", tree="apt")
    apt = ExcludingApt([_auto("examplelib"), _auto("examplepkg")])
    rep = env.run(apt=apt.fns())
    assert apt.excludes == [("examplepkg",)]
    assert [names for names, _ in apt.applied] == [("examplelib",)]
    row = _row(rep, "examplepkg")
    assert (row.status, row.installed, row.target) == ("held_upstream", "1.0-1", "1.0-2")
    assert row.why == f"{UNCONFIRMED}{PKG_HOLD_WHY}"
    assert _row(rep, "examplelib").status == "apply_now"
    assert rep.outcome == "passed"


def test_held_apt_reboot_work_is_not_handed_to_the_reboot(mk):
    """decision 0081 r4: reboot work is classified before config exclusions, so a held kernel
    package is taken out of the plan itself: `held_upstream`, and no reboot need."""
    env = mk(_apt_doc())
    _pkg_hold(env, "linux-image-amd64", tree="apt")
    kernel = AptRow(_up("linux-image-amd64"), "reboot_work", "kernel/bootloader/microcode")
    rep = env.run(apt=ExcludingApt([kernel]).fns())
    assert _apt_rows(rep) == [("linux-image-amd64", "held_upstream")]
    assert not [r for r in rep.rows if r.tree == "reboot"]


def test_watch_mode_ignores_apt_package_holds(mk):
    """decision 0080 r3: in watch mode unattended-upgrades installs, not autohotfix, so a
    package hold cannot stop it; the plan is handed no extra exclusion and the row says who
    installs it."""
    env = mk(_apt_doc())
    _pkg_hold(env, "examplepkg", tree="apt")
    apt = ExcludingApt([_auto("examplepkg")], mode=WATCH)
    rep = env.run(apt=apt.fns())
    assert apt.excludes == [()]
    assert _apt_rows(rep) == [("examplepkg", "apt_watch")]


def test_package_hold_set_mid_change_does_not_block_the_rollback(mk):
    """decision 0081 r4: a package hold never blocks a rollback: one set while the apply runs
    still lets the failed change roll back."""
    env = mk(_apt_doc())
    apt = FakeApt([_auto("examplelib")], outcome="failed")
    real = apt.apply

    def apply(runner, rows, tag, on_write_start):
        res = real(runner, rows, tag, on_write_start)
        _pkg_hold(env, "examplelib", tree="apt")
        return res

    apt.apply = apply
    rep = env.run(apt=apt.fns())
    assert len(apt.rolled) == 1
    (ch,) = env.rows("change_apt")
    assert ch.payload["rollback"] == "ok"
    assert rep.outcome == "failed"


def test_apt_plan_without_package_holds_read_is_did_not_run(mk):
    """review r1 #2: in install mode, apt planned with no package holds read (None) is one
    did_not_run row and the plan (index refresh, simulate) is never called."""
    from autohotfix.config import load_live
    from autohotfix.engine._run_apt import plan_apt
    from autohotfix.engine._run_change import RunState
    from tests.engine.test_run import R

    env = mk(_apt_doc())
    apt = FakeApt([_auto("examplelib")])
    ctx = env.ctx(apt=apt.fns())
    cfg = load_live(env.cfg)[1]
    (host,) = cfg.hosts
    s = env.store()
    try:
        rows, adm, plan, _ = plan_apt(ctx, cfg, host, s, RunState(tag_base="t"), R("web1"), NOW,
                                      None)  # fmt: skip
    finally:
        s.close()
    assert apt.planned == 0 and adm == [] and plan is None
    assert [r.status for r in rows] == ["did_not_run"] and "package holds not read" in rows[0].why
