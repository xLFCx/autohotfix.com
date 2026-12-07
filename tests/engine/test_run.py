# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`run_once`: one guarded scheduler pass (decisions 0025, 0029, 0030, 0032, 0033, 0034,
0039, 0042). Fake lanes, a fake change, a fake probe and a fake fetcher; a real Store and a
real config directory in tmp. Nothing contacts a host or the network."""

from __future__ import annotations

import json
import os
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from autohotfix.approve import bootstrap
from autohotfix.apt.mode import AptMode
from autohotfix.apt.preview import AptPlan
from autohotfix.engine._run_apt import AptFns
from autohotfix.engine._run_prune import PruneFns
from autohotfix.engine._run_stale import StaleFns
from autohotfix.engine.change import ChangeResult
from autohotfix.engine.decide import Change, Decision
from autohotfix.engine.run import SUMMARY, RunCtx, exit_code, run_once
from autohotfix.inventory.probes import OsFacts, Section
from autohotfix.lanes._common import TAG_RE
from autohotfix.lanes.protocol import InventoryFailed
from autohotfix.lanes.result import LaneResult, Step
from autohotfix.pickup.probe import UnitState
from autohotfix.reboot.facts import BootFacts
from autohotfix.reboot.fns import RebootFns
from autohotfix.stale.detect import StaleScan
from autohotfix.state.controls import KILL_SET, PAUSE
from autohotfix.state.holds import HOLD, open_holds
from autohotfix.state.lock import host_lock
from autohotfix.state.store import Store
from autohotfix.versions.scheme import PEP440

NOW = datetime(2026, 11, 24, 12, 0, tzinfo=UTC)
OLD = (NOW - timedelta(days=10)).isoformat()
YOUNG = (NOW - timedelta(hours=2)).isoformat()
APP = "/srv/exampleapp"  # no units: never disruptive
SVC = "/srv/exampleservice"  # one restart unit: disruptive
OTHER = "/srv/exampleother"
UNIT = "exampleapp.service"
LOOSE = {"needs_human": 5, "per_h": 24}


def _host(hid, addr, trees, window=("10:00", "14:00")):
    return {
        "id": hid,
        "addr": addr,
        "ssh_user": "autohotfix",
        "os": "debian12",
        "approved": True,
        "windows": {"deploy": [list(window)], "tz": "UTC"},
        "trees": [
            {
                "path": p,
                "kind": "pip",
                "owner": "appowner",
                "units": [UNIT] if p == SVC else [],
                "manifest": "requirements.txt",
                "enabled": True,
            }
            for p in trees
        ],
        "units": [
            {
                "name": UNIT,
                "pickup": "restart",
                "precheck": "/srv/exampleservice/venv/bin/python -c 'import app'",
            }
        ]
        if SVC in trees
        else [],
    }


LAB_CONN = {
    "id": "lab",
    "kind": "proxmox",
    "url": "https://pve1.example:8006",
    "token_id": "autohotfix@pve!snap",
    "tls_fingerprint": "ab" * 32,
}


def _doc(hosts=None, breaker=None):
    doc = {
        "schema": 1,
        "version": 1,
        "approved_by": "op",
        "approved_at": "2026-11-23T00:00:00Z",
        "global": {"min_release_age_h": 24},
        "hosts": hosts or [_host("web1", "192.0.2.10", [APP])],
    }
    if breaker is not None:
        doc["global"]["breaker"] = breaker
    if any(h.get("hypervisor") for h in doc["hosts"]):
        doc["hypervisors"] = [LAB_CONN]
    return doc


def _body(versions):
    """A PyPI project body: {version: iso upload time}."""
    return {
        "releases": {v: [{"upload_time_iso_8601": t, "yanked": False}] for v, t in versions.items()}
    }


class FakeFetcher:
    def __init__(self, bodies):
        self.bodies = bodies
        self.calls = []

    def get_json(self, url, timeout):
        self.calls.append(url)
        name = url.split("/pypi/")[1].split("/")[0]
        return json.loads(json.dumps(self.bodies[name]))


class FakeLane:
    kind = "pip"
    scheme = PEP440

    def __init__(self, inv, fail=()):
        self.inv = inv  # {(host, tree): {name: version}}
        self.fail = set(fail)
        self.previews = []

    def direct_installed(self, runner, tree):
        if (runner.host, tree.path) in self.fail:
            raise InventoryFailed("pip freeze rc 1")
        return dict(self.inv.get((runner.host, tree.path), {}))

    def preview(self, runner, tree, row, fetcher, now, min_age_h, waivers):
        self.previews.append(row)
        name, new = row.named[0]
        return _lane_res(name, new)

    def changed_names(self, decision):
        return frozenset(c.name for c in decision.changes)


class R:
    """A runner stand-in: the fakes only read which host it is for."""

    def __init__(self, host):
        self.host = host


def _no_apt(runner, host, **kw):
    return AptPlan((), Step("apt-get update", True, ""), False)


def _install_mode(runner):
    """unattended-upgrades not installed: autohotfix installs apt (decision 0080 r1)."""
    return AptMode(False, "unattended-upgrades not installed", None, None)


def _debian13(runner):
    """The OS release the apt vulnerability check reads (tests/engine/test_run_apt_cve.py)."""
    return Section(True, OsFacts("debian-13", "6.12.0-1-amd64", False))


def _no_sources(runner):
    return {}


def _calm_facts(runner, **kw):
    return BootFacts("6.1.0-1-amd64", "boot-1", False, "6.1.0-1-amd64")


def _no_stale(runner):
    return StaleScan({}, ())


def _lane_res(name, new):
    d = Decision("apply", "all checks passed", None, (Change(name, "1.0.0", new),))
    return LaneResult("passed", True, d, (), (), ())


class Env:
    def __init__(self, tmp: Path, doc):
        self.tmp = tmp
        self.cfg = tmp / "cfg"
        self.state = tmp / "state.db"
        self.keys = tmp / "keys"
        self.keys.mkdir()
        s = Store(self.state)
        bootstrap(self.cfg, doc, "op", s)
        s.close()
        for h in doc["hosts"]:
            k = self.keys / f"host-{h['id']}.key"
            k.write_text("k")
            k.chmod(0o600)
        self.made: list[str] = []
        self.keys_used: list[Path] = []
        self.changes: list[tuple] = []
        self.outcomes: dict[str, tuple[str, bool]] = {}  # name -> (outcome, all_checks_ran)
        self.lane = FakeLane({})
        self.fetcher = FakeFetcher({})

    def store(self) -> Store:
        return Store(self.state)

    def append(self, kind, host, payload):
        s = self.store()
        try:
            s.ledger_append(kind, host, payload)
        finally:
            s.close()

    def rows(self, kind=None):
        s = self.store()
        try:
            return [r for r in s.ledger() if kind is None or r.kind == kind]
        finally:
            s.close()

    def _runner(self, host, key, kh):
        self.made.append(host.id)
        self.keys_used.append(key)
        return R(host.id)

    def _change(self, lane, runner, cfg, host, tree, row, fetcher, now, waivers, tag, **kw):
        name, new = row.named[0]
        self.changes.append((host.id, tree.path, name, new, tag))
        kw["on_write_start"]()
        outcome, ran = self.outcomes.get(name, ("passed", True))
        rb = "ok" if outcome == "failed" else "not_needed"
        return ChangeResult(outcome, ran, _lane_res(name, new), (), rb, (), None, False)

    def ctx(self, **kw) -> RunCtx:
        base = {
            "config_dir": self.cfg,
            "state": self.state,
            "keys_dir": self.keys,
            "known_hosts": self.tmp / "kh",
            "make_runner": self._runner,
            "fetchers": {"pip": self.fetcher, "npm": self.fetcher},
            "now": lambda: NOW,
            "sleep": lambda s: None,
            "clock": lambda: 0.0,
            "lanes": {"pip": self.lane},
            "change": self._change,
            "probe": lambda runner, unit: UnitState("loaded", "active", 7, 1, (), frozenset()),
            "lock_timeout_s": 0.0,
            "apt": AptFns(plan=_no_apt, mode=_install_mode, os=_debian13, sources=_no_sources),
            "stale": StaleFns(scan=_no_stale, pve_node=lambda r: False),  # test_run_stale.py
            "prune": PruneFns(debs=lambda runner, hours: None),  # test_run_prune.py
            "reboot": RebootFns(facts=_calm_facts),  # test_run_reboot_plan.py
        }
        return RunCtx(**(base | kw))

    def run(self, **kw):
        return run_once(self.ctx(**kw))


@pytest.fixture
def mk(tmp_path):
    n = iter(range(1000))

    def make(doc=None):
        d = tmp_path / f"env{next(n)}"
        d.mkdir()
        return Env(d, doc or _doc())

    return make


def _summary(env):
    rows = env.rows(SUMMARY)
    assert rows, "no run_summary row"
    return rows[-1].payload


def _status(report):
    return [(r.host, r.tree, r.name, r.status) for r in report.rows]


def _simple(env, names=("examplepkg",), tree=APP, versions=None):
    env.lane.inv[("web1", tree)] = {n: "1.0.0" for n in names}
    for n in names:
        env.fetcher.bodies[n] = _body(versions or {"1.0.0": OLD, "1.1.0": OLD})


# ---- run-level stops: no host contacted ----


def test_kill_switch_stops_the_run_before_any_host(mk):
    """decision 0034: the kill switch stops every automatic write; no runner is made."""
    env = mk()
    env.append(KILL_SET, None, {"by": "op", "reason": "incident"})
    rep = env.run()
    assert rep.outcome == "did_not_run" and exit_code(rep) == 2
    assert env.made == [] and env.changes == []
    s = _summary(env)
    assert s["outcome"] == "did_not_run" and "kill switch set since" in s["reason"]
    assert "by op: incident" in s["reason"] and s["kill_switch"]["by"] == "op"
    assert [r["status"] for r in s["rows"]] == ["kill_switch"]


def test_tripped_breaker_is_recorded_and_stops_the_run(mk):
    """decision 0025: two needs-human results inside the window trip the breaker; the run
    records `breaker_tripped` once and contacts no host."""
    env = mk()
    for tag in ("t1", "t2"):
        env.append("change_pip", "web1", {"outcome": "failed", "mode": "apply", "tag": tag})
    rep = env.run()
    assert rep.outcome == "did_not_run" and exit_code(rep) == 2
    assert env.made == []
    assert len(env.rows("breaker_tripped")) == 1
    s = _summary(env)
    assert s["breaker"] is not None and [r["status"] for r in s["rows"]] == ["breaker"]
    env.run()
    assert len(env.rows("breaker_tripped")) == 1  # recorded once


def test_unreadable_control_row_is_did_not_run_with_no_runner(mk):
    """Review Focus 2: a control row of the wrong shape is never "nothing is set"."""
    env = mk()
    env.append(PAUSE, "web1", {"by": "op", "reason": "x", "until": "not a time"})
    rep = env.run()
    assert rep.outcome == "did_not_run" and env.made == []
    assert "cannot read the controls" in _summary(env)["reason"]


def test_bad_state_db_writes_nothing(tmp_path):
    """A state path that is not a bootstrapped DB gets no row and no runner."""
    state = tmp_path / "nope.db"
    made = []
    ctx = RunCtx(tmp_path, state, tmp_path, tmp_path / "kh", lambda *a: made.append(a), {},
                 lambda: NOW)  # fmt: skip
    rep = run_once(ctx)
    assert rep.outcome == "did_not_run" and "not found" in rep.reason
    assert made == [] and not state.exists()


def test_broken_config_is_did_not_run(mk):
    """decision 0042: config only through the validated loader; a bad newest version stops
    the run before any host."""
    env = mk()
    (env.cfg / "v2.json").write_text("{")
    rep = env.run()
    assert rep.outcome == "did_not_run" and env.made == []
    assert _summary(env)["reason"].startswith("config:")


# ---- per-host gates ----


def test_lock_held_elsewhere_is_lock_busy_and_the_other_host_runs(mk):
    """decision 0032: one writer per host; a busy lock is lock_busy, the next host still runs."""
    env = mk(_doc([_host("web1", "192.0.2.10", [APP]), _host("web2", "192.0.2.11", [APP])]))
    _simple(env)
    env.lane.inv[("web2", APP)] = {"examplepkg": "1.0.0"}
    with host_lock(env.state, "web1", timeout_s=0.0):
        rep = env.run()
    assert env.made == ["web2"]
    assert ("web1", "", "", "lock_busy") in _status(rep)
    assert [c[0] for c in env.changes] == ["web2"]
    assert rep.outcome == "did_not_run" and exit_code(rep) == 2


def test_paused_host_never_gets_a_runner(mk):
    """decision 0033: a ledger pause stops every writer for that host."""
    env = mk()
    until = (NOW + timedelta(hours=4)).isoformat()
    env.append(PAUSE, "web1", {"by": "op", "reason": "maint", "until": until})
    rep = env.run()
    assert env.made == [] and _status(rep) == [("web1", "", "", "paused")]
    assert rep.outcome == "passed" and exit_code(rep) == 0
    assert "by op: maint" in rep.rows[0].why


def test_open_hold_is_seen_inside_the_lock(mk):
    """decision 0032: the hold check happens inside the lock; a held host is not touched."""
    env = mk()
    env.append(HOLD, "web1", {"host": "web1", "tag": "x", "reason": "rollback failed"})
    rep = env.run()
    assert env.made == [] and _status(rep) == [("web1", "", "", "held")]


@pytest.mark.parametrize("mode", [0o644, 0o400])
def test_key_file_with_wrong_mode_is_did_not_run_with_no_runner(mk, mode):
    """decision 0044: the appliance's own key must be 0600, a regular file, ours."""
    env = mk()
    (env.keys / "host-web1.key").chmod(mode)
    rep = env.run()
    assert env.made == [] and rep.rows[0].status == "did_not_run"
    assert "key file" in rep.rows[0].why and f"{mode:04o}" in rep.rows[0].why
    assert exit_code(rep) == 2


def test_key_file_symlink_or_missing_is_refused(mk):
    """decision 0044: a symlink is not a regular file; a missing key is did_not_run."""
    env = mk()
    real = env.tmp / "realkey"
    real.write_text("k")
    real.chmod(0o600)
    (env.keys / "host-web1.key").unlink()
    (env.keys / "host-web1.key").symlink_to(real)
    rep = env.run()
    assert env.made == [] and "not a regular file" in rep.rows[0].why
    (env.keys / "host-web1.key").unlink()
    rep = env.run()
    assert env.made == [] and rep.rows[0].why == f"no key for host web1 in {env.keys}"


# ---- the happy path and the planner ----


def test_happy_path_one_non_disruptive_pip_row(mk):
    """decisions 0029, 0039: an install with nothing to restart applies now; the change row
    is exactly what `lane` writes (change_started, then change_pip with tree/tag/waivers)."""
    env = mk()
    _simple(env, versions={"1.0.0": OLD, "1.2.0": OLD, "1.3.0": YOUNG})
    rep = env.run()
    assert rep.outcome == "passed" and exit_code(rep) == 0
    (row,) = rep.rows
    assert (row.status, row.target) == ("apply_now", "1.2.0")
    assert "no restart needed" in row.why and "newer 1.3.0 eligible at" in row.why
    tag = env.changes[0][4]
    assert re.fullmatch(rf"run-20261124120000-{os.getpid()}-[0-9]+", tag)
    assert TAG_RE.fullmatch(tag)
    (start,) = env.rows("change_started")
    assert start.payload["tag"] == tag and start.payload["tree"] == APP
    (ch,) = env.rows("change_pip")
    p = ch.payload
    assert (p["outcome"], p["mode"], p["tree"], p["tag"]) == ("passed", "apply", APP, tag)
    assert p["waivers"] == {
        "allow_new": False,
        "allow_major": False,
        "waive_age": False,
        "by": None,
        "reason": None,
    }
    assert p["host_hold"] is False and p["changes"][0]["new"] == "1.2.0"
    s = _summary(env)
    assert [r["status"] for r in s["rows"]] == ["apply_now"]
    assert s["changes"][0]["outcome"] == "passed" and s["outcome"] == "passed"
    assert env.rows(SUMMARY)[0].host_id is None


def test_two_disruptive_rows_in_window_one_change_the_other_queued(mk):
    """decision 0030: at most one disruptive pickup per host per run; the rest queue."""
    env = mk(_doc([_host("web1", "192.0.2.10", [SVC])]))
    _simple(env, ("alpha", "beta"), SVC)
    rep = env.run()
    assert len(env.changes) == 1
    assert sorted(r.status for r in rep.rows) == ["apply_in_window", "queued"]
    assert all(r.why for r in rep.rows) and rep.outcome == "passed"


def test_outside_the_window_no_change_and_a_when(mk):
    """decision 0029: disruptive work only inside the approved window; the row says when."""
    env = mk(_doc([_host("web1", "192.0.2.10", [SVC], window=("02:00", "06:00"))]))
    _simple(env, ("alpha",), SVC)
    rep = env.run()
    assert env.changes == []
    (row,) = rep.rows
    assert row.status == "outside_window" and row.when == "2026-11-25T02:00:00+00:00"


def test_mid_run_breaker_trip_stops_every_later_change(mk):
    """decision 0025, Review Focus 3: the first change ends needs-human with the breaker at
    1; it trips, is recorded, and no second change starts (this host or the next)."""
    doc = _doc(
        [_host("web1", "192.0.2.10", [APP]), _host("web2", "192.0.2.11", [APP])],
        breaker={"needs_human": 1, "per_h": 24},
    )
    env = mk(doc)
    _simple(env, ("alpha", "beta"))
    env.lane.inv[("web2", APP)] = {"alpha": "1.0.0"}
    env.outcomes["alpha"] = ("failed", True)
    rep = env.run()
    assert [c[:3] for c in env.changes] == [("web1", APP, "alpha")]
    st = _status(rep)
    assert ("web1", APP, "beta", "breaker") in st and ("web2", "", "", "breaker") in st
    assert env.made == ["web1"]
    assert len(env.rows("breaker_tripped")) == 1
    assert rep.outcome == "failed" and exit_code(rep) == 1
    assert _summary(env)["breaker"] is not None
    env.changes.clear()
    rep2 = env.run()  # the next run does not write
    assert env.changes == [] and rep2.outcome == "did_not_run"


def test_failed_change_blocks_the_rest_of_its_tree(mk):
    """decision 0023: a change that needs a person stops its tree's later rows in the run,
    and the open needs-human stops the tree in the next run."""
    env = mk(_doc(breaker=LOOSE))
    _simple(env, ("alpha", "beta"))
    env.outcomes["alpha"] = ("failed", True)
    rep = env.run()
    assert len(env.changes) == 1
    assert ("web1", APP, "beta", "needs_human") in _status(rep)
    env.changes.clear()
    rep2 = env.run()
    pip_rows = [r for r in rep2.rows if r.tree != "apt"]  # apt waits 3 h (I4)
    assert env.changes == [] and {r.status for r in pip_rows} == {"needs_human"}
    assert all("ack it first" in r.why for r in pip_rows)


def test_passed_without_every_check_is_not_a_pass(mk):
    """decision 0021: a change that passed without every check run makes the run failed."""
    env = mk(_doc(breaker=LOOSE))
    _simple(env)
    env.outcomes["examplepkg"] = ("passed", False)
    rep = env.run()
    assert rep.outcome == "failed" and exit_code(rep) == 1


def test_newest_major_gets_its_own_row_and_the_same_major_applies(mk):
    """decision 0007, Review Focus 4: a major is never automatic; the newest same-major
    release past the floor still applies."""
    env = mk()
    _simple(env, versions={"1.0.0": OLD, "1.4.0": OLD, "2.0.0": OLD})
    rep = env.run()
    by = {r.status: r for r in rep.rows}
    assert by["major"].target == "2.0.0" and "--allow-major" in by["major"].why
    assert "decision 0007" in by["major"].why
    assert by["apply_now"].target == "1.4.0"
    assert [c[3] for c in env.changes] == ["1.4.0"]


def test_only_young_releases_wait_with_eligible_time(mk):
    """decision 0002, Review Focus 4: nothing past the floor yet is `wait` with the time."""
    env = mk()
    _simple(env, versions={"1.0.0": OLD, "1.1.0": YOUNG})
    rep = env.run()
    (row,) = rep.rows
    assert row.status == "wait" and row.when == "2026-11-25T10:00:00+00:00"
    assert env.changes == [] and env.lane.previews == []


def test_up_to_date_has_no_row(mk):
    env = mk()
    _simple(env, versions={"1.0.0": OLD})
    rep = env.run()
    assert rep.rows == () and rep.outcome == "passed"


def test_inventory_failed_on_one_tree_the_next_tree_runs(mk):
    """decision 0021: a read that did not complete is did_not_run for that tree only."""
    env = mk(_doc([_host("web1", "192.0.2.10", [OTHER, APP])]))
    _simple(env)
    env.lane.fail = {("web1", OTHER)}
    rep = env.run()
    st = _status(rep)
    assert ("web1", OTHER, "", "did_not_run") in st
    assert ("web1", APP, "examplepkg", "apply_now") in st
    assert len(env.changes) == 1 and exit_code(rep) == 2
    assert "pip freeze rc 1" in rep.rows[0].why


def test_lookup_failure_is_did_not_run_for_that_row(mk):
    """decision 0004: a failed release lookup is did_not_run, never "up to date"."""
    env = mk()
    env.lane.inv[("web1", APP)] = {"examplepkg": "1.0.0"}
    rep = env.run()
    (row,) = rep.rows
    assert row.status == "did_not_run" and "release lookup failed" in row.why


def test_waiting_since_survives_an_inventory_failure(mk):
    """decision 0030: a tree that could not be read keeps its first-seen times."""
    env = mk(_doc([_host("web1", "192.0.2.10", [SVC], window=("02:00", "06:00"))]))
    _simple(env, ("alpha",), SVC)
    env.run()

    def seen():
        s = env.store()
        try:
            with s.transaction() as c:
                return c.execute("SELECT tree, name, first_seen FROM row_seen").fetchall()
        finally:
            s.close()

    first = seen()
    assert len(first) == 1
    env.lane.fail = {("web1", SVC)}
    env.run(now=lambda: NOW + timedelta(hours=1))
    assert seen() == first


def test_change_that_did_not_run_marks_the_row(mk):
    """decision 0024: a refusal before any write is did_not_run, and the run says so."""
    env = mk()
    _simple(env)

    def change(lane, runner, cfg, host, tree, row, fetcher, now, waivers, tag, **kw):
        return ChangeResult("did_not_run", True, None, (), "not_needed", (), "preflight", False)

    rep = env.run(change=change)
    (row,) = rep.rows
    assert row.status == "did_not_run" and "preflight" in row.why
    assert exit_code(rep) == 2 and env.rows("change_started") == []
    (ch,) = env.rows("change_pip")
    assert ch.payload["outcome"] == "did_not_run" and ch.payload["refused"] == "preflight"


def test_host_hold_stops_the_rest_of_the_host(mk):
    """decision 0026: an unproven rollback holds the host; its later rows are `held`, and the
    hold row is written before the change row."""
    env = mk(_doc([_host("web1", "192.0.2.10", [APP, OTHER])], LOOSE))
    _simple(env, ("alpha",))
    _simple(env, ("beta",), OTHER)
    calls = []

    def change(lane, runner, cfg, host, tree, row, fetcher, now, waivers, tag, **kw):
        calls.append(tag)
        kw["on_write_start"]()
        lane_res = _lane_res(row.named[0][0], "1.1.0")
        return ChangeResult("failed", False, lane_res, (), "failed", (), None, True)

    rep = env.run(change=change)
    assert len(calls) == 1
    assert ("web1", OTHER, "beta", "held") in _status(rep)
    kinds = [r.kind for r in env.rows() if r.kind in (HOLD, "change_pip")]
    assert kinds == [HOLD, "change_pip"] and exit_code(rep) == 1


def test_change_that_raises_after_its_start_is_failed_and_holds_the_host(mk):
    """decisions 0021, 0026: never did_not_run after a possible write; with no result the
    rollback state is unknown, so the host is held (the hold row before the change row) and
    no later change starts on it."""
    env = mk(_doc([_host("web1", "192.0.2.10", [APP, OTHER])], LOOSE))
    _simple(env, ("alpha",))
    _simple(env, ("beta",), OTHER)
    calls = []

    def change(lane, runner, cfg, host, tree, row, fetcher, now, waivers, tag, **kw):
        calls.append(tag)
        kw["on_write_start"]()
        raise RuntimeError("boom")

    rep = env.run(change=change)
    assert rep.outcome == "failed" and exit_code(rep) == 1
    assert len(calls) == 1
    (ch,) = env.rows("change_pip")
    p = ch.payload
    assert p["outcome"] == "failed" and "boom" in p["payload_error"] and p["host_hold"] is True
    kinds = [r.kind for r in env.rows() if r.kind in (HOLD, "change_pip")]
    assert kinds == [HOLD, "change_pip"]
    s = env.store()
    try:
        holds = open_holds(s)
    finally:
        s.close()
    assert "raised after it started" in holds["web1"].reason
    assert "rollback state unknown" in holds["web1"].reason
    assert ("web1", OTHER, "beta", "held") in _status(rep)


def test_breaker_tripped_by_another_writer_mid_run_stops_later_changes(mk):
    """decision 0025, Review Focus 1/3: a needs-human result written by another writer while
    this run is planning web2 trips the breaker; web2 starts no change."""
    doc = _doc(
        [_host("web1", "192.0.2.10", [APP]), _host("web2", "192.0.2.11", [APP])],
        breaker={"needs_human": 1, "per_h": 24},
    )
    env = mk(doc)
    _simple(env)
    env.lane.inv[("web2", APP)] = {"examplepkg": "1.0.0"}
    real = env.lane.direct_installed

    def inventory(runner, tree):
        if runner.host == "web2":  # another writer's failed change lands meanwhile
            env.append("change_pip", "web9", {"outcome": "failed", "mode": "apply", "tag": "x"})
        return real(runner, tree)

    env.lane.direct_installed = inventory
    rep = env.run()
    assert [c[0] for c in env.changes] == ["web1"]
    assert ("web2", APP, "examplepkg", "breaker") in _status(rep)
    assert len(env.rows("breaker_tripped")) == 1


def test_breaker_tripped_before_a_host_lock_stops_that_host(mk):
    """decision 0025: the breaker is read inside each host's lock, before the runner is
    made. web1 has nothing to change; the trip lands while it is inventoried."""
    doc = _doc(
        [_host("web1", "192.0.2.10", [APP]), _host("web2", "192.0.2.11", [APP])],
        breaker={"needs_human": 1, "per_h": 24},
    )
    env = mk(doc)
    _simple(env, versions={"1.0.0": OLD})  # web1 up to date
    env.lane.inv[("web2", APP)] = {"examplepkg": "1.0.0"}
    real = env.lane.direct_installed

    def inventory(runner, tree):
        if runner.host == "web1":
            env.append("change_pip", "web9", {"outcome": "failed", "mode": "apply", "tag": "x"})
        return real(runner, tree)

    env.lane.direct_installed = inventory
    rep = env.run()
    assert env.changes == [] and env.made == ["web1"]
    assert ("web2", "", "", "breaker") in _status(rep)


def test_kill_switch_between_two_changes_on_one_host(mk):
    """decision 0034: a kill switch set while a host's changes run stops the next change."""
    env = mk()
    _simple(env, ("alpha", "beta"))
    real = env._change

    def change(*a, **k):
        res = real(*a, **k)
        env.append(KILL_SET, None, {"by": "op", "reason": "stop now"})
        return res

    rep = env.run(change=change)
    assert [c[2] for c in env.changes] == ["alpha"]
    assert ("web1", APP, "beta", "kill_switch") in _status(rep)
    assert _summary(env)["kill_switch"]["reason"] == "stop now"


def test_every_row_has_a_why(mk):
    """decision 0039: every row in the summary says why."""
    env = mk(_doc([_host("web1", "192.0.2.10", [APP, SVC], window=("02:00", "06:00"))]))
    _simple(env, ("a",), versions={"1.0.0": OLD, "2.0.0": OLD, "1.1.0": OLD})
    _simple(env, ("b",), SVC, versions={"1.0.0": OLD, "1.1.0": YOUNG})
    env.lane.inv[("web1", SVC)]["c"] = "1.0.0"
    env.fetcher.bodies["c"] = _body({"1.0.0": OLD, "1.1.0": OLD})
    rep = env.run()
    assert {r.status for r in rep.rows} == {"major", "apply_now", "wait", "outside_window"}
    assert all(r["why"] for r in _summary(env)["rows"])


def test_exit_codes_for_the_three_shapes(mk):
    """decision 0021: 0 every row reached a status and no change failed, 1 a change failed,
    2 something did not run (a failure wins over did_not_run)."""

    def shape(outcome, broken_tree=False):
        trees = [APP, OTHER] if broken_tree else [APP]
        env = mk(_doc([_host("web1", "192.0.2.10", trees)], LOOSE))
        _simple(env)
        env.lane.fail = {("web1", OTHER)}
        env.outcomes["examplepkg"] = (outcome, True)
        return exit_code(env.run())

    assert shape("passed") == 0
    assert shape("failed") == 1
    assert shape("passed", broken_tree=True) == 2
    assert shape("failed", broken_tree=True) == 1


def test_change_row_that_cannot_be_recorded_is_failed(mk, monkeypatch):
    """decisions 0021, 0040: after a possible write, a ledger failure is failed, never
    did_not_run."""
    from autohotfix.engine import _run_change

    env = mk(_doc(breaker=LOOSE))
    _simple(env)

    def boom(*a, **k):
        raise OSError("disk full")

    monkeypatch.setattr(_run_change, "record_result", boom)
    rep = env.run()
    assert rep.outcome == "failed" and "change row not recorded" in rep.reason
    assert rep.changes[0].outcome == "failed"


def test_unreadable_breaker_after_a_change_stops_further_writes(mk, monkeypatch):
    """Review Focus 2/3: a breaker that cannot be read mid-run stops every later change."""
    from autohotfix.engine import _run_change

    env = mk(_doc([_host("web1", "192.0.2.10", [APP]), _host("web2", "192.0.2.11", [APP])]))
    _simple(env, ("alpha", "beta"))
    env.lane.inv[("web2", APP)] = {"alpha": "1.0.0"}

    real = _run_change.breaker

    def unreadable(*a, **k):
        if env.changes:  # readable until the first change ran
            raise RuntimeError("database is locked")
        return real(*a, **k)

    monkeypatch.setattr(_run_change, "breaker", unreadable)
    rep = env.run()
    assert len(env.changes) == 1 and env.made == ["web1"]
    st = _status(rep)
    assert ("web1", APP, "beta", "did_not_run") in st and ("web2", "", "", "did_not_run") in st
    assert rep.outcome == "did_not_run"


def test_preview_that_changed_the_target_stops_the_host(mk):
    """decision 0015: a preview proven to have written is a failure; nothing starts on that
    host, and the preview's payload is kept as evidence."""
    env = mk(_doc([_host("web1", "192.0.2.10", [APP, OTHER])], LOOSE))
    _simple(env, ("alpha", "beta"))
    _simple(env, ("gamma",), OTHER)
    real = env.lane.preview

    def preview(runner, tree, row, *a):
        res = real(runner, tree, row, *a)
        if row.named[0][0] == "alpha":
            return LaneResult("failed", True, res.decision, (), (), ())
        return res

    env.lane.preview = preview
    rep = env.run()
    assert env.changes == [] and rep.outcome == "failed" and exit_code(rep) == 1
    st = _status(rep)
    assert ("web1", APP, "alpha", "refused") in st
    assert ("web1", APP, "beta", "did_not_run") in st
    assert ("web1", OTHER, "", "did_not_run") in st
    (ev,) = env.rows("lane_pip_plan")
    assert ev.payload["outcome"] == "failed" and ev.payload["mode"] == "preview"


def test_kill_switch_set_mid_run_stops_the_later_hosts(mk):
    """decision 0034: a kill switch set while the run is going stops every later host."""
    env = mk(_doc([_host("web1", "192.0.2.10", [APP]), _host("web2", "192.0.2.11", [APP])]))
    _simple(env)
    env.lane.inv[("web2", APP)] = {"examplepkg": "1.0.0"}
    real = env._change

    def change(*a, **k):
        res = real(*a, **k)
        env.append(KILL_SET, None, {"by": "op", "reason": "stop now"})
        return res

    rep = env.run(change=change)
    assert [c[0] for c in env.changes] == ["web1"] and env.made == ["web1"]
    assert ("web2", "", "", "kill_switch") in _status(rep)
    assert rep.outcome == "did_not_run"
    assert _summary(env)["kill_switch"]["reason"] == "stop now"


# ---- final review I1: may_disrupt at the change (decision 0029)


def _window_doc():
    return _doc([_host("web1", "192.0.2.10", [APP, SVC])])


def _refusing_change(env, kws, clock=None, advance=None):
    """A fake change that, like run_change, refuses a restart when may_disrupt is False."""
    real = env._change

    def change(lane, runner, cfg, host, tree, row, fetcher, now, waivers, tag, **kw):
        kws.append((tree.path, kw.get("may_disrupt")))
        if tree.path == SVC and kw.get("may_disrupt") is False:
            why = f"would restart {UNIT} outside the deploy window (decision 0029)"
            return ChangeResult("did_not_run", True, None, (), "not_needed", (), why, False)
        res = real(lane, runner, cfg, host, tree, row, fetcher, now, waivers, tag, **kw)
        if advance is not None:
            clock[0] = advance
        return res

    return change


def test_apply_now_rows_may_not_disrupt_and_the_window_row_may(mk):
    env = mk(_window_doc())
    _simple(env, ("alpha",), APP)
    _simple(env, ("beta",), SVC)
    kws: list = []
    rep = env.run(change=_refusing_change(env, kws))
    assert kws == [(APP, False), (SVC, True)]
    assert ("web1", SVC, "beta", "apply_in_window") in _status(rep)


def test_window_closing_before_the_disruptive_change_refuses_it(mk):
    """Final review I1(b): the window is re-checked right before the apply_in_window change;
    the apply_now change ran past 14:00, so the restart is refused and the row says when."""
    env = mk(_window_doc())
    _simple(env, ("alpha",), APP)
    _simple(env, ("beta",), SVC)
    clock = [NOW.replace(hour=13, minute=59)]
    kws: list = []
    change = _refusing_change(env, kws, clock, NOW.replace(hour=14, minute=10))
    rep = env.run(change=change, now=lambda: clock[0])
    assert kws == [(APP, False), (SVC, False)]
    row = next(r for r in rep.rows if r.name == "beta")
    assert row.status == "outside_window" and row.when == "2026-11-25T10:00:00+00:00"
    assert "would restart" in row.why and "decision 0029" in row.why
    (ch,) = [r for r in env.rows("change_pip") if r.payload["tree"] == SVC]
    assert ch.payload["outcome"] == "did_not_run"
    assert [r.payload["tree"] for r in env.rows("change_started")] == [APP]


# ---- final review I2: a pause or hold set during a run stops that host's later changes


def _then_append(env, kind, host, payload):
    real = env._change

    def change(*a, **k):
        res = real(*a, **k)
        env.append(kind, host, payload)
        return res

    return change


def test_pause_set_between_two_changes_on_one_host_stops_the_second(mk):
    """decision 0033: a pause read before each change, not only at the lock."""
    env = mk()
    _simple(env, ("alpha", "beta"))
    until = (NOW + timedelta(hours=4)).isoformat()
    change = _then_append(env, PAUSE, "web1", {"by": "op", "reason": "maint", "until": until})
    rep = env.run(change=change)
    assert [c[2] for c in env.changes] == ["alpha"]
    row = next(r for r in rep.rows if r.name == "beta")
    assert row.status == "paused" and "by op: maint" in row.why and "0033" in row.why


def test_hold_set_between_two_changes_on_one_host_stops_the_second(mk):
    """decision 0026: a hold opened by another writer mid-run is seen before each change."""
    env = mk()
    _simple(env, ("alpha", "beta"))
    hold = {"host": "web1", "tag": "x", "reason": "rollback failed elsewhere"}
    rep = env.run(change=_then_append(env, HOLD, "web1", hold))
    assert [c[2] for c in env.changes] == ["alpha"]
    row = next(r for r in rep.rows if r.name == "beta")
    assert row.status == "held" and "rollback failed elsewhere" in row.why


def test_unreadable_pause_between_two_changes_stops_the_run(mk):
    """A control that cannot be read means do not write: did_not_run, nothing more starts."""
    env = mk(_doc([_host("web1", "192.0.2.10", [APP]), _host("web2", "192.0.2.11", [APP])]))
    _simple(env, ("alpha", "beta"))
    env.lane.inv[("web2", APP)] = {"alpha": "1.0.0"}
    change = _then_append(env, PAUSE, "web1", {"by": "op", "reason": "r", "until": "soon"})
    rep = env.run(change=change)
    assert [c[2] for c in env.changes] == ["alpha"]
    row = next(r for r in rep.rows if r.name == "beta")
    assert row.status == "did_not_run" and "cannot read" in row.why
    assert ("web2", "", "", "did_not_run") in _status(rep)


# ---- final review M3: run tags never collide within one second


def test_two_runs_in_the_same_second_use_different_tags(mk):
    env = mk()
    _simple(env)
    env.run()
    env.run()
    tags = [c[4] for c in env.changes]
    assert len(tags) == 2 and tags[0] != tags[1]
    assert all(t.startswith(f"run-20261124120000-{os.getpid()}-") for t in tags)


# ---- decision 0081 r4: package holds stop pip and npm installs


PKG_HOLD_UNTIL = NOW + timedelta(days=1)
PKG_HOLD_WHY = "package hold by op until 2026-11-25 12:00 UTC: breaks the app"


def _pkg_hold(env, package, tree=APP, host="web1", until=PKG_HOLD_UNTIL):
    """One `pkg_hold_set` row, as `autohotfix pkg-hold set` writes it (state/pkg_holds.py)."""
    payload = {"tree": tree, "package": package, "by": "op", "reason": "breaks the app",
               "until": until.isoformat()}  # fmt: skip
    env.append("pkg_hold_set", host, payload)


def test_held_pip_package_not_installed(mk):
    """decision 0081 r4: the held package is dropped before the lane preview (the lane never
    sees it), its row is `held_upstream` with the package hold's why and the target it would
    have installed; the other package of the tree still applies. Names match after PEP 503."""
    env = mk()
    _simple(env, ("Example_Pkg", "otherpkg"))
    env.fetcher.bodies["example-pkg"] = env.fetcher.bodies["Example_Pkg"]  # PyPI's own name
    _pkg_hold(env, "example-pkg")
    rep = env.run()
    assert [r.named for r in env.lane.previews] == [(("otherpkg", "1.1.0"),)]
    assert [c[2] for c in env.changes] == ["otherpkg"]
    row = next(r for r in rep.rows if r.name == "Example_Pkg")
    assert (row.status, row.installed, row.target) == ("held_upstream", "1.0.0", "1.1.0")
    assert row.why == PKG_HOLD_WHY
    stored = next(r for r in _summary(env)["rows"] if r["name"] == "Example_Pkg")
    assert stored["status"] == "held_upstream" and stored["why"] == PKG_HOLD_WHY
    assert rep.outcome == "passed"


def test_package_hold_scope_is_exact(mk):
    """decision 0081 r4: (host, tree, package) exactly: a hold on another tree, another host
    or another package changes nothing here."""
    env = mk()
    _simple(env, ("examplepkg",))
    _pkg_hold(env, "examplepkg", tree=OTHER)
    _pkg_hold(env, "examplepkg", host="web2")
    _pkg_hold(env, "examplepkg2")
    rep = env.run()
    assert [c[2] for c in env.changes] == ["examplepkg"]
    assert [r.status for r in rep.rows] == ["apply_now"]


def test_released_or_expired_package_hold_installs_and_expiry_written_once(mk):
    """decision 0081 r4: a released hold and an expired one hold nothing; the expired one
    leaves exactly one `pkg_hold_expired` line, not one per run."""
    env = mk()
    _simple(env, ("alpha", "beta"))
    _pkg_hold(env, "alpha", until=NOW - timedelta(minutes=1))
    _pkg_hold(env, "beta")
    env.append("pkg_hold_release", "web1",
               {"tree": APP, "package": "beta", "by": "op", "reason": "fixed"})  # fmt: skip
    env.run()
    assert sorted(c[2] for c in env.changes) == ["alpha", "beta"]
    env.run()
    (exp,) = env.rows("pkg_hold_expired")
    assert exp.host_id == "web1" and exp.payload["package"] == "alpha"


def test_unreadable_holds_stop_writes(mk):
    """decision 0021: package holds that cannot be read are never "none held": did_not_run,
    no runner made on any host, nothing written but the run summary."""
    env = mk(_doc([_host("web1", "192.0.2.10", [APP]), _host("web2", "192.0.2.11", [APP])]))
    _simple(env)
    env.lane.inv[("web2", APP)] = {"examplepkg": "1.0.0"}
    env.append("pkg_hold_set", "web1", {"tree": APP, "package": "examplepkg", "by": "op",
                                        "reason": "r", "until": "not a time"})  # fmt: skip
    before = [r.kind for r in env.rows()]
    rep = env.run()
    assert rep.outcome == "did_not_run" and exit_code(rep) == 2
    assert env.made == [] and env.changes == []
    assert rep.reason.startswith("cannot read package holds: ")
    assert [r.kind for r in env.rows()] == [*before, SUMMARY]
    assert _summary(env)["reason"] == rep.reason


def test_hold_set_mid_run_applies_next_run(mk):
    """decision 0081 r4: package holds are read once per run; one set while the run is under
    way holds from the next run (a change already started finishes)."""
    env = mk(_doc([_host("web1", "192.0.2.10", [APP]), _host("web2", "192.0.2.11", [APP])]))
    _simple(env)
    env.lane.inv[("web2", APP)] = {"examplepkg": "1.0.0"}
    payload = {"tree": APP, "package": "examplepkg", "by": "op", "reason": "breaks the app",
               "until": PKG_HOLD_UNTIL.isoformat()}  # fmt: skip
    env.run(change=_then_append(env, "pkg_hold_set", "web2", payload))
    assert [c[:3] for c in env.changes] == [
        ("web1", APP, "examplepkg"),
        ("web2", APP, "examplepkg"),
    ]
    env.changes.clear()
    rep = env.run()
    assert [c[:3] for c in env.changes] == [("web1", APP, "examplepkg")]
    row = next(r for r in rep.rows if r.host == "web2" and r.name == "examplepkg")
    assert row.status == "held_upstream" and row.why == PKG_HOLD_WHY


# ---- review round 1: a held package pulled in by another candidate; holds never unread


class PullInLane(FakeLane):
    """FakeLane whose decision for `name` also changes the packages in `extra[name]`
    (a transitive change the lane would install with it)."""

    def __init__(self, inv, extra):
        super().__init__(inv)
        self.extra = extra

    def preview(self, runner, tree, row, fetcher, now, min_age_h, waivers):
        self.previews.append(row)
        name, new = row.named[0]
        more = tuple(Change(n, "1.0.0", "2.0.0") for n in self.extra.get(name, ()))
        d = Decision("apply", "all checks passed", None, (Change(name, "1.0.0", new), *more))
        return LaneResult("passed", True, d, (), (), ())


def test_held_package_pulled_in_by_another_candidate_is_not_installed(mk):
    """review r1 #1: the hold is checked against every name the decision would change, not
    only the row's own: a candidate that pulls in a held package is `held_upstream`, never
    admissible; one that pulls in nothing held still applies."""
    env = mk()
    env.lane = PullInLane({}, {"alpha": ("Held_Dep",)})
    _simple(env, ("alpha", "beta"))
    _pkg_hold(env, "held-dep")
    rep = env.run()
    assert [c[2] for c in env.changes] == ["beta"]
    row = next(r for r in rep.rows if r.name == "alpha")
    assert (row.status, row.target) == ("held_upstream", "1.1.0")
    assert row.why == f"would pull in held package held-dep ({PKG_HOLD_WHY})"


def test_change_gets_the_runs_package_holds_and_a_pull_in_refusal_is_held_upstream(mk):
    """review r1 #1: the change is handed the run's package holds (its pre-write re-preview
    checks them); a refusal there for a held package is `held_upstream`, not did_not_run."""
    env = mk()
    _simple(env)
    _pkg_hold(env, "other-dep")
    seen = []
    why = f"would pull in held package other-dep ({PKG_HOLD_WHY})"

    def change(*a, **k):
        seen.append(k["pkg_holds"])
        return ChangeResult("did_not_run", True, None, (), "not_needed", (), why, False)

    rep = env.run(change=change)
    assert [set(h) for h in seen] == [{("web1", APP, "other-dep")}]
    (row,) = rep.rows
    assert row.status == "held_upstream" and why in row.why
    assert rep.outcome == "passed"


def test_plan_without_package_holds_read_is_did_not_run(mk):
    """review r1 #2: a planner handed no package holds (None: not read) previews nothing and
    every tree is did_not_run, never "nothing is held"."""
    from autohotfix.config import load_live
    from autohotfix.engine._run_plan import plan_host

    env = mk()
    _simple(env)
    cfg = load_live(env.cfg)[1]
    (host,) = cfg.hosts
    ctx = env.ctx()
    assert ctx.pkg_holds is None
    plan = plan_host(ctx, cfg, host, R("web1"), {}, NOW)
    assert [(r.tree, r.status) for r in plan.rows] == [(APP, "did_not_run")]
    assert "package holds not read" in plan.rows[0].why
    assert env.lane.previews == [] and plan.admissible == []


# ---- run_summary `read_trees` (decisions 0081 r5, 0021): which trees were fully planned ----


class _CleanOsv:
    """An OSV fetcher that finds nothing: a vulnerability scan that RAN (final review M1)."""

    def post_json(self, url, body, timeout):
        return {"results": [{"vulns": []} for _ in body["queries"]]}

    def get_json(self, url, timeout):
        raise AssertionError("no details to fetch")


def _scanned(env):
    """A tree whose vulnerability scan runs (installed_all lists nothing; OSV answers)."""
    env.lane.osv_ecosystem = "PyPI"
    env.lane.installed_all = lambda runner, tree: ()
    return {"osv_fetcher": _CleanOsv()}


def test_read_trees_lists_a_clean_zero_row_tree(mk):
    env = mk()
    _simple(env, versions={"1.0.0": OLD})
    assert env.run(**_scanned(env)).rows == ()
    assert _summary(env)["read_trees"] == [["web1", APP]]


def test_read_trees_omits_a_tree_that_did_not_run(mk):
    env = mk(_doc([_host("web1", "192.0.2.10", [OTHER, APP])]))
    _simple(env, versions={"1.0.0": OLD})
    env.lane.fail = {("web1", OTHER)}
    env.run(**_scanned(env))
    assert _summary(env)["read_trees"] == [["web1", APP]]


def test_read_trees_is_empty_when_the_host_is_paused(mk):
    env = mk()
    env.append(PAUSE, "web1", {"by": "op", "reason": "x", "until": "2026-11-25T00:00:00Z"})
    env.run()
    assert _summary(env)["read_trees"] == []


def test_read_trees_is_empty_on_a_kill_switch_run(mk):
    env = mk()
    env.append(KILL_SET, None, {"by": "op", "reason": "incident"})
    env.run()
    assert _summary(env)["read_trees"] == []


# ---- decision 0081 r1: run --progress names the host and the lane ----


def test_progress_names_each_host_and_lane_then_is_removed(mk, monkeypatch):
    """0081 r1: with a progress path, the run writes host + lane at each host start and each
    lane start (pip/npm per tree, apt, os) and removes the file at the end."""
    from autohotfix.appliance import joblog

    env = mk(_doc(hosts=[_host("web1", "192.0.2.10", [APP]), _host("web2", "192.0.2.11", [APP])]))
    _simple(env)
    env.lane.inv[("web2", APP)] = {"examplepkg": "1.0.0"}
    path = env.tmp / "progress-run.json"
    seen: list[tuple[str, str]] = []
    real = joblog.progress_write

    def rec(p, host, lane, at):
        assert p == path and at == NOW.isoformat()
        seen.append((host, lane))
        real(p, host, lane, at)

    monkeypatch.setattr(joblog, "progress_write", rec)
    rep = env.run(progress=path)
    assert rep.outcome == "passed"
    for h in ("web1", "web2"):
        mine = [lane for host, lane in seen if host == h]
        assert mine[0] == "start"
        assert {"pip", "apt", "os"} <= set(mine)
    assert [h for h, _ in seen] == sorted(h for h, _ in seen)  # one host after another
    assert not path.exists()


def test_progress_write_failure_never_changes_the_run(mk, monkeypatch):
    from autohotfix.appliance import joblog

    env = mk()
    _simple(env)

    def boom(*a):
        raise OSError("disk full")

    monkeypatch.setattr(joblog, "progress_write", boom)
    assert env.run(progress=env.tmp / "progress-run.json").outcome == "passed"


def test_no_progress_path_writes_nothing(mk, monkeypatch):
    from autohotfix.appliance import joblog

    env = mk()
    _simple(env)
    monkeypatch.setattr(joblog, "progress_write", lambda *a: pytest.fail("written"))
    assert env.run().outcome == "passed"
