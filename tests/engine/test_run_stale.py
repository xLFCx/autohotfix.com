# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Stale-library restarts in `run_once` (engine/_run_stale.py, decisions 0037, 0018, 0019):
rows, the window, the one-disruptive-change slot shared with apt, the re-scan, holds and
the SSH reconnect check. Fake scan / pickup / probe and the fakes of tests/engine/test_run.py,
a real Store in tmp. Nothing contacts a host or the network."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from autohotfix.apt.preview import AptPlan
from autohotfix.engine._run_apt import AptFns
from autohotfix.engine._run_stale import StaleFns
from autohotfix.engine.run import exit_code
from autohotfix.lanes.result import Step
from autohotfix.pickup.probe import ProbeFailed, UnitState
from autohotfix.pickup.run import PickupResult
from autohotfix.stale.detect import StaleProbeFailed, StaleScan
from autohotfix.state.holds import open_holds
from autohotfix.state.needs_human import breaker, open_needs_human
from autohotfix.target.runner import Result, TargetUnreachable
from tests.engine.test_run import APP, NOW, Env, _doc, _host
from tests.engine.test_run_apt import FakeApt, _auto, _risky

WORKER = "exampleworker.service"
SVCTREE = "/srv/exampleworker"
LIB = "/usr/lib/x86_64-linux-gnu/libexample.so.3"
PRECHECK = "/srv/exampleworker/venv/bin/python -c 'import app'"
ACTIVE = UnitState("loaded", "active", 7, 1, (), frozenset())
BREAKER_CFG = SimpleNamespace(
    global_=SimpleNamespace(breaker=SimpleNamespace(needs_human=2, per_h=24))
)


def _unit(name, pickup="restart", precheck=PRECHECK):
    u = {"name": name, "pickup": pickup}
    if precheck is not None:
        u["precheck"] = precheck
    return u


def _stale_doc(units=None, window=("10:00", "14:00"), hv=None):
    h = _host("web1", "192.0.2.10", [APP], window)
    h["units"] = units if units is not None else [_unit(WORKER), _unit("ssh.service",
                                                                     precheck="/usr/sbin/sshd -t")]  # fmt: skip
    names = [u["name"] for u in h["units"]]
    if WORKER in names:
        h["trees"].append({"path": SVCTREE, "kind": "pip", "owner": "appowner",
                           "units": [WORKER], "manifest": "requirements.txt"})  # fmt: skip
    if hv is not None:
        h["hypervisor"] = {"kind": "proxmox", "cluster": "lab", "vmid": 101, "node": "pve1",
                           "guest_type": "lxc", "pre_risky": hv}  # fmt: skip
    return _doc([h])


class Runner:
    """Answers only the SSH reconnect check (`true`); everything else is faked."""

    def __init__(self, host, reconnect=True):
        self.host = host
        self.reconnect = reconnect
        self.trues = 0

    def run(self, argv, *, as_user=None, input=None, timeout=120.0, home=None):
        assert argv == ["true"] and as_user is None, argv
        self.trues += 1
        if not self.reconnect:
            raise TargetUnreachable(self.host, "ssh: connect to host 192.0.2.10 port 22")
        return Result(0, b"", b"")


class Fake:
    """Scans in order (the last one repeats), a pickup that records its call, a probe."""

    def __init__(self, scans, *, pickup_ok=True, acted=True, after="active", reconnect=True):
        self.scans = list(scans)
        self.pickups = []
        self.pickup_ok = pickup_ok
        self.acted = acted
        self.after = after
        self.reconnect = reconnect
        self.runners = []
        self.probes = []

    def scan(self, runner):
        s = self.scans.pop(0) if len(self.scans) > 1 else self.scans[0]
        if isinstance(s, Exception):
            raise s
        return s

    def pickup(self, runner, plan, owner, before, health, sleep=None, clock=None,
               check_ports=False, ports=None):  # fmt: skip
        self.pickups.append((plan, owner, before, health, ports))
        steps = (Step("restart", self.acted, "rc 0"),)
        return PickupResult(plan.unit, self.pickup_ok, True, self.acted, steps)

    def probe(self, runner, unit):
        self.probes.append(unit)
        if self.pickups and self.after != "active":  # after the restart
            return UnitState("loaded", self.after, 0, 0, (), frozenset())
        return ACTIVE

    def make_runner(self, host, key, kh):
        r = Runner(host.id, self.reconnect)
        self.runners.append(r)
        return r

    def kw(self, **extra):
        fns = StaleFns(scan=self.scan, pickup=self.pickup, pve_node=lambda r: False)
        return {"stale": fns, "probe": self.probe, "make_runner": self.make_runner} | extra


def _scan(*units, orphans=()):
    return StaleScan({u: (LIB,) for u in units}, tuple(orphans))


CLEAN = _scan()


@pytest.fixture
def mk(tmp_path):
    n = iter(range(1000))

    def make(doc):
        d = tmp_path / f"env{next(n)}"
        d.mkdir()
        return Env(d, doc)

    return make


def _row(rep, name):
    return next(r for r in rep.rows if r.tree == "stale" and r.name == name)


def _held(env):
    s = env.store()
    try:
        return open_holds(s)
    finally:
        s.close()


def test_stale_worker_in_window_is_restarted_and_verified(mk):
    """decisions 0037, 0018, 0019: a stale unit with pickup restart is restarted in the window
    (the pickup's own precheck, owner and health), then the re-scan is clean (0020): one
    change_started and one change_restart row, tree "stale", passed with every check."""
    env = mk(_stale_doc())
    f = Fake([_scan(WORKER), CLEAN])
    rep = env.run(**f.kw())
    r = _row(rep, WORKER)
    assert r.status == "apply_in_window" and r.why.endswith("passed")
    assert LIB in r.why and (r.installed, r.target) == (None, None)
    ((plan, owner, before, health, ports),) = f.pickups
    assert (plan.unit, plan.action, plan.reason) == (WORKER, "restart", "stale libraries")
    assert plan.precheck == ("/srv/exampleworker/venv/bin/python", "-c", "import app")
    assert owner == "appowner" and before == ACTIVE and ports is None and health == ()
    (start,) = env.rows("change_started")
    assert start.payload["tree"] == "stale"
    (ch,) = env.rows("change_restart")
    p = ch.payload
    assert p["outcome"] == "passed" and p["all_checks_ran"] is True and p["tree"] == "stale"
    assert p["tag"] == start.payload["tag"] and p["pickups"][0]["unit"] == WORKER
    assert any(s["name"] == "re-scan" and s["ok"] for s in p["steps"])
    assert rep.outcome == "passed" and exit_code(rep) == 0


def test_unknown_listener_owners_restart_nothing(mk):
    """decisions 0019, 0021 (2026-12-22): the verify could not check the listeners, so the
    unit is not restarted and nothing is written."""
    env = mk(_stale_doc())
    f = Fake([_scan(WORKER)])
    blind = replace(ACTIVE, ports_known=False)
    rep = env.run(**f.kw(probe=lambda runner, unit: blind))
    r = _row(rep, WORKER)
    assert r.status == "did_not_run" and "listener owners unknown" in r.why
    assert f.pickups == [] and env.rows("change_started") == []


def test_stale_unit_outside_the_window_waits_with_when(mk):
    """decision 0029: a stale restart is disruptive: outside the window, with the next start."""
    env = mk(_stale_doc(window=("20:00", "22:00")))
    f = Fake([_scan(WORKER)])
    rep = env.run(**f.kw())
    r = _row(rep, WORKER)
    assert r.status == "outside_window" and r.when == "2026-11-24T20:00:00+00:00"
    assert f.pickups == [] and env.rows("change_started") == []


def test_apt_batch_and_stale_restart_both_run_in_one_window(mk):
    """decisions 0029, 0030, 0037: the apt batch is not disruptive, so it runs, and the stale
    restart is the one disruptive change; the stale change runs after the batch."""
    env = mk(_stale_doc())
    apt = FakeApt([_auto("examplelib")])
    f = Fake([_scan(WORKER), _scan(WORKER), CLEAN])  # plan, after the batch, after restart
    rep = env.run(apt=apt.fns(), **f.kw())
    assert [n for n, _ in apt.applied] == [("examplelib",)] and len(f.pickups) == 1
    assert _row(rep, WORKER).status == "apply_in_window"
    kinds = [r.kind for r in env.rows() if r.kind.startswith("change_")]
    assert kinds == ["change_started", "change_apt", "change_started", "change_restart"]
    assert rep.outcome == "passed"


def test_a_unit_stale_only_after_the_batch_waits_for_the_next_run(mk):
    """decision 0030: the batch replaced a library this run; place() already gave out the
    slot, so the newly stale unit is queued for the next run, never restarted now."""
    env = mk(_stale_doc())
    apt = FakeApt([_auto("examplelib")])
    f = Fake([CLEAN, _scan(WORKER)])
    rep = env.run(apt=apt.fns(), **f.kw())
    r = _row(rep, WORKER)
    assert r.status == "queued" and r.when == "2026-11-24T13:00:00+00:00"
    assert "after this run's apt batch" in r.why and f.pickups == []


def test_risky_apt_and_stale_restart_share_one_slot(mk):
    """decision 0030: one disruptive change per host per run: a risky apt row and a stale
    restart in one window give ONE change; the other is queued."""
    env = mk(_stale_doc(hv="none"))
    apt = FakeApt([_risky("examplesvc")])
    f = Fake([_scan(WORKER), CLEAN])
    rep = env.run(apt=apt.fns(), **f.kw())
    st = {(r.tree, r.name): r.status for r in rep.rows if r.tree in ("apt", "stale")}
    assert sorted(st.values()) == ["apply_in_window", "queued"]
    assert len(apt.applied) + len(f.pickups) == 1


def test_still_stale_after_the_restart_is_failed_and_needs_a_person(mk):
    """decisions 0020, 0023: the restart passed its verify but the unit still maps deleted
    libraries: failed, needs-human, and the next run's stale row is needs_human."""
    env = mk(_stale_doc())
    f = Fake([_scan(WORKER)])
    rep = env.run(**f.kw())
    p = env.rows("change_restart")[0].payload
    assert p["outcome"] == "failed" and p["all_checks_ran"] is True
    assert any("still maps deleted libraries after restart" in s["detail"] for s in p["steps"])
    assert rep.outcome == "failed" and exit_code(rep) == 1
    s = env.store()
    try:
        (nh,) = open_needs_human(s)
    finally:
        s.close()
    assert nh.tree == "stale" and _held(env) == {}
    rep2 = env.run(**Fake([_scan(WORKER)]).kw())
    assert _row(rep2, WORKER).status == "needs_human"


def test_unit_left_inactive_holds_the_host(mk):
    """decisions 0019, 0026: no package rollback exists for a restart; a unit that is down
    after it holds the host."""
    env = mk(_stale_doc())
    f = Fake([_scan(WORKER)], pickup_ok=False, after="failed")
    rep = env.run(**f.kw())
    (hold,) = env.rows("host_hold")
    assert hold.payload["reason"] == f"unit {WORKER} is down after a stale-library restart"
    p = env.rows("change_restart")[0].payload
    assert p["outcome"] == "failed" and p["host_hold"] is True
    assert "web1" in _held(env) and rep.outcome == "failed"


def test_failed_restart_with_the_unit_up_is_needs_human_without_a_hold(mk):
    """decision 0023: a failed verify (unit active again) needs a person; no hold."""
    env = mk(_stale_doc())
    f = Fake([_scan(WORKER)], pickup_ok=False)
    env.run(**f.kw())
    assert env.rows("host_hold") == [] and _held(env) == {}
    assert env.rows("change_restart")[0].payload["outcome"] == "failed"


def test_failed_precheck_restarts_nothing_and_needs_a_person(mk):
    """decision 0016: a precheck that refuses means no restart and a needs-human row."""
    env = mk(_stale_doc())
    f = Fake([_scan(WORKER)], pickup_ok=False, acted=False)
    env.run(**f.kw())
    p = env.rows("change_restart")[0].payload
    assert p["outcome"] == "failed" and p["host_hold"] is False


def test_0047_precheck_refusal_is_marked_before_write_and_not_counted(mk):
    """decision 0047: the refused restart (nothing sent) carries the marker the breaker reads:
    still a failed change row and needs-human, but two of them do not trip the breaker."""
    env = mk(_stale_doc())
    f = Fake([_scan(WORKER)], pickup_ok=False, acted=False)
    env.run(**f.kw())
    p = env.rows("change_restart")[0].payload
    assert p["outcome"] == "failed" and p["refused_before_write"] is True
    s = env.store()
    try:
        assert [n.tag for n in open_needs_human(s)] == [p["tag"]]
        s.ledger_append("change_restart", "web1", dict(p, tag="earlier"))
        assert breaker(s, BREAKER_CFG, datetime.now(UTC)) is None
    finally:
        s.close()


def test_0047_a_failure_after_the_restart_was_sent_is_not_marked(mk):
    """decision 0047 / decision 0025: a restart that was sent and failed still counts."""
    env = mk(_stale_doc())
    f = Fake([_scan(WORKER)], pickup_ok=False, acted=True)
    env.run(**f.kw())
    p = env.rows("change_restart")[0].payload
    assert p["outcome"] == "failed" and "refused_before_write" not in p


def test_core_service_is_reboot_work_and_never_restarted(mk):
    """decision 0037 (Review Focus 4): dbus is a core service: reboot_work, no change."""
    env = mk(_stale_doc())
    f = Fake([_scan("dbus.service", "systemd-logind.service")])
    rep = env.run(**f.kw())
    assert _row(rep, "dbus.service").status == "reboot_work"
    assert "core service: needs a reboot" in _row(rep, "systemd-logind.service").why
    assert f.pickups == [] and env.rows("change_started") == []
    assert rep.outcome == "passed"


def test_ssh_restart_is_verified_over_a_fresh_connection(mk):
    """decision 0019 (Review Focus 4): ssh.service in config IS restarted in the window, then
    a fresh `true` over SSH must succeed."""
    env = mk(_stale_doc())
    f = Fake([_scan("ssh.service"), CLEAN])
    rep = env.run(**f.kw())
    assert _row(rep, "ssh.service").why.endswith("passed")
    assert f.runners[0].trues == 1 and f.pickups[0][1] == "autohotfix"
    p = env.rows("change_restart")[0].payload
    assert any(s["name"] == "ssh reconnect" and s["ok"] for s in p["steps"])


def test_ssh_reconnect_failing_is_failed_and_holds_the_host(mk):
    """decision 0026 (Review Focus 4): no fresh SSH connection within 30 s after restarting
    the SSH service: failed, and the host is held."""
    env = mk(_stale_doc())
    t = [0.0]

    def clock():
        t[0] += 5.0
        return t[0]

    f = Fake([_scan("ssh.service")], reconnect=False)
    rep = env.run(clock=clock, **f.kw())
    (hold,) = env.rows("host_hold")
    assert "no new SSH connection" in hold.payload["reason"]
    assert env.rows("change_restart")[0].payload["outcome"] == "failed"
    assert f.runners[0].trues >= 2 and rep.outcome == "failed"


def test_stale_probe_failed_is_one_did_not_run_row(mk):
    """decision 0021: a scan that could not run is did_not_run, never "nothing stale"."""
    env = mk(_stale_doc())
    f = Fake([StaleProbeFailed("could not read pid 1's maps: is the SSH user root?")])
    rep = env.run(**f.kw())
    (r,) = [r for r in rep.rows if r.tree == "stale"]
    assert (r.name, r.status) == ("", "did_not_run") and "pid 1" in r.why
    assert exit_code(rep) == 2


def test_rows_for_never_unknown_units_orphans_and_no_precheck(mk):
    """decisions 0016, 0037, 0039: pickup never is refused, a unit not in config and a
    process outside a service are needs_you; a restart without a precheck is refused.
    None of them is did_not_run. At most 3 libraries are named, then "+N more"."""
    units = [_unit(WORKER), _unit("examplenever.service", "never", None),
             _unit("examplebare.service", precheck=None)]  # fmt: skip
    env = mk(_stale_doc(units))
    libs = tuple(f"/usr/lib/libexample{i}.so" for i in range(5))
    scan = StaleScan({"examplenever.service": (LIB,), "exampleother.service": (LIB,),
                      "examplebare.service": (LIB,), WORKER: libs},
                     ((4242, "examplebin"),))  # fmt: skip
    rep = env.run(**Fake([scan, CLEAN]).kw())
    assert _row(rep, "examplenever.service").status == "refused"
    assert "pickup is never" in _row(rep, "examplenever.service").why
    assert "unit not in config" in _row(rep, "exampleother.service").why
    assert _row(rep, "exampleother.service").status == "needs_you"
    bare = _row(rep, "examplebare.service")
    assert bare.status == "refused" and "decision 0016" in bare.why
    orphan = _row(rep, "examplebin")
    assert orphan.status == "needs_you" and "process examplebin (4242)" in orphan.why
    w = _row(rep, WORKER).why
    assert libs[2] in w and libs[3] not in w and "+2 more" in w
    assert exit_code(rep) == 0


def test_probe_failing_before_the_restart_does_not_start_it(mk):
    """decision 0021: the unit could not be probed: no start row, did_not_run."""
    env = mk(_stale_doc())
    f = Fake([_scan(WORKER)])

    def bad(runner, unit):
        raise ProbeFailed(unit, "systemctl show: rc 1")

    rep = env.run(**(f.kw() | {"probe": bad}))
    assert _row(rep, WORKER).status == "did_not_run" and env.rows("change_started") == []


def test_window_closing_before_the_stale_restart_does_not_start_it(mk):
    """decision 0029: the window is read again right before the restart."""
    env = mk(_stale_doc())
    clock = [NOW.replace(hour=13, minute=59)]
    apt = FakeApt([_auto("examplelib")])
    real = apt.apply

    def slow(*a, **k):
        res = real(*a, **k)
        clock[0] = NOW.replace(hour=14, minute=10)
        return res

    apt.apply = slow
    f = Fake([_scan(WORKER), _scan(WORKER)])
    rep = env.run(apt=apt.fns(), now=lambda: clock[0], **f.kw())
    r = _row(rep, WORKER)
    assert r.status == "outside_window" and r.when == "2026-11-25T10:00:00+00:00"
    assert f.pickups == []


def test_failed_apt_batch_halts_the_stale_restart(mk):
    """Halt on failure (scope note): after an apt change that did not pass, no stale change
    starts on the host this run."""
    env = mk(_stale_doc())
    apt = FakeApt([_auto("examplelib")], outcome="failed")
    f = Fake([_scan(WORKER)])
    rep = env.run(apt=apt.fns(), **f.kw())
    r = _row(rep, WORKER)
    assert r.status == "did_not_run" and "did not pass" in r.why and f.pickups == []
    assert rep.outcome == "failed"


def test_waiting_since_survives_a_failed_scan(mk):
    """decision 0030: a scan that did not run keeps the stale keys' first-seen times."""
    env = mk(_stale_doc(window=("20:00", "22:00")))
    env.run(**Fake([_scan(WORKER)]).kw(), now=lambda: NOW - timedelta(hours=1))
    env.run(**Fake([StaleProbeFailed("timed out")]).kw())
    s = env.store()
    try:
        from autohotfix.state.seen import seen_keys

        assert ("web1", "stale", WORKER) in seen_keys(s, "web1")
    finally:
        s.close()


def _never_read(runner):
    raise AssertionError("the apt plan already said whether this is a Proxmox node")


def test_apt_disabled_still_scans_and_reads_pve_node_itself(mk):
    """decision 0037: when apt was not planned this run, the Proxmox-node check runs on its
    own: on a node a stale pve* unit is reboot_work; when the check fails, the stale rows did
    not run. With apt off the apt plan still runs, in watch mode (decision 0080 r1), and its
    pve_node is the one used; the 3 h apt cadence then leaves the second run without one."""
    doc = _stale_doc()
    doc["hosts"][0]["apt"] = {"enabled": False}
    env = mk(doc)
    f = Fake([_scan("pveproxy.service")])
    node = AptFns(plan=lambda r, h, **kw: AptPlan((), Step("apt-get update", True, ""), True))
    rep = env.run(**(f.kw() | {"apt": node, "stale": StaleFns(scan=f.scan,
                                                              pve_node=_never_read)}))  # fmt: skip
    assert _row(rep, "pveproxy.service").status == "reboot_work"

    def unknown(runner):
        raise StaleProbeFailed("test -d /etc/pve: unreachable")

    rep2 = env.run(**(f.kw() | {"stale": StaleFns(scan=f.scan, pve_node=unknown)}))
    (r,) = [r for r in rep2.rows if r.tree == "stale"]
    assert r.status == "did_not_run" and "Proxmox node" in r.why


def test_pid1_orphan_is_reboot_work(mk):
    """M2 (decisions 0035, 0037): pid 1 holding a deleted library is not a process a person
    restarts: it needs `systemctl daemon-reexec` or a reboot."""
    env = mk(_stale_doc())
    scan = StaleScan({}, ((1, "systemd"), (4242, "examplebin")))
    rep = env.run(**Fake([scan, CLEAN]).kw())
    pid1 = _row(rep, "systemd")
    assert pid1.status == "reboot_work"
    assert pid1.why.startswith("pid 1 holds a deleted library: needs systemctl daemon-reexec")
    assert _row(rep, "examplebin").status == "needs_you"
