# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The reboot phase of `run_once` (engine/_run_reboot.py, _run_reboot_turn.py; decisions
0029, 0030, 0031, 0048, 0049): one group per run, its hosts one after another, each turn
re-reading the stops, holds and window, the self-guard (ruling P) and the net. A fake reboot
change (`RebootFns.change` / `restart_ct`), fake boot facts and a runner that only answers the
machine-id read. Nothing contacts a host, a hypervisor or the network."""

from __future__ import annotations

import argparse
import re
from datetime import timedelta

import pytest

from autohotfix._cli_explain import explain
from autohotfix.apt.apply import WriteRefused
from autohotfix.engine._run_reboot import choose_group
from autohotfix.engine._run_reboot_plan import RebootNeed
from autohotfix.engine.change import ChangeResult
from autohotfix.engine.decide import Decision
from autohotfix.hypervisor.base import NetFailed
from autohotfix.lanes.result import LaneResult, Step
from autohotfix.reboot.facts import BootFacts
from autohotfix.reboot.fns import RebootFns
from autohotfix.reboot.selfguard import MACHINE_ID_ARGV, SELF
from autohotfix.state.controls import KILL_SET
from autohotfix.state.needs_human import breaker, open_needs_human
from autohotfix.state.seen import mark_seen
from autohotfix.target.runner import Result
from tests.engine.test_run import APP, LOOSE, NOW, Env, _doc, _host, _simple
from tests.engine.test_run_net import FakeBackend, Hv

MINE = "0123456789abcdef0123456789abcdef"
NEEDY = BootFacts("6.1.0-1-amd64", "boot-1", True, "6.1.0-1-amd64")  # reboot-required
INSIDE = ("11:00", "13:00")  # NOW is 12:00 UTC


def _mid(host_id: str) -> str:
    return f"{sum(map(ord, host_id)):032x}"


class T:
    """The target: the fakes read `.host`; the self-guard reads the machine id."""

    def __init__(self, host, mid=None, fail=False):
        self.host = host
        self.mid = mid if mid is not None else _mid(host)
        self.fail = fail
        self.calls: list[list[str]] = []

    def run(self, argv, **kw):
        self.calls.append(list(argv))
        assert list(argv) == MACHINE_ID_ARGV, argv
        if self.fail:
            return Result(1, b"", b"No such file")
        return Result(0, (self.mid + "\n").encode(), b"")


def _hostdoc(hid, vmid, group=None, guest="qemu", pre="none", reboot="allowed", window=INSIDE,
             trees=()):  # fmt: skip
    h = _host(hid, f"192.0.2.{vmid - 90}", list(trees))
    h["windows"]["reboot"] = [list(window)]
    h["reboot"] = reboot
    if group:
        h["reboot_group"] = group
    h["hypervisor"] = {"kind": "proxmox", "cluster": "lab", "vmid": vmid, "node": "pve1",
                       "guest_type": guest, "pre_risky": pre}  # fmt: skip
    return h


def _cfgdoc(hosts, parallel=1):
    doc = _doc(hosts, breaker=LOOSE)
    doc["global"]["reboot_parallel"] = parallel
    return doc


def _res(outcome="passed", ran=True, hold=False, needs_you=None, before_write=False):
    lane = LaneResult(outcome, ran, Decision("apply", "reboot", None, ()), (), (), (),
                      write_sent=outcome != "did_not_run")  # fmt: skip
    rb = "failed" if hold else "not_needed"
    rsteps = (Step("way back", False, "verify the host by hand"),) if hold else ()
    refused = needs_you or ("safety net refused" if before_write else None)
    return ChangeResult(outcome, ran, lane, (), rb, rsteps, refused, hold,
                        refused_before_write=before_write, needs_you=needs_you)  # fmt: skip


class Rig:
    """The fake reboot changes, in call order, each calling on_write_start like the real
    ones (WriteRefused there is did_not_run, refused before write)."""

    def __init__(self, results=None, during=None):
        self.results = results or {}  # host -> ChangeResult
        self.during = during or {}  # host -> callable run inside the change
        self.calls: list[tuple] = []
        self.backends: list = []

    def _one(self, kind, host, need, tag, on_write_start):
        self.calls.append((host.id, kind, need.kind, tag))
        try:
            on_write_start()
        except WriteRefused:
            return _res("did_not_run", True, before_write=True)
        if host.id in self.during:
            self.during[host.id]()
        return self.results.get(host.id, _res())

    def change(self, runner, cfg, host, need, tag, on_write_start, fns, sleep, clock):
        return self._one("reboot", host, need, tag, on_write_start)

    def restart_ct(self, backend, runner, cfg, host, need, tag, on_write_start, fns, sleep,
                   clock):  # fmt: skip
        self.backends.append(backend)
        return self._one("restart_ct", host, need, tag, on_write_start)

    def fns(self, mine=MINE, facts=NEEDY):
        return RebootFns(facts=lambda runner, **kw: facts, change=self.change,
                         restart_ct=self.restart_ct, machine_id=lambda: mine)  # fmt: skip


@pytest.fixture
def mk(tmp_path):
    n = iter(range(1000))

    def make(doc):
        d = tmp_path / f"env{next(n)}"
        d.mkdir()
        return Env(d, doc)

    return make


def _run(env, rig, *, targets=None, now=None, **kw):
    targets = targets or {}
    base = {
        "reboot": rig.fns(**kw.pop("fns", {})),
        "make_runner": lambda h, key, kh: targets.get(h.id) or T(h.id),
    }
    if now is not None:
        base["now"] = now
    return env.run(**(base | kw))


def _reboot_rows(rep):
    return {r.host: r for r in rep.rows if r.tree == "reboot"}


def _seen(env, host, ago_h):
    s = env.store()
    try:
        mark_seen(s, host, [(host, "reboot", "reboot")], NOW - timedelta(hours=ago_h))
    finally:
        s.close()


# --- choose_group (pure) -------------------------------------------------------------------


def _need(h):
    return RebootNeed(h, ("x",), (), "reboot", "x")


def test_choose_group_pure_oldest_group_and_parallel(mk):
    """decisions 0030, 0031: the group with the earliest-seen row goes, up to reboot_parallel
    hosts of it, oldest first; a need with no first_seen has no queue position."""
    env = mk(_cfgdoc([_hostdoc("web1", 101, "a"), _hostdoc("web2", 102, "b"),
                      _hostdoc("web3", 103, "b"), _hostdoc("web4", 104, "b")], parallel=2))  # fmt: skip
    from autohotfix.config import load_live

    cfg = load_live(env.cfg)[1]
    needs = {h: _need(h) for h in ("web1", "web2", "web3", "web4")}
    seen = {"web1": NOW - timedelta(hours=5), "web2": NOW - timedelta(hours=1),
            "web3": NOW - timedelta(hours=9), "web4": NOW - timedelta(hours=2)}  # fmt: skip
    gid, chosen = choose_group(needs, seen, cfg, NOW)
    assert gid == "b" and [n.host for n in chosen] == ["web3", "web4"]
    assert choose_group(needs, {}, cfg, NOW) == (None, [])


# --- the phase through run_once ------------------------------------------------------------


def test_one_group_per_run_others_queued(mk):
    """decision 0031: ONE reboot group per run; the other groups' hosts are queued."""
    env = mk(_cfgdoc([_hostdoc("web1", 101, "a"), _hostdoc("web2", 102, "b")]))
    _seen(env, "web2", 5)
    _seen(env, "web1", 1)
    rig = Rig()
    rows = _reboot_rows(_run(env, rig))
    assert [c[0] for c in rig.calls] == ["web2"]
    assert rows["web2"].why.endswith("passed")
    assert rows["web1"].status == "queued" and "one reboot group per run" in rows["web1"].why
    assert rows["web1"].when is not None


def test_parallel_two_runs_sequentially_and_stops_on_failure(mk):
    """decision 0031, 0049 rule 4: up to reboot_parallel hosts of the group, one after another,
    each verified before the next; a failure stops the group, naming the change."""
    hosts = [_hostdoc("web1", 101, "g"), _hostdoc("web2", 102, "g"), _hostdoc("web3", 103, "g")]
    env = mk(_cfgdoc(hosts, parallel=2))
    for h, ago in (("web1", 3), ("web2", 2), ("web3", 1)):
        _seen(env, h, ago)
    rig = Rig()
    rows = _reboot_rows(_run(env, rig))
    assert [c[0] for c in rig.calls] == ["web1", "web2"]
    kinds = [r.kind for r in env.rows() if r.kind in ("change_started", "change_reboot")]
    assert kinds == ["change_started", "change_reboot"] * 2  # web1 ended before web2 started
    assert rows["web3"].status == "queued" and "at most 2 host(s)" in rows["web3"].why

    env2 = mk(_cfgdoc(hosts, parallel=2))
    for h, ago in (("web1", 3), ("web2", 2), ("web3", 1)):
        _seen(env2, h, ago)
    rig2 = Rig({"web1": _res("failed", True)})
    rep = _run(env2, rig2)
    rows = _reboot_rows(rep)
    assert [c[0] for c in rig2.calls] == ["web1"]
    tag = rig2.calls[0][3]
    assert rows["web2"].status == "queued"
    assert f"change {tag} on web1 in reboot group g failed; the group stops" in rows["web2"].why
    assert rep.outcome == "failed"


def test_starved_group_first(mk):
    """decision 0030: a reboot row waiting 72 h or more goes first."""
    env = mk(_cfgdoc([_hostdoc("web1", 101), _hostdoc("web9", 109)]))
    _seen(env, "web1", 10)
    _seen(env, "web9", 80)
    rig = Rig()
    rows = _reboot_rows(_run(env, rig))
    assert [c[0] for c in rig.calls] == ["web9"]
    assert rows["web1"].status == "queued"


def test_window_closes_mid_group_second_host_outside_window(mk):
    """decision 0029: the reboot window is read again at each host's turn; closed mid-group:
    outside_window with the next start, and no reboot."""
    env = mk(_cfgdoc([_hostdoc("web1", 101, "g"), _hostdoc("web2", 102, "g")], parallel=2))
    _seen(env, "web1", 2)
    _seen(env, "web2", 1)
    clock = [NOW]

    def late():
        clock[0] = NOW + timedelta(hours=2)  # 14:00: the 11:00-13:00 window is closed

    rig = Rig(during={"web1": late})
    rows = _reboot_rows(_run(env, rig, now=lambda: clock[0]))
    assert [c[0] for c in rig.calls] == ["web1"]
    assert rows["web2"].status == "outside_window"
    assert "the reboot window closed" in rows["web2"].why
    assert rows["web2"].when == "2026-11-25T11:00:00+00:00"


def test_held_host_is_not_rebooted_next_run(mk):
    """decisions 0026, 0049 rule 8: a reboot that left the host held; the next run reboots
    nothing there."""
    env = mk(_cfgdoc([_hostdoc("web1", 101)]))
    rig = Rig({"web1": _res("failed", False, hold=True)})
    rows = _reboot_rows(_run(env, rig))
    assert "host held" in rows["web1"].why and len(env.rows("host_hold")) == 1
    rig2 = Rig()
    rep = _run(env, rig2)
    assert rig2.calls == []
    assert [r.status for r in rep.rows if r.host == "web1"] == ["held"]


def test_host_with_failed_change_this_run_skipped(mk):
    """decision 0049 rule 4: a host whose change failed earlier this run is not rebooted."""
    env = mk(_cfgdoc([_hostdoc("web1", 101, trees=(APP,))]))
    _simple(env)
    env.outcomes["examplepkg"] = ("failed", True)
    rig = Rig()
    rows = _reboot_rows(_run(env, rig))
    assert rig.calls == []
    assert rows["web1"].status == "queued" and "failed this run" in rows["web1"].why


def test_kill_switch_between_hosts_stops_phase(mk):
    """decision 0034: a kill switch set during the first reboot stops the phase."""
    env = mk(_cfgdoc([_hostdoc("web1", 101, "g"), _hostdoc("web2", 102, "g")], parallel=2))
    _seen(env, "web1", 2)
    _seen(env, "web2", 1)
    rig = Rig(during={"web1": lambda: env.append(KILL_SET, None, {"by": "op", "reason": "stop"})})
    rows = _reboot_rows(_run(env, rig))
    assert [c[0] for c in rig.calls] == ["web1"]
    assert rows["web2"].status == "kill_switch"


def test_ledger_kinds_and_needs_human(mk):
    """decision 0049 rule 9: change_reboot / change_restart_ct rows, tree reboot, lanes reboot /
    restart_ct; a failed reboot is an open needs-human on tree reboot (decision 0023)."""
    env = mk(_cfgdoc([_hostdoc("web1", 101, "g"), _hostdoc("web2", 102, "g", guest="lxc")],
                     parallel=2))  # fmt: skip
    _seen(env, "web1", 2)
    _seen(env, "web2", 1)
    rig = Rig({"web2": _res("failed", True)})
    _run(env, rig, net=Hv().fns(), secrets_dir=env.tmp / "secrets")
    assert [(c[0], c[1]) for c in rig.calls] == [("web1", "reboot"), ("web2", "restart_ct")]
    starts = {r.host_id: r.payload for r in env.rows("change_started")}
    assert starts["web1"]["tree"] == "reboot" and starts["web1"]["lane"] == "reboot"
    assert starts["web2"]["lane"] == "restart_ct"
    (rb,) = env.rows("change_reboot")
    (ct,) = env.rows("change_restart_ct")
    assert rb.payload["tree"] == ct.payload["tree"] == "reboot"
    assert isinstance(rig.backends[0], FakeBackend)  # pre_risky none: built and proven
    s = env.store()
    try:
        nh = open_needs_human(s)
    finally:
        s.close()
    assert [(n.host, n.tree) for n in nh] == [("web2", "reboot")]


def test_explain_shows_reboot_rows(mk):
    """decision 0039: explain shows the phase's reboot row of the last run."""
    env = mk(_cfgdoc([_hostdoc("web1", 101)]))
    _run(env, Rig())
    s = env.store()
    try:
        a = argparse.Namespace(config_dir=env.cfg, host="web1", name="reboot")
        out = explain(a, s, NOW)
    finally:
        s.close()
    (row,) = out["rows"]
    assert row["tree"] == "reboot" and row["why"].endswith("passed")


def test_self_guard_equal_is_needs_you_and_sends_nothing(mk):
    """ruling P: the target's machine id equals the appliance's: needs_you, nothing sent."""
    env = mk(_cfgdoc([_hostdoc("web1", 101)]))
    rig = Rig()
    rows = _reboot_rows(_run(env, rig, fns={"mine": _mid("web1")}))
    assert rig.calls == [] and env.rows("change_started") == []
    assert rows["web1"].status == "needs_you" and rows["web1"].why == SELF


def test_self_guard_read_failure_is_did_not_run(mk):
    """ruling P, decision 0021: a machine-id read that fails is did_not_run, nothing sent."""
    env = mk(_cfgdoc([_hostdoc("web1", 101)]))
    rig = Rig()
    rows = _reboot_rows(_run(env, rig, targets={"web1": T("web1", fail=True)}))
    assert rig.calls == [] and rows["web1"].status == "did_not_run"
    assert "cannot tell whether the target runs the appliance" in rows["web1"].why

    def boom():
        raise OSError("no /etc/machine-id")

    env2 = mk(_cfgdoc([_hostdoc("web1", 101)]))
    rig2 = Rig()
    rows = _reboot_rows(_run(env2, rig2, reboot=RebootFns(facts=lambda r, **k: NEEDY,
                                                          change=rig2.change,
                                                          machine_id=boom)))  # fmt: skip
    assert rig2.calls == [] and rows["web1"].status == "did_not_run"


def test_change_result_needs_you_is_a_needs_you_row(mk):
    """decision 0049 rule 7, ruling O: ChangeResult.needs_you (read from the field) is a
    needs_you row, not a self-closing did_not_run."""
    env = mk(_cfgdoc([_hostdoc("web1", 101)]))
    why = "no previous-kernel fallback (GRUB next_entry not available); reboot by hand"
    rig = Rig({"web1": _res("did_not_run", True, needs_you=why)})
    rows = _reboot_rows(_run(env, rig))
    assert rows["web1"].status == "needs_you" and rows["web1"].why.endswith(why)


def test_net_failure_is_did_not_run_and_not_counted_by_the_breaker(mk):
    """decisions 0047, 0048: the net take fails inside on_write_start (WriteRefused): the real
    reboot change sends nothing, the row is did_not_run with refused_before_write, and the
    breaker does not count it."""
    env = mk(_cfgdoc([_hostdoc("web1", 101, pre="snapshot")]))
    hv = Hv(FakeBackend(take_raises=NetFailed("the snapshot task failed")))
    fns = RebootFns(facts=lambda r, **k: NEEDY, machine_id=lambda: MINE)  # the real change
    rep = env.run(reboot=fns, net=hv.fns(), secrets_dir=env.tmp / "secrets",
                  make_runner=lambda h, k, kh: T(h.id))  # fmt: skip
    rows = _reboot_rows(rep)
    assert rows["web1"].status == "did_not_run" and "not taken" in rows["web1"].why
    (ch,) = env.rows("change_reboot")
    assert ch.payload["refused_before_write"] is True and ch.payload["outcome"] == "did_not_run"
    assert env.rows("change_started") == [] and len(hv.backend.takes) == 1
    s = env.store()
    try:
        assert breaker(s, env_cfg(env), NOW) is None
    finally:
        s.close()


def env_cfg(env):
    from autohotfix.config import load_live

    return load_live(env.cfg)[1]


def test_net_is_taken_before_change_started(mk):
    """decision 0048: the reboot's net row comes before change_started (same tag)."""
    env = mk(_cfgdoc([_hostdoc("web1", 101, pre="snapshot")]))
    hv = Hv()
    _run(env, Rig(), net=hv.fns(), secrets_dir=env.tmp / "secrets")
    kinds = [r.kind for r in env.rows() if r.kind in ("safety_net", "change_started")]
    assert kinds == ["safety_net", "change_started"]
    net, start = env.rows("safety_net")[0], env.rows("change_started")[0]
    assert net.payload["tag"] == start.payload["tag"]


def test_restart_ct_dispatch_gets_the_backend(mk):
    """decision 0049 rule 9: a restart_ct need goes to restart_container with the backend the
    net plan built (pre_risky snapshot), never to the reboot change."""
    env = mk(_cfgdoc([_hostdoc("web1", 101, guest="lxc", pre="snapshot")]))
    hv = Hv()
    rig = Rig()
    _run(env, rig, net=hv.fns(), secrets_dir=env.tmp / "secrets")
    assert [(c[1], c[2]) for c in rig.calls] == [("restart_ct", "restart_ct")]
    assert rig.backends == [hv.backend] and len(env.rows("change_restart_ct")) == 1


def test_restart_ct_without_secrets_is_needs_you(mk):
    """decision 0050: a container restart needs the hypervisor: no --secrets-dir, needs_you."""
    env = mk(_cfgdoc([_hostdoc("web1", 101, guest="lxc")]))
    rig = Rig()
    rows = _reboot_rows(_run(env, rig))
    assert rig.calls == [] and rows["web1"].status == "needs_you"
    assert "--secrets-dir" in rows["web1"].why


def test_reboot_row_waiting_since_is_recorded_and_carried(mk):
    """decision 0030: the reboot row's first_seen is recorded when it is planned (here outside
    the window) and kept by a run that could not read the need."""
    from autohotfix.reboot.facts import BootProbeFailed
    from autohotfix.state.seen import first_seen

    env = mk(_cfgdoc([_hostdoc("web1", 101, window=("03:00", "05:00"))]))
    _run(env, Rig())
    key = ("web1", "reboot", "reboot")

    def stamp():
        s = env.store()
        try:
            return first_seen(s, "web1").get(key)
        finally:
            s.close()

    first = stamp()
    assert first == NOW

    def boom(runner, **kw):
        raise BootProbeFailed("rc 127")

    later = NOW + timedelta(hours=1)
    _run(env, Rig(), now=lambda: later, reboot=RebootFns(facts=boom))
    assert stamp() == first  # carried: the 72 h clock does not restart
    calm = BootFacts("6.1.0-1-amd64", "boot-1", False, "6.1.0-1-amd64")
    _run(env, Rig(), now=lambda: later, fns={"facts": calm})
    assert stamp() is None  # nothing asks for a reboot: the key goes


# --- fix round 1: rulings R and Q, held verdicts, explain, the catch-all ---------------------


def test_reboot_recorded_between_pass_and_phase_is_not_repeated(mk, monkeypatch):
    """ruling R, decision 0049: a reboot recorded for the host after it was planned (a person
    ran `autohotfix reboot` while the lock was free) refuses the planned one: no second
    reboot."""
    from autohotfix.engine import _run_reboot, run

    env = mk(_cfgdoc([_hostdoc("web1", 101)]))
    real = _run_reboot.reboot_phase

    def gap(ctx, cfg, needs, store, st):
        env.append("change_reboot", "web1", {"outcome": "passed", "all_checks_ran": True,
                                             "mode": "apply", "tag": "reboot-x-1",
                                             "tree": "reboot"})  # fmt: skip
        return real(ctx, cfg, needs, store, st)

    monkeypatch.setattr(run, "reboot_phase", gap)
    rig = Rig()
    rows = _reboot_rows(_run(env, rig))
    assert rig.calls == [] and rows["web1"].status == "did_not_run"
    assert "rebooted since it was planned: change_reboot" in rows["web1"].why


def test_a_reboot_that_did_not_run_since_planning_does_not_refuse(mk, monkeypatch):
    """ruling R: only a reboot that may have been sent counts; a `change_reboot` row recorded
    meanwhile whose outcome is did_not_run (nothing was sent) leaves the planned need."""
    from autohotfix.engine import _run_reboot, run

    env = mk(_cfgdoc([_hostdoc("web1", 101)]))
    real = _run_reboot.reboot_phase

    def gap(ctx, cfg, needs, store, st):
        env.append("change_reboot", "web1", {"outcome": "did_not_run", "all_checks_ran": True,
                                             "mode": "apply", "tag": "reboot-x-1",
                                             "tree": "reboot"})  # fmt: skip
        return real(ctx, cfg, needs, store, st)

    monkeypatch.setattr(run, "reboot_phase", gap)
    rig = Rig()
    rows = _reboot_rows(_run(env, rig))
    assert [c[0] for c in rig.calls] == ["web1"] and rows["web1"].why.endswith("passed")


def test_changed_boot_id_at_the_turn_is_did_not_run(mk):
    """ruling R: the boot id read under the turn's lock differs from the planned one: the host
    rebooted meanwhile, so nothing is sent."""
    env = mk(_cfgdoc([_hostdoc("web1", 101)]))
    boots = iter(["boot-1", "boot-2"])

    def facts(runner, **kw):
        return BootFacts("6.1.0-1-amd64", next(boots), True, "6.1.0-1-amd64")

    rig = Rig()
    rows = _reboot_rows(_run(env, rig, reboot=RebootFns(facts=facts, change=rig.change,
                                                        machine_id=lambda: MINE)))  # fmt: skip
    assert rig.calls == [] and rows["web1"].status == "did_not_run"
    assert "boot id boot-1 is now boot-2" in rows["web1"].why


def _three(mk):
    env = mk(_cfgdoc([_hostdoc("web1", 101, "g"), _hostdoc("web2", 102, "g"),
                      _hostdoc("web3", 103, "h")], parallel=2))  # fmt: skip
    _seen(env, "web2", 9)  # web2's group would go first
    _seen(env, "web3", 1)
    return env


def test_held_member_stops_its_group(mk):
    """ruling Q, decision 0026: a held member (it never reaches the phase) stops its group;
    a different group still reboots."""
    env = _three(mk)
    env.append("host_hold", "web1", {"host": "web1", "tag": "t0", "reason": "verify"})
    rig = Rig()
    rows = _reboot_rows(_run(env, rig))
    assert [c[0] for c in rig.calls] == ["web3"]
    assert rows["web2"].status == "queued"
    assert rows["web2"].why.startswith("group g stopped: web1 needs a person")


def test_needs_human_member_stops_its_group(mk):
    """ruling Q, decision 0023: an open needs-human on tree reboot of a member stops its group;
    a different group still reboots."""
    env = _three(mk)
    env.append("change_reboot", "web1", {"outcome": "failed", "mode": "apply", "tag": "t0",
                                         "tree": "reboot"})  # fmt: skip
    rig = Rig()
    rows = _reboot_rows(_run(env, rig))
    assert [c[0] for c in rig.calls] == ["web3"]
    assert "group g stopped: web1 needs a person (open needs-human" in rows["web2"].why


@pytest.mark.parametrize("outcome", ["failed", "passed"])
def test_first_host_held_stops_the_group(mk, outcome):
    """decision 0049 rule 4: a turn that leaves the host held stops the group, also when the
    change itself says passed."""
    env = mk(_cfgdoc([_hostdoc("web1", 101, "g"), _hostdoc("web2", 102, "g")], parallel=2))
    _seen(env, "web1", 2)
    _seen(env, "web2", 1)
    rig = Rig({"web1": _res(outcome, True, hold=True)})
    rows = _reboot_rows(_run(env, rig))
    assert [c[0] for c in rig.calls] == ["web1"]
    assert rows["web2"].status == "queued" and " held; the group stops" in rows["web2"].why


def test_explain_shows_a_failed_reboot_as_failed(mk):
    """decision 0039: explain carries the change's outcome on the row it ran for, so a failed
    reboot (status: the slot it ran in) reads as failed."""
    env = mk(_cfgdoc([_hostdoc("web1", 101)]))
    _run(env, Rig({"web1": _res("failed", True)}))
    s = env.store()
    try:
        a = argparse.Namespace(config_dir=env.cfg, host="web1", name="reboot")
        (row,) = explain(a, s, NOW)["rows"]
    finally:
        s.close()
    assert row["change"]["outcome"] == "failed" and row["why"].endswith("failed")


def test_phase_error_keeps_the_rows_already_produced(mk, monkeypatch):
    """decision 0021: an unexpected error mid-phase keeps a passed host passed and marks only
    the hosts not yet done (after a change: refused, the run failed)."""
    from autohotfix.engine import _run_reboot

    env = mk(_cfgdoc([_hostdoc("web1", 101, "g"), _hostdoc("web2", 102, "g")], parallel=2))
    _seen(env, "web1", 2)
    _seen(env, "web2", 1)
    real = _run_reboot.host_turn

    def turn(ctx, cfg, host, *a, **k):
        if host.id == "web2":
            raise RuntimeError("boom")
        return real(ctx, cfg, host, *a, **k)

    monkeypatch.setattr(_run_reboot, "host_turn", turn)
    rep = _run(env, Rig())
    rows = _reboot_rows(rep)
    assert rows["web1"].why.endswith("passed")
    assert rows["web2"].status == "refused" and "RuntimeError: boom" in rows["web2"].why
    assert rep.outcome == "failed"


def test_member_started_after_the_phase_read_makes_the_group_busy(mk, monkeypatch):
    """ruling V: the phase reads its group stops once, then each turn re-reads the holds
    under its lock: a member a person started meanwhile (`autohotfix reboot`, in flight as an
    open change_started) makes the turn `queued` "group g busy: web1"; nothing is sent."""
    from autohotfix.engine import _run_reboot

    env = _three(mk)
    real = _run_reboot.stopped_groups

    def then_start(cfg, store):
        out = real(cfg, store)
        env.append("change_started", "web1", {"host": "web1", "tag": "reboot-x-1",
                                              "tree": "reboot", "lane": "reboot"})  # fmt: skip
        return out

    monkeypatch.setattr(_run_reboot, "stopped_groups", then_start)
    rig = Rig()
    rows = _reboot_rows(_run(env, rig))
    assert rig.calls == []
    assert rows["web2"].status == "queued" and "group g busy: web1" in rows["web2"].why


class _SpyRig(Rig):
    """A Rig that keeps the text of the WriteRefused its hook raised."""

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.refusals: list[str] = []

    def _one(self, kind, host, need, tag, on_write_start):
        def hook():
            try:
                return on_write_start()
            except WriteRefused as e:
                self.refusals.append(e.why)
                raise

        return super()._one(kind, host, need, tag, hook)


def _peer_starts_before_own_start(monkeypatch, env):
    """Append the other member's change_started right before a turn records its own: the
    peer passed its busy check at the same moment (decision 0031 claim-then-check)."""
    from autohotfix.engine import _run_reboot_turn as turn

    real = turn.record_start
    done = []

    def start(store, hid, tag, tree, lane, waivers):
        if not done:
            done.append(hid)
            peer = "web2" if hid == "web1" else "web1"
            env.append("change_started", peer, {"host": peer, "tag": "reboot-peer-1",
                                                "tree": "reboot", "lane": "reboot"})  # fmt: skip
        return real(store, hid, tag, tree, lane, waivers)

    monkeypatch.setattr(turn, "record_start", start)


def test_concurrent_group_turns_both_refuse(mk, monkeypatch):
    """decision 0031 claim-then-check: the peer's start lands between this turn's busy check
    and its own record_start; the re-check after the claim sees it: WriteRefused
    "group g1 busy: web2", did_not_run, nothing sent to the guest."""
    env = mk(_cfgdoc([_hostdoc("web1", 101, "g1"), _hostdoc("web2", 102, "g1")]))
    _peer_starts_before_own_start(monkeypatch, env)
    rig = _SpyRig()
    rows = _reboot_rows(_run(env, rig))
    assert len(rig.refusals) == 1 and re.fullmatch(
        r"group g1 busy: web2 \(held since \S+: change reboot-peer-1 in flight "
        r"\(or stopped\)\) \(decision 0031\)",
        rig.refusals[0],
    ), rig.refusals
    first = rig.calls[0][0]
    assert rows[first].status == "did_not_run" and "did not run" in rows[first].why
    assert env.rows("change_reboot")[0].payload["outcome"] == "did_not_run"


def test_recheck_ignores_own_start(mk):
    """decision 0031: the re-check after the claim ignores this turn's own start (the own-host
    skip in `_group_busy` covers it; `ignore_tag` is defence in depth); a member alone
    reboots normally."""
    env = mk(_cfgdoc([_hostdoc("web1", 101, "g1"), _hostdoc("web2", 102, "g1")]))
    rig = _SpyRig()
    rows = _reboot_rows(_run(env, rig))
    assert rig.refusals == [] and rows["web1"].why.endswith("passed")


def test_busy_text_for_in_flight_start(mk, monkeypatch):
    """decision 0031: an in-flight start row says "in flight (or stopped)", not "never
    finished"; other hold kinds keep their reason."""
    from autohotfix.engine import _run_reboot

    env = _three(mk)
    real = _run_reboot.stopped_groups

    def then_start(cfg, store):
        out = real(cfg, store)
        env.append("change_started", "web1", {"host": "web1", "tag": "reboot-x-1",
                                              "tree": "reboot", "lane": "reboot"})  # fmt: skip
        return out

    monkeypatch.setattr(_run_reboot, "stopped_groups", then_start)
    why = _reboot_rows(_run(env, Rig()))["web2"].why
    assert "in flight (or stopped)" in why and "never finished" not in why


def test_real_reboot_change_sends_nothing_when_the_recheck_refuses(mk, monkeypatch):
    """decision 0031 claim-then-check, through the REAL `reboot_host`: a peer's start lands
    between the busy check and this turn's record_start. The target fake (T) asserts that only
    the self-guard's machine-id read ever reaches it, so no install, grub or reboot command was
    sent; the result is did_not_run "group g1 busy: web2". (No packages: the install path
    `apply_apt` is not entered; its hook refusal is covered in tests/apt.)"""
    from autohotfix.reboot.change import reboot_host

    env = mk(_cfgdoc([_hostdoc("web1", 101, "g1"), _hostdoc("web2", 102, "g1")]))
    from autohotfix.engine import _run_reboot_turn as turn

    real = turn.record_start

    def start(store, hid, tag, tree, lane, waivers):
        if hid == "web1":
            env.append("change_started", "web2", {"host": "web2", "tag": "reboot-peer-1",
                                                  "tree": "reboot", "lane": "reboot"})  # fmt: skip
        return real(store, hid, tag, tree, lane, waivers)

    monkeypatch.setattr(turn, "record_start", start)
    t1 = T("web1")
    fns = RebootFns(facts=lambda runner, **kw: NEEDY, machine_id=lambda: MINE,
                    change=reboot_host)  # fmt: skip
    now = [0.0]  # a clock that sleep advances: a regressed re-check ends in a timeout, not a hang

    def sleep(sec):
        now[0] += sec

    rep = env.run(reboot=fns, make_runner=lambda h, k, kh: t1 if h.id == "web1" else T(h.id),
                  sleep=sleep, clock=lambda: now[0])  # fmt: skip
    row = _reboot_rows(rep)["web1"]
    assert t1.calls == [MACHINE_ID_ARGV]  # nothing else was sent
    assert row.status == "did_not_run" and "group g1 busy: web2" in row.why
    p = env.rows("change_reboot")[0].payload
    assert p["outcome"] == "did_not_run" and p["refused"].startswith("group g1 busy: web2")


def test_busy_peer_before_the_take_takes_no_net(mk, monkeypatch):
    """decision 0031: the advisory check before the net take refuses a busy group early, so
    no snapshot or backup is wasted."""
    from autohotfix.engine import _run_reboot_turn as turn

    env = mk(_cfgdoc([_hostdoc("web1", 101, "g1"), _hostdoc("web2", 102, "g1")]))
    real = turn.take_and_record
    taken = []
    monkeypatch.setattr(turn, "take_and_record",
                        lambda *a, **k: (taken.append(1), real(*a, **k))[1])  # fmt: skip
    real_plan = turn.plan_turn_net

    def plan(ctx, cfg, host, runner, hp, store):
        out = real_plan(ctx, cfg, host, runner, hp, store)
        env.append("change_started", "web2", {"host": "web2", "tag": "reboot-peer-1",
                                              "tree": "reboot", "lane": "reboot"})  # fmt: skip
        return out

    monkeypatch.setattr(turn, "plan_turn_net", plan)
    rig = _SpyRig()
    _run(env, rig)
    assert taken == [] and rig.refusals and rig.refusals[0].startswith("group g1 busy: web2")
    assert env.rows("safety_net_intent") == [] and env.rows("change_started")[0].host_id == "web2"


def test_progress_names_the_reboot_lane(mk, monkeypatch):
    """decision 0081 r1: the reboot phase writes host + lane `reboot` before each host's turn."""
    from autohotfix.appliance import joblog

    env = mk(_cfgdoc([_hostdoc("web1", 101, "a")]))
    _seen(env, "web1", 5)
    seen: list[tuple[str, str]] = []
    monkeypatch.setattr(joblog, "progress_write", lambda p, h, lane, at: seen.append((h, lane)))
    rig = Rig()
    _run(env, rig, progress=env.tmp / "progress-run.json")
    assert [c[0] for c in rig.calls] == ["web1"]
    assert seen[-1] == ("web1", "reboot") and seen[0] == ("web1", "start")
