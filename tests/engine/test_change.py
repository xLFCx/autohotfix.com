# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""One pip change end-to-end: refusals before any write, install, pickup, verify, rollback
and host hold (decisions 0016, 0019, 0021, 0022, 0023, 0026). FakeRunner-scripted; nothing
sleeps for real."""

from __future__ import annotations

import dataclasses
import json
from functools import partial

import pytest

from autohotfix.config.model import (
    Apt,
    Breaker,
    Config,
    Cve,
    Global,
    Health,
    Host,
    Pickup,
    Tree,
    Unit,
    Vhost,
    Web,
    Windows,
)
from autohotfix.engine import change as change_mod
from autohotfix.engine.change import ChangeResult, run_pip_change
from autohotfix.engine.decide import Waivers
from autohotfix.lanes import pip as pip_lane_mod
from autohotfix.lanes.pip import PIP_LANE
from autohotfix.pickup.run import PickupRefused
from autohotfix.target.runner import FakeRunner, Result, TargetUnreachable
from tests.lanes.test_pip_lane import (
    BASE_INSTALLED,
    NEW_TEXT,
    NOW,
    OLD_TEXT,
    OWNER,
    TAG,
    TREE_PATH,
    UNREACH,
    FakeFetcher,
    Script,
    fp,
    good_fetcher,
    mk_row,
    pypi_body,
    uid_entry,
    url,
)

UNIT = "exampleapp.service"
WORKER = "exampleworker.service"
H = Health("http://127.0.0.1:8080/healthz", 200)
PRECHECK = "/srv/exampleapp/venv/bin/python -c 'import app'"
PRECHECK_ARGV = ["/srv/exampleapp/venv/bin/python", "-c", "import app"]
HEALTH_TRIES = 31  # 30 s deadline, 1 s apart (check_health)
TOOLS = ("systemctl", "ss", "curl", "timeout", "cat", "find")
C = Script().c


def ok(out: bytes | str = b"", rc: int = 0) -> Result:
    return Result(rc, out.encode() if isinstance(out, str) else out, b"")


# ---- config ----


def mk_unit(
    name=UNIT, kind="restart", precheck=PRECHECK, cmd=None, secs=None, health=(H,), ports=None
):
    return Unit(name, Pickup(kind, cmd, secs), precheck, health, ports)


def mk_cfg(units=None, web=()):
    units = (mk_unit(),) if units is None else tuple(units)
    tree = Tree(TREE_PATH, "pip", OWNER, tuple(u.name for u in units), "requirements.txt", True)
    host = Host(
        id="app1",
        addr="192.0.2.10",
        ssh_user="autohotfix",
        sudo=True,
        os="debian12",
        approved=True,
        paused_until=None,
        windows=Windows((), (), "UTC"),
        reboot="never",
        reboot_group=None,
        hypervisor=None,
        apt=Apt(False, (), ()),
        trees=(tree,),
        units=units,
        web=tuple(web),
        low_risk_during_watch=False,
    )
    g = Global(24, Breaker(3, 10), (), 24, 1, Cve(True, "https://api.osv.dev"))
    return Config(1, 1, "op", "2026-11-23T00:00:00+00:00", g, (host,)), host, tree


# ---- command builders ----


def preflight():
    return [(["sh", "-c", 'command -v "$1"', "sh", t], None, ok()) for t in TOOLS]


def show_argv(unit):
    keys = "LoadState,ActiveState,MainPID,ExecMainStartTimestampMonotonic,ControlGroup,ExecStart"
    return ["systemctl", "show", "--no-pager", "-p", keys, "--", unit]


def probe(unit=UNIT, active="active", pid=134, mono=1000, port=8080, load="loaded"):
    cg = f"/system.slice/{unit}" if active == "active" else ""
    es = "{ path=/usr/bin/exampleapp ; argv[]=/usr/bin/exampleapp --port 8080 ; pid=0 }"
    text = (
        f"LoadState={load}\nActiveState={active}\nMainPID={pid}\n"
        f"ExecMainStartTimestampMonotonic={mono}\nControlGroup={cg}\nExecStart={es}\n"
    )
    calls = [(show_argv(unit), None, ok(text))]
    if active == "active":
        procs = ["find", "--", f"/sys/fs/cgroup{cg}", "-name", "cgroup.procs"]
        procs += ["-exec", "cat", "--", "{}", "+"]
        ss = f'LISTEN 0 4096 0.0.0.0:{port} 0.0.0.0:* users:(("x",pid={pid},fd=3))\n'
        calls += [(procs, None, ok(f"{pid}\n")), (["ss", "-Hltnp"], None, ok(ss))]
    return calls


def curl(code="200", url_=H.url):
    argv = ["curl", "-sS", "-g", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "5"]
    return ([*argv, "--", url_], None, ok(code))


def preview(script=None):
    s = script or Script().stop_after("pre_read")
    return [uid_entry(), *(e for _, e in s.items)]


def lane(script=None):
    s = script or Script()
    return [uid_entry(), *(e for _, e in s.items)]


def restart(unit=UNIT, pid=200, mono=2000, precheck_rc=0, health="200", port=8080):
    out = [(PRECHECK_ARGV, OWNER, ok(rc=precheck_rc))]
    if precheck_rc:
        return out
    out.append((["systemctl", "restart", "--", unit], None, ok()))
    out += probe(unit, pid=pid, mono=mono, port=port) * 2  # verify, then settle
    if health is not None:
        out.append(curl(health))
    return out


RESET = ["systemctl", "reset-failed", "--", UNIT]


def again(reset=None):
    """The rollback's restart on the old code: the start counter is cleared first (0022)."""
    return [(RESET, None, reset or ok()), *restart(pid=300, mono=3000)]


def rollback(install_rc=0, manifest=True, installed=None):
    out = [
        uid_entry(),
        (C.probe("venv"), OWNER, ok()),
        (C.rollback_install("examplepkg==1.2.0"), OWNER, ok(rc=install_rc)),
        (C.fingerprint(), OWNER, fp(NEW_TEXT, installed or BASE_INSTALLED)),
    ]
    if manifest:
        out += [
            (["cat", "--", C.bak], OWNER, ok(OLD_TEXT)),
            (C.tee(), OWNER, ok(OLD_TEXT), OLD_TEXT),
            (C.cat_man(), OWNER, ok(OLD_TEXT)),
        ]
    return out


def verify_only(unit=UNIT, pid=134, mono=1000, port=8080):
    return [*probe(unit, pid=pid, mono=mono, port=port), curl()]


def dep_fail_lane():
    """The install broke another package's range (Task 4): failed after install; the lane
    restored the manifest itself."""
    new = b"otherapp 4.1.0 has requirement examplepkg<1.2.3, but you have examplepkg 1.2.3.\n"
    s = Script().result("pip_check_after", ok(new, rc=1))
    s.drop("pin_read", "pin_write", "manifest_reread")
    s.insert_after("pip_check_after", "restore", (s.c.restore(), OWNER, ok()))
    s.insert_after("restore", "restore_read", (s.c.cat_man(), OWNER, ok(OLD_TEXT)))
    return s


class Clock:
    def __init__(self):
        self.t = 0.0

    def now(self):
        return self.t

    def sleep(self, s):
        self.t += s


def go(
    script, cfg=None, fetcher=None, tag=TAG, via="run_pip_change"
) -> tuple[ChangeResult, FakeRunner]:
    config, host, tree = cfg or mk_cfg()
    r = FakeRunner(script)
    c = Clock()
    entry = run_pip_change if via == "run_pip_change" else partial(change_mod.run_change, PIP_LANE)
    res = entry(
        r, config, host, tree, mk_row(), fetcher or good_fetcher(), NOW, Waivers(), tag,
        sleep=c.sleep, clock=c.now, pkg_holds={}, bad_releases={},
    )  # fmt: skip
    r.assert_done()
    for st in _all_steps(res):  # a FakeRunner mismatch is swallowed by never-raise code
        assert "AssertionError" not in st.detail, st
    return res, r


def _all_steps(res):
    out = list(res.rollback_steps)
    for p in res.pickups:
        out += p.steps
    if res.lane is not None:
        out += res.lane.steps
    return out


def _writes(r):
    bad = ("cp", "touch", "tee", "rm")
    return [
        c
        for c in r.calls
        if c.argv[0] in bad
        or "--no-deps" in c.argv
        or c.argv[:2] in (["systemctl", "restart"], ["systemctl", "reload"])
    ]


def _restarts(r):
    return [c for c in r.calls if c.argv[:2] == ["systemctl", "restart"]]


# ----------------------------------------------------------------------------- tests


@pytest.mark.parametrize("via", ["run_pip_change", "run_change"])
def test_passed_with_one_restart_unit(via):
    """decisions 0016, 0019, 0021: precheck, restart, verify; passed with all checks ran.
    Plan 4 task 5: the same through the lane-generic run_change(PIP_LANE, ...)."""
    res, r = go([*preflight(), *probe(), *preview(), *probe(), *lane(), *restart()], via=via)
    assert res.outcome == "passed" and res.all_checks_ran is True
    assert res.rollback == "not_needed" and res.rollback_steps == ()
    assert res.refused is None and res.host_hold is False
    (p,) = res.pickups
    assert p.ok and p.acted and p.all_checks_ran
    assert res.lane is not None and res.lane.outcome == "passed"
    assert len(_restarts(r)) == 1
    with pytest.raises(dataclasses.FrozenInstanceError):
        res.outcome = "failed"  # type: ignore[misc]


def test_unknown_listener_owners_refuse_before_any_write():
    """decisions 0019, 0021, 0024 (2026-12-22): the restart's verify could not check the
    listeners, so nothing is installed. As root the ownerless socket is the kernel's."""
    argv, user, res = probe()[-1]
    ss = ok(res.stdout + b"LISTEN 0 64 0.0.0.0:2049 0.0.0.0:* \n")
    blind = [*probe()[:-1], (argv, user, ss), (["id", "-u"], None, ok("1000\n"))]
    res, r = go([*preflight(), *blind, *preview()])
    assert res.outcome == "did_not_run" and "listener owners unknown" in res.refused
    assert _writes(r) == [] and res.host_hold is False
    root = [*blind[:-1], (["id", "-u"], None, ok("0\n"))]
    res, _ = go([*preflight(), *root, *preview(), *probe(), *lane(), *restart()])
    assert res.outcome == "passed" and res.all_checks_ran is True


def test_order_preflight_probe_preview_before_any_write():
    """Controller ruling: preflight, then unit probes, then the preview; the first write
    comes after all of them (decision 0024: refusals come before any write)."""
    _, r = go([*preflight(), *probe(), *preview(), *probe(), *lane(), *restart()])
    first_write = r.calls.index(_writes(r)[0])
    argv0 = [c.argv[:2] for c in r.calls[:first_write]]
    assert argv0[:6] == [["sh", "-c"]] * 6
    assert argv0[6] == ["systemctl", "show"]
    assert r.calls[9].argv[:2] == ["id", "-u"]


def test_unit_not_found_is_refused_before_any_write():
    """Review Focus 4 / decision 0024: a configured unit the host does not have is refused
    before the preview and before any write."""
    res, r = go([*preflight(), *probe(active="inactive", load="not-found")])
    assert res.outcome == "did_not_run"
    assert res.refused is not None and f"unit {UNIT} not found on host" in res.refused
    assert res.lane is None and res.pickups == () and res.rollback == "not_needed"
    assert _writes(r) == [] and res.host_hold is False


def test_probe_that_cannot_run_is_refused():
    """decision 0021: a unit that could not be probed is did_not_run, never a pass."""
    res, r = go([*preflight(), (show_argv(UNIT), None, UNREACH)])
    assert res.outcome == "did_not_run" and res.all_checks_ran is False
    assert res.refused and UNIT in res.refused
    assert _writes(r) == []


def test_missing_tool_is_refused():
    """decision 0019: verify needs its tools; a missing one is refused before any write."""
    calls = preflight()
    calls[2] = (calls[2][0], None, ok(rc=1))
    res, r = go(calls)
    assert res.outcome == "did_not_run" and res.refused and "curl" in res.refused
    assert _writes(r) == []


def test_restart_unit_without_precheck_is_refused_before_any_write():
    """decision 0016: a restart with no precheck is refused; nothing is installed."""
    cfg = mk_cfg([mk_unit(precheck=None)])
    res, r = go([*preflight(), *probe(), *preview()], cfg=cfg)
    assert res.outcome == "did_not_run"
    assert res.refused is not None and "no precheck" in res.refused
    assert _writes(r) == [] and res.lane is not None


def test_preview_wait_returns_the_preview_result():
    """decision 0002: a young release waits; nothing is written, the decision is returned."""
    body = pypi_body("examplepkg", "1.2.3", uploaded="2026-11-23T11:00:00Z")
    young = FakeFetcher({url("examplepkg", "1.2.3"): body})
    s = Script().stop_after("fp_after_plan")
    res, r = go([*preflight(), *probe(), *preview(s)], fetcher=young)
    assert res.outcome == "did_not_run"
    assert res.lane is not None and res.lane.decision.verdict == "wait"
    assert _writes(r) == []


def test_no_units_configured_is_no_pickup():
    """A tree with no units: the change still runs; the pickup says so."""
    res, r = go([*preflight(), *preview(), *lane()], cfg=mk_cfg([]))
    assert res.outcome == "passed" and res.all_checks_ran
    (p,) = res.pickups
    assert p.ok and not p.acted and p.steps[0].detail == "no units configured"
    assert _restarts(r) == []


def test_lane_did_not_run_after_preview_writes_nothing():
    """decision 0014: an existing backup is refused by the lane: did_not_run, no rollback."""
    s = Script().result("backup_check", ok(rc=0)).stop_after("backup_check")
    res, _r = go([*preflight(), *probe(), *preview(), *probe(), *lane(s)])
    assert res.outcome == "did_not_run" and res.rollback == "not_needed"
    assert res.pickups == ()


def test_lane_failed_before_install_needs_no_rollback():
    """decision 0022: rollback is for a failure AFTER install; a failed backup has none."""
    s = Script().result("backup", ok(rc=1)).stop_after("backup")
    res, _r = go([*preflight(), *probe(), *preview(), *probe(), *lane(s)])
    assert res.outcome == "failed" and res.rollback == "not_needed"
    assert res.lane.install_sent is False and res.host_hold is False
    assert res.pickups == ()


def test_precheck_fails_after_install_rolls_back_without_any_restart():
    """decisions 0016, 0022: a failed precheck means no restart; the venv is new, so it is
    rolled back, and the unit (never restarted) is verified on the old code."""
    res, r = go(
        [*preflight(), *probe(), *preview(), *probe(), *lane(), *restart(precheck_rc=1),
         *rollback(), *verify_only()]
    )  # fmt: skip
    assert res.outcome == "failed"
    assert res.rollback == "ok" and res.host_hold is False
    assert res.all_checks_ran is True
    (p,) = res.pickups
    assert not p.ok and not p.acted
    assert _restarts(r) == []
    names = [s.name for s in res.rollback_steps]
    assert "rollback_install" in names and "rollback_manifest" in names


def test_health_fails_after_restart_rolls_back_and_restarts_on_old_code():
    """decisions 0019, 0022: health failed after the restart: old version, old manifest,
    the SAME restart (precheck included) on the old code, verified again."""
    bad_health = restart(health=None) + [curl("503")] * HEALTH_TRIES
    res, r = go(
        [*preflight(), *probe(), *preview(), *probe(), *lane(), *bad_health, *rollback(),
         *probe(pid=200, mono=2000), *again()]
    )  # fmt: skip
    assert res.outcome == "failed" and res.rollback == "ok" and res.host_hold is False
    (p,) = res.pickups
    assert not p.ok and p.acted
    assert len(_restarts(r)) == 2
    prechecks = [c for c in r.calls if c.argv == PRECHECK_ARGV]
    assert len(prechecks) == 2 and all(c.as_user == OWNER for c in prechecks)
    # the re-pickup comes after the rollback install
    idx = [i for i, c in enumerate(r.calls) if c.argv[:2] == ["systemctl", "restart"]]
    inst = next(
        i for i, c in enumerate(r.calls) if c.argv == C.rollback_install("examplepkg==1.2.0")
    )
    assert idx[0] < inst < idx[1]
    assert any(s.name.startswith(UNIT) for s in res.rollback_steps)


@pytest.mark.parametrize(
    "reset", [None, ok(rc=1), Result(-1, b"", b"", True), TargetUnreachable("app1", "down")]
)
def test_rollback_restart_clears_the_start_limit_first(reset):
    """decision 0022 (2026-12-22): the new version crash-looped into the start limit, so
    systemd would refuse the old code's restart too. The reset is best effort: when it does
    not work it is sent once and the restart decides."""
    down = [*restart(health=None)[:2], *probe(active="failed", pid=0, mono=2000),
            *[curl("503")] * HEALTH_TRIES]  # fmt: skip
    res, r = go([*preflight(), *probe(), *preview(), *probe(), *lane(), *down, *rollback(),
                 *probe(active="failed", pid=0, mono=2000), *again(reset)])  # fmt: skip
    assert res.outcome == "failed" and res.rollback == "ok" and res.host_hold is False
    assert [c.argv for c in r.calls].count(RESET) == 1
    (s,) = [s for s in res.rollback_steps if s.name == f"{UNIT}: reset-failed"]
    assert s.ok and (s.detail == "rc 0") is (reset is None)


def test_rollback_install_fails_holds_the_host():
    """decision 0026: a rollback that is not proven holds the host; outcome failed (0023)."""
    bad_health = restart(health=None) + [curl("503")] * HEALTH_TRIES
    res, _r = go(
        [*preflight(), *probe(), *preview(), *probe(), *lane(), *bad_health,
         *rollback(install_rc=1, installed={**BASE_INSTALLED, "examplepkg": "1.2.3"}),
         *probe(pid=200, mono=2000), *again()]
    )  # fmt: skip
    assert res.outcome == "failed"
    assert res.rollback == "failed" and res.host_hold is True
    assert any(not s.ok and s.name == "rollback_install" for s in res.rollback_steps)


def test_dependency_check_failure_rolls_back():
    """Task 4 / decision 0022: a broken range after install is a failure after install:
    rolled back (the lane already restored the manifest), the unit verified."""
    res, r = go([*preflight(), *probe(), *preview(), *probe(), *lane(dep_fail_lane()),
                 *rollback(manifest=False), *verify_only()])  # fmt: skip
    assert res.outcome == "failed" and res.rollback == "ok"
    assert res.pickups == () and _restarts(r) == []
    assert res.lane.install_sent is True


def test_rollback_reverify_failure_holds_the_host():
    """decision 0026: the rollback itself worked but the unit is unhealthy on the old code:
    the host is held."""
    res, _r = go([*preflight(), *probe(), *preview(), *probe(), *lane(dep_fail_lane()),
                 *rollback(manifest=False), *probe(), *[curl("503")] * HEALTH_TRIES])  # fmt: skip
    assert res.rollback == "failed" and res.host_hold is True and res.outcome == "failed"


def test_two_units_stop_at_first_failure_and_repickup_only_acted():
    """Pickups run in config order and stop at the first failure; on rollback the unit that
    acted is picked up again, the one that never acted is only verified."""
    cfg = mk_cfg([mk_unit(), mk_unit(WORKER)])
    res, r = go(
        [*preflight(), *probe(), *probe(WORKER, pid=140, port=9090), *preview(), *probe(), *probe(WORKER, pid=140, port=9090), *lane(),
         *restart(), *restart(WORKER, precheck_rc=1),
         *rollback(), *probe(pid=200, mono=2000), *again(),
         *verify_only(WORKER, pid=140, port=9090)],
        cfg=cfg,
    )  # fmt: skip
    assert [p.acted for p in res.pickups] == [True, False]
    assert res.rollback == "ok" and res.outcome == "failed"
    assert [c.argv[-1] for c in _restarts(r)] == [UNIT, UNIT]


def test_pickup_refused_after_install_rolls_back(monkeypatch):
    """Controller ruling: a re-plan with the lane's own changes that refuses is a failure
    after install."""
    real = change_mod.plan_pickup
    calls = []

    def plan(u, st, changed):
        calls.append(changed)
        if len(calls) > 1:
            raise PickupRefused(u.name, "server changed")
        return real(u, st, changed)

    monkeypatch.setattr(change_mod, "plan_pickup", plan)
    res, r = go(
        [*preflight(), *probe(), *preview(), *probe(), *lane(), *rollback(), *verify_only()]
    )
    assert res.outcome == "failed" and res.rollback == "ok"
    assert calls == [frozenset({"examplepkg"})] * 2
    assert _restarts(r) == []
    assert any("server changed" in s.detail for s in res.rollback_steps)


def test_unexpected_exception_after_install_rolls_back(monkeypatch):
    """Never raises: a pickup that raised may have acted (fix round 1, ruling 3), so the
    rollback re-runs its plan on the old code (precheck included), not just a verify."""

    def boom(*a, **k):
        raise RuntimeError("kaboom")

    monkeypatch.setattr(change_mod, "run_pickup", boom)
    res, r = go([*preflight(), *probe(), *preview(), *probe(), *lane(), *rollback(),
                 *probe(), *again()])  # fmt: skip
    assert res.outcome == "failed" and res.all_checks_ran is False
    assert res.rollback == "ok" and res.host_hold is False
    (p,) = res.pickups
    assert p.acted is True and not p.ok and "kaboom" in p.steps[0].detail
    assert any("kaboom" in s.detail for s in res.rollback_steps)
    assert [c.argv[-1] for c in _restarts(r)] == [UNIT]


def test_unexpected_exception_before_any_write_is_did_not_run(monkeypatch):
    """Never raises: an error before the install is did_not_run."""

    def boom(*a, **k):
        raise RuntimeError("kaboom")

    monkeypatch.setattr(pip_lane_mod, "preview_pip", boom)  # PIP_LANE.preview calls it
    res, r = go([*preflight(), *probe()])
    assert res.outcome == "did_not_run" and res.refused and "kaboom" in res.refused
    assert _writes(r) == []


VERIFY_PROBES = 31  # _verify polls 1 s apart up to its 30 s deadline


def test_rollback_repickup_requires_the_pre_change_listeners():
    """Final review I3 (reviewer's probe): a restart unit with no health check; the new code
    came up but not on 8080, so the forward pickup failed. On the old code the unit is
    active again but still not on 8080. The re-pickup's `before` must carry the PRE-CHANGE
    listeners, not the fresh probe's empty set: the rollback is not proven and the host is
    held."""
    cfg = mk_cfg([mk_unit(health=())])
    fwd = [
        (PRECHECK_ARGV, OWNER, ok()),
        (["systemctl", "restart", "--", UNIT], None, ok()),
        *probe(pid=200, mono=2000, port=9999) * VERIFY_PROBES,
    ]
    back = [
        *rollback(),
        *probe(pid=200, mono=2000, port=9999),  # the fresh probe before the re-pickup
        (RESET, None, ok()),
        (PRECHECK_ARGV, OWNER, ok()),
        (["systemctl", "restart", "--", UNIT], None, ok()),
        *probe(pid=300, mono=3000, port=9999) * VERIFY_PROBES,
    ]
    res, r = go([*preflight(), *probe(), *preview(), *probe(), *lane(), *fwd, *back], cfg=cfg)
    assert res.outcome == "failed"
    assert res.rollback == "failed" and res.host_hold is True
    bad = [s for s in res.rollback_steps if s.name == f"{UNIT}: unit" and not s.ok]
    assert bad and "8080" in bad[0].detail
    assert len(_restarts(r)) == 2


def test_rollback_verify_only_requires_the_pre_change_listeners():
    """Final review I3: a unit that never acted is verified on the old code against its
    PRE-CHANGE state: it was active on 8080, so it must be listening on 8080 again."""
    res, _r = go(
        [*preflight(), *probe(), *preview(), *probe(), *lane(dep_fail_lane()), *rollback(manifest=False),
         *probe(port=9999) * VERIFY_PROBES, curl()]
    )  # fmt: skip
    assert res.outcome == "failed"
    assert res.rollback == "failed" and res.host_hold is True
    bad = [s for s in res.rollback_steps if s.name == f"{UNIT}: unit" and not s.ok]
    assert bad and "8080" in bad[0].detail


def test_rollback_verify_only_honours_the_ports_allowlist():
    """decision 0019: with ports [9999] the verify-only rollback needs 9999, not 8080."""
    cfg = mk_cfg([mk_unit(ports=(9999,))])
    res, _r = go(
        [*preflight(), *probe(), *preview(), *probe(), *lane(dep_fail_lane()), *rollback(manifest=False),
         *probe(port=9999), curl()],
        cfg=cfg,
    )  # fmt: skip
    assert res.outcome == "failed"
    assert not [s for s in res.rollback_steps if s.name == f"{UNIT}: unit" and not s.ok]


@pytest.mark.parametrize("kind", ["reload", "restart"])
def test_inactive_unit_is_not_picked_up_and_the_change_passes(kind):
    """Final review I4: a unit that was not running before the change gets no pickup (no
    reload, no restart, no precheck, no health check); the change passes."""
    cfg = mk_cfg([mk_unit(kind=kind)])
    res, r = go(
        [
            *preflight(),
            *probe(active="inactive", pid=0),
            *preview(),
            *probe(active="inactive", pid=0),
            *lane(),
        ],
        cfg=cfg,
    )
    assert res.outcome == "passed" and res.all_checks_ran is True
    (p,) = res.pickups
    assert p.ok and not p.acted
    assert [c for c in r.calls if c.argv[0] == "systemctl" and c.argv[1] != "show"] == []
    assert [c for c in r.calls if c.argv == PRECHECK_ARGV or c.argv[0] == "curl"] == []


@pytest.mark.parametrize("active", ["reloading", "activating", "deactivating"])
def test_transitional_unit_is_refused_before_any_write(active):
    """decisions 0019, 0021: a unit that is settling refuses the change as did_not_run."""
    res, r = go([*preflight(), *probe(active=active, pid=0), *preview()])
    assert res.outcome == "did_not_run" and res.rollback == "not_needed"
    assert res.refused is not None and f"is {active}: refused until it settles" in res.refused
    assert _writes(r) == []


def test_unit_changing_state_during_the_preview_is_refused_nothing_written():
    """decision 0021: the second probe differs from the first: did_not_run, no write and
    on_write_start is never called."""
    started: list[int] = []
    script = [*preflight(), *probe(), *preview(), *probe(active="activating", pid=0)]
    res, r = _go_with_start(script, lambda: started.append(1))
    assert res.outcome == "did_not_run" and res.rollback == "not_needed"
    assert res.refused == (
        f"unit {UNIT} changed state during the preview (active \u2192 activating)"
    )
    assert _writes(r) == [] and started == [] and res.host_hold is False


def test_reprobe_that_cannot_run_is_did_not_run():
    """decision 0021: a check that could not run is never a pass."""
    script = [*preflight(), *probe(), *preview(), (show_argv(UNIT), None, ok("", rc=1))]
    res, r = _go_with_start(script, None)
    assert res.outcome == "did_not_run" and res.refused is not None
    assert "could not probe" in res.refused and _writes(r) == []


@pytest.mark.parametrize("second", ["moved", "cannot"])
def test_reprobe_refusal_carries_the_preview(second):
    """Final review M2: a re-probe refusal keeps the preview's lane result, so the payload
    still shows the preview's steps and decision."""
    tail = (
        probe(active="activating", pid=0)
        if second == "moved"
        else [(show_argv(UNIT), None, ok("", rc=1))]
    )
    res, _ = _go_with_start([*preflight(), *probe(), *preview(), *tail], None)
    assert res.outcome == "did_not_run" and res.refused is not None
    assert res.lane is not None and res.lane.steps
    assert res.lane.decision is not None and res.lane.decision.verdict == "apply"


def _go_with_start(script, on_write_start, cfg=None):
    config, host, tree = cfg or mk_cfg()
    r = FakeRunner(script)
    c = Clock()
    res = run_pip_change(
        r, config, host, tree, mk_row(), good_fetcher(), NOW, Waivers(), TAG,
        sleep=c.sleep, clock=c.now, pkg_holds={}, bad_releases={}, on_write_start=on_write_start,
    )  # fmt: skip
    r.assert_done()
    return res, r


def test_on_write_start_is_called_once_right_before_the_lane_writes():
    """Final review I5: the caller records `change_started` immediately before apply_pip."""
    seen: list[int] = []
    runner_box: list[FakeRunner] = []

    def started():
        seen.append(len(runner_box[0].calls))

    script = [*preflight(), *probe(), *preview(), *probe(), *lane(), *restart()]
    config, host, tree = mk_cfg()
    r = FakeRunner(script)
    runner_box.append(r)
    c = Clock()
    res = run_pip_change(
        r, config, host, tree, mk_row(), good_fetcher(), NOW, Waivers(), TAG,
        sleep=c.sleep, clock=c.now, pkg_holds={}, bad_releases={}, on_write_start=started,
    )  # fmt: skip
    r.assert_done()
    assert res.outcome == "passed"
    n_before = len(preflight()) + 2 * len(probe()) + len(preview())
    assert seen == [n_before]


def test_on_write_start_failure_is_did_not_run_and_writes_nothing():
    """Final review I5: if the start cannot be recorded, the change does not proceed."""

    def started():
        raise OSError("database is locked")

    res, r = _go_with_start([*preflight(), *probe(), *preview(), *probe()], started)
    assert res.outcome == "did_not_run" and res.rollback == "not_needed"
    assert res.refused is not None and "database is locked" in res.refused
    assert "record the change start" in res.refused
    assert _writes(r) == [] and res.host_hold is False


def test_preview_that_changed_the_target_is_failed_not_a_refusal():
    """Final review M1 / decision 0015: a preview that wrote is `failed`, and a failure is
    not a refusal: refused is None (the lane's steps say what happened)."""
    from tests.lanes.test_pip_lane import fp as fp_

    s = Script().result("fp_after_plan", fp_(mtime=1_700_000_000_000_000_001))
    s.stop_after("fp_after_plan")
    res, r = go([*preflight(), *probe(), *preview(s)])
    assert res.outcome == "failed"
    assert res.refused is None
    assert res.lane is not None and res.lane.outcome == "failed"
    assert res.rollback == "not_needed" and res.host_hold is False
    assert _writes(r) == []


def test_error_in_forward_outside_the_pickup_rolls_back_and_is_not_all_ran(monkeypatch):
    """Final review M2: `_forward` raising outside run_pickup (here the re-plan after the
    install) is `crashed`: rolled back (the unit only verified: nothing acted), and the
    result never claims all checks ran."""
    real = change_mod.plan_pickup
    calls = []

    def plan(u, st, changed):
        calls.append(changed)
        if len(calls) > 1:
            raise RuntimeError("planner blew up")
        return real(u, st, changed)

    monkeypatch.setattr(change_mod, "plan_pickup", plan)
    res, r = go(
        [*preflight(), *probe(), *preview(), *probe(), *lane(), *rollback(), *verify_only()]
    )
    assert res.outcome == "failed" and res.all_checks_ran is False
    assert res.rollback == "ok" and res.host_hold is False
    assert res.pickups == () and _restarts(r) == []
    (cause,) = [s for s in res.rollback_steps if s.name == "cause"]
    assert "unexpected error: RuntimeError: planner blew up" in cause.detail


def test_each_pickup_result_names_its_unit():
    """Final review M4: PickupResult carries the unit it is about."""
    cfg = mk_cfg([mk_unit(), mk_unit(WORKER)])
    res, _r = go(
        [*preflight(), *probe(), *probe(WORKER, pid=140, port=9090), *preview(), *probe(), *probe(WORKER, pid=140, port=9090), *lane(),
         *restart(), *restart(WORKER, pid=240, mono=2400, port=9090)],
        cfg=cfg,
    )  # fmt: skip
    assert res.outcome == "passed"
    assert [p.unit for p in res.pickups] == [UNIT, WORKER]


GRACEFUL = "/srv/exampleapp/bin/reload"


def _graceful_cfg():
    return mk_cfg([mk_unit(kind="graceful", cmd=GRACEFUL)])


def _stat_calls(uid, readlink=True):
    paths = (GRACEFUL, "/srv/exampleapp/bin", "/srv/exampleapp", "/srv", "/")
    out = "".join(f"{uid if i < 3 else 0} 755 {p}\n" for i, p in enumerate(paths))
    calls = [(["stat", "-L", "-c", "%u %a %n", "--", *paths], None, ok(out))]
    if readlink:
        calls.append((["readlink", "-f", "--", GRACEFUL], None, ok(GRACEFUL + "\n")))
    return calls


def test_graceful_cmd_editable_by_the_app_owner_is_refused_before_any_write():
    """Review Focus 1, decisions 0012, 0024: root would run a script appowner can edit.
    did_not_run, all checks ran, the refusal names the path, on_write_start never fires."""
    started: list[int] = []
    script = [
        *preflight(), *probe(), *preview(), *_stat_calls(1001, readlink=False),
    ]  # fmt: skip
    res, r = _go_with_start(script, lambda: started.append(1), cfg=_graceful_cfg())
    assert res.outcome == "did_not_run" and res.all_checks_ran is True
    assert res.refused is not None and GRACEFUL in res.refused
    assert "writable by a non-root user" in res.refused
    assert _writes(r) == [] and started == [] and res.host_hold is False


def test_graceful_cmd_that_cannot_be_checked_is_refused_and_not_all_checks_ran():
    """decision 0021: a check that could not run is never a pass."""
    paths = (GRACEFUL, "/srv/exampleapp/bin", "/srv/exampleapp", "/srv", "/")
    script = [
        *preflight(), *probe(), *preview(),
        (["stat", "-L", "-c", "%u %a %n", "--", *paths], None, ok("", rc=1)),
    ]  # fmt: skip
    res, r = _go_with_start(script, None, cfg=_graceful_cfg())
    assert res.outcome == "did_not_run" and res.all_checks_ran is False
    assert res.refused is not None and res.refused.startswith("cannot check ")
    assert _writes(r) == []


def test_graceful_interpreter_on_an_app_owned_script_is_refused_before_any_write():
    """Final review I4: `python3 <script>` where appowner can edit the script."""
    cfg = mk_cfg([mk_unit(kind="graceful", cmd=f"/usr/bin/python3 {GRACEFUL}")])
    script = [*preflight(), *probe(), *preview(), *root_ok("/usr/bin/python3"), *_stat_calls(1001, readlink=False)]  # fmt: skip
    res, r = _go_with_start(script, None, cfg=cfg)
    assert res.outcome == "did_not_run" and res.all_checks_ran is True
    assert res.refused is not None and GRACEFUL in res.refused and _writes(r) == []


def test_graceful_through_env_is_refused_before_any_write():
    cfg = mk_cfg([mk_unit(kind="graceful", cmd=f"/usr/bin/env {GRACEFUL}")])
    res, r = _go_with_start([*preflight(), *probe(), *preview()], None, cfg=cfg)
    assert res.outcome == "did_not_run" and res.all_checks_ran is True
    assert res.refused is not None and "/usr/bin/env" in res.refused and _writes(r) == []


def test_run_change_refuses_a_tree_of_another_kind_before_any_runner_call():
    """Plan 4 task 5: a lane only runs on a tree of its own kind; a mismatch is a caller
    error (ValueError) raised before the runner sees a single command."""
    config, host, tree = mk_cfg()
    npm_tree = dataclasses.replace(tree, kind="npm", manifest="package.json")
    r = FakeRunner([])
    with pytest.raises(ValueError, match="npm"):
        change_mod.run_change(
            PIP_LANE, r, config, host, npm_tree, mk_row(), good_fetcher(), NOW, Waivers(), TAG
        )
    assert r.calls == []


# ------------------------------------------------------------- npm (plan 4 task 9)


def _npm():
    from tests.lanes import test_npm_lane as npm_t

    return npm_t


def mk_npm_cfg(units=None):
    config, host, tree = mk_cfg(units)
    npm_tree = dataclasses.replace(tree, kind="npm", manifest="package.json")
    npm_host = dataclasses.replace(host, trees=(npm_tree,))
    return dataclasses.replace(config, hosts=(npm_host,)), npm_host, npm_tree


def npm_rollback(ci_rc=0, installed="1.2.0"):
    """The npm rollback after a lane that did not restore the manifests itself."""
    t = _npm()
    out = [(["id", "-u", "--", t.OWNER], None, ok("1001\n"))]
    for live, bak, data in ((t.MAN, t.MAN_BAK, t.PKG_OLD), (t.LOCK, t.LOCK_BAK, t.LOCK_OLD)):
        out += [
            (["cat", "--", bak], t.OWNER, ok(data)),
            (["tee", "--", live], t.OWNER, ok(data), data),
            (["cat", "--", live], t.OWNER, ok(data)),
        ]
    got = {"node_modules/examplepkg": installed}
    out += [
        (["getent", "passwd", "--", t.OWNER], None, ok(t.PASSWD)),
        (t.ci_argv(), t.OWNER, ok(rc=ci_rc)),
        (t.versions_argv(list(got)), t.OWNER, ok(json.dumps(got))),
    ]
    return out


def npm_change(tail):
    t = _npm()
    pre = [e for _, e in t.Script().preview_only().items]
    return [*preflight(), *probe(), *pre, *probe(), *(e for _, e in t.Script().items), *tail]


def go_npm(script):
    from autohotfix.lanes.npm import NPM_LANE

    config, host, tree = mk_npm_cfg()
    r = FakeRunner(script)
    c = Clock()
    res = change_mod.run_change(
        NPM_LANE, r, config, host, tree, _npm().mk_row(), _npm().good_fetcher(), _npm().NOW,
        Waivers(), TAG, sleep=c.sleep, clock=c.now, pkg_holds={}, bad_releases={},
    )  # fmt: skip
    r.assert_done()
    for st in _all_steps(res):
        assert "AssertionError" not in st.detail, st
    return res, r


def test_npm_change_with_a_restart_unit_passes():
    """Plan 4 task 9: an npm change end to end: preview, apply, precheck, restart, verify."""
    res, r = go_npm(npm_change(restart()))
    assert res.outcome == "passed" and res.all_checks_ran is True
    assert res.rollback == "not_needed" and res.host_hold is False
    assert len(_restarts(r)) == 1
    assert res.lane is not None and res.lane.install_sent is True


def test_npm_precheck_fails_after_install_rolls_back_and_reverifies():
    """0016, 0022: no restart on a failed precheck; npm rollback, then the unit verified on
    the old code; proven, so no hold."""
    res, r = go_npm(npm_change([*restart(precheck_rc=1), *npm_rollback(), *verify_only()]))
    assert res.outcome == "failed" and res.rollback == "ok" and res.host_hold is False
    assert res.all_checks_ran is True
    assert _restarts(r) == []
    names = [s.name for s in res.rollback_steps]
    assert "rollback_install" in names and "rollback_verify" in names
    cis = [c for c in r.calls if c.argv[:2] == ["npm", "ci"]]
    assert len(cis) == 2  # the apply, then the rollback


def test_npm_rollback_ci_fails_holds_the_host():
    """0026: npm ci on the old lock failed and the old version is not back: host held."""
    tail = [*restart(precheck_rc=1), *npm_rollback(ci_rc=1, installed="1.2.3"), *verify_only()]
    res, _ = go_npm(npm_change(tail))
    assert res.outcome == "failed" and res.rollback == "failed" and res.host_hold is True
    assert any(s.name == "rollback_install" and not s.ok for s in res.rollback_steps)


def _npm_pre_install(lane_items, tail):
    t = _npm()
    pre = [e for _, e in t.Script().preview_only().items]
    return [*preflight(), *probe(), *pre, *probe(), *(e for _, e in lane_items), *tail]


def test_npm_lock_write_fails_and_restore_unreachable_rolls_back_and_holds():
    """Final review I1, decision 0026: package.json was written, the lock tee and both lane
    restores failed (host dropped). The install was never sent, but the tree may hold a new
    package.json with the old lock: rollback needed, and unproven, so the host is held."""
    t = _npm()
    s = t._host_drops_after_write_man()
    down = UNREACH
    tail = [
        (["id", "-u", "--", t.OWNER], None, ok("1001\n")),
        (["cat", "--", t.MAN_BAK], t.OWNER, down),
        (["cat", "--", t.LOCK_BAK], t.OWNER, down),
        *verify_only(),
    ]
    res, r = go_npm(_npm_pre_install(s.items, tail))
    assert res.outcome == "failed" and res.lane.install_sent is False
    assert res.rollback != "not_needed" and res.rollback == "failed"
    assert res.host_hold is True and res.all_checks_ran is False
    assert not any(c.argv[:2] == ["npm", "ci"] for c in r.calls)


def test_npm_exception_after_first_tee_restores_in_the_rollback():
    """Final review I1: an exception escaped after the first tee (manifest_restored None):
    the rollback restores both manifests in place and verifies them; proven, no hold."""
    t = _npm()
    s = t.Script().stop_after("write_lock")
    s.set("write_lock", (["tee", "--", t.LOCK], t.OWNER, RuntimeError("boom"), t.LOCK_NEW))
    s.items.append(("marker_cleanup", dict(t.Script().items)["marker_cleanup"]))
    restore = []
    for live, bak, data in ((t.MAN, t.MAN_BAK, t.PKG_OLD), (t.LOCK, t.LOCK_BAK, t.LOCK_OLD)):
        restore += [
            (["cat", "--", bak], t.OWNER, ok(data)),
            (["tee", "--", live], t.OWNER, ok(data), data),
            (["cat", "--", live], t.OWNER, ok(data)),
        ]
    tail = [(["id", "-u", "--", t.OWNER], None, ok("1001\n")), *restore, *verify_only()]
    res, r = go_npm(_npm_pre_install(s.items, tail))
    assert res.outcome == "failed" and res.rollback == "ok" and res.host_hold is False
    assert [c.argv[2] for c in r.calls if c.argv[:2] == ["tee", "--"]][-2:] == [t.MAN, t.LOCK]


# ------------------------------------------------------- web servers (plan 4 task 10)

APACHECTL = "/usr/sbin/apachectl"
CT = [APACHECTL, "-t"]
RL = [APACHECTL, "-k", "graceful"]
WEB_URL = "http://www.example.test/healthz"
APP_BIN = "/srv/exampleapp/bin/web-reload"


def mk_web(configtest=f"{APACHECTL} -t", reload=f"{APACHECTL} -k graceful"):
    return Web("apache", configtest, reload, (Vhost("www.example.test", WEB_URL, TREE_PATH),))


def root_ok(path=APACHECTL):
    """check_root_cmd on a root-owned path: stat of the chain, then readlink -f."""
    parts = path.strip("/").split("/")
    chain = ["/" + "/".join(parts[:i]) for i in range(len(parts), 0, -1)] + ["/"]
    out = "".join(f"0 755 {p}\n" for p in chain)
    return [
        (["stat", "-L", "-c", "%u %a %n", "--", *chain], None, ok(out)),
        (["readlink", "-f", "--", path], None, ok(path + "\n")),
    ]


def app_owned(path=APP_BIN):
    chain = (path, "/srv/exampleapp/bin", "/srv/exampleapp", "/srv", "/")
    out = "".join(f"{1001 if i < 3 else 0} 755 {p}\n" for i, p in enumerate(chain))
    return [(["stat", "-L", "-c", "%u %a %n", "--", *chain], None, ok(out))]


def web_pre(ct=None):
    """Before any write on a no-unit tree with one apache: root check, then the configtest."""
    return [*preflight(), *preview(), *root_ok(), (CT, None, ct or ok(b"Syntax OK"))]


def web_reload(health="200"):
    out = [(CT, None, ok()), (RL, None, ok())]
    return out + ([curl(health, WEB_URL)] if health is not None else [])


def _web_calls(r):
    return [c.argv for c in r.calls if c.argv in (CT, RL)]


def test_web_tree_without_units_configtest_reload_health_passes():
    """decision 0017: configtest, then graceful reload, then the vhost's health; the web
    server serves the tree's code itself, so it is the pickup."""
    res, r = go([*web_pre(), *lane(), *web_reload()], cfg=mk_cfg([], web=[mk_web()]))
    assert res.outcome == "passed" and res.all_checks_ran is True
    web = [p for p in res.pickups if p.unit == "web:apache"]
    assert len(web) == 1 and web[0].ok and web[0].acted
    assert _web_calls(r) == [CT, CT, RL]


def test_web_configtest_broken_before_the_change_is_refused_nothing_written():
    """Review Focus 4, decisions 0017, 0024: Apache's config is already broken. Refused before
    any write; never blamed on the update; no rollback; on_write_start never fires."""
    started: list[int] = []
    bad = Result(1, b"", b"AH00526: Syntax error on line 3 of /etc/apache2/sites-enabled/x.conf")
    res, r = _go_with_start(web_pre(bad), lambda: started.append(1), cfg=mk_cfg([], web=[mk_web()]))
    assert res.outcome == "did_not_run" and res.all_checks_ran is True
    assert res.refused is not None
    assert res.refused.startswith("web:apache configtest fails before the change: ")
    assert "AH00526" in res.refused
    assert res.rollback == "not_needed" and res.host_hold is False and res.pickups == ()
    assert _writes(r) == [] and started == [] and RL not in [c.argv for c in r.calls]


@pytest.mark.parametrize(
    "outcome",
    [UNREACH, Result(124, b"", b"", timed_out=True), Result(0, b"", b"", overflow=True)],
    ids=["unreachable", "timeout", "overflow"],
)
def test_web_configtest_that_could_not_run_before_the_change_is_did_not_run(outcome):
    """Controller ruling 3, decision 0021: a pre-change configtest that could not run is
    did_not_run with all_checks_ran False, distinct from a configtest that fails."""
    res, r = _go_with_start(web_pre(outcome), None, cfg=mk_cfg([], web=[mk_web()]))
    assert res.outcome == "did_not_run" and res.all_checks_ran is False
    assert res.refused is not None
    assert res.refused.startswith("web:apache configtest could not run before the change: ")
    assert _writes(r) == []


def test_web_health_fails_after_reload_rolls_back_and_reloads_on_old_code():
    """decisions 0017, 0022: health failed after the reload: old version back, then
    configtest + reload on the old code + health; proven, so no hold."""
    bad = web_reload(health=None) + [curl("503", WEB_URL)] * HEALTH_TRIES
    res, r = go(
        [*web_pre(), *lane(), *bad, *rollback(), *web_reload()], cfg=mk_cfg([], web=[mk_web()])
    )
    assert res.outcome == "failed" and res.rollback == "ok" and res.host_hold is False
    assert res.all_checks_ran is True
    assert _web_calls(r) == [CT, CT, RL, CT, RL]
    reloads = [i for i, c in enumerate(r.calls) if c.argv == RL]
    inst = next(
        i for i, c in enumerate(r.calls) if c.argv == C.rollback_install("examplepkg==1.2.0")
    )
    assert reloads[0] < inst < reloads[1]
    names = [s.name for s in res.rollback_steps]
    assert "web:apache: configtest" in names and "web:apache: reload" in names


def test_web_unhealthy_on_the_old_code_holds_the_host():
    """decision 0026: an unproven web result on the rollback holds the host."""
    bad = web_reload(health=None) + [curl("503", WEB_URL)] * HEALTH_TRIES
    tail = [*rollback(), *web_reload(health=None), *[curl("503", WEB_URL)] * HEALTH_TRIES]
    res, _r = go([*web_pre(), *lane(), *bad, *tail], cfg=mk_cfg([], web=[mk_web()]))
    assert res.outcome == "failed" and res.rollback == "failed" and res.host_hold is True


def test_web_that_did_not_act_gets_the_health_check_only_on_rollback():
    """The lane failed after the install, before any pickup: the web server never reloaded,
    so the rollback only checks its vhost (no configtest, no reload)."""
    res, r = go(
        [*web_pre(), *lane(dep_fail_lane()), *rollback(manifest=False), curl("200", WEB_URL)],
        cfg=mk_cfg([], web=[mk_web()]),
    )
    assert res.outcome == "failed" and res.rollback == "ok"
    assert _web_calls(r) == [CT]  # the pre-change configtest only
    assert "web:apache: health" in [s.name for s in res.rollback_steps]


def test_web_tree_with_units_no_reload_health_only():
    """A tree with units: the units pick the change up; the web server is not reloaded, its
    vhost is checked (the pre-change configtest still gates the change)."""
    cfg = mk_cfg(web=[mk_web()])
    unit_restart = [*restart(), curl("200", WEB_URL)]  # health_for adds the vhost URL
    res, r = go(
        [*preflight(), *probe(), *preview(), *root_ok(), (CT, None, ok()), *probe(), *lane(),
         *unit_restart, curl("200", WEB_URL)],
        cfg=cfg,
    )  # fmt: skip
    assert res.outcome == "passed" and res.all_checks_ran is True
    assert [p.unit for p in res.pickups] == [UNIT, "web:apache"]
    assert res.pickups[1].acted is False
    assert _web_calls(r) == [CT]


def test_web_unit_ok_web_health_fails_rolls_back_unit_repickup_and_web_health_only():
    cfg = mk_cfg(web=[mk_web()])
    tail = [*rollback(), *probe(pid=200, mono=2000), *again(),
            curl("200", WEB_URL), curl("200", WEB_URL)]  # fmt: skip
    res, r = go(
        [*preflight(), *probe(), *preview(), *root_ok(), (CT, None, ok()), *probe(), *lane(),
         *restart(), curl("200", WEB_URL), *[curl("503", WEB_URL)] * HEALTH_TRIES, *tail],
        cfg=cfg,
    )  # fmt: skip
    assert res.outcome == "failed" and res.rollback == "ok" and res.host_hold is False
    assert _web_calls(r) == [CT] and len(_restarts(r)) == 2


def test_web_reload_cmd_owned_by_uid_1001_is_refused_before_any_write():
    """Task 3 wiring, decision 0012: the reload runs as root; an app-owned script is refused
    before any write and named."""
    web = mk_web(reload=f"{APP_BIN} graceful")
    started: list[int] = []
    script = [*preflight(), *preview(), *root_ok(), *app_owned()]
    res, r = _go_with_start(script, lambda: started.append(1), cfg=mk_cfg([], web=[web]))
    assert res.outcome == "did_not_run" and res.all_checks_ran is True
    assert res.refused is not None and APP_BIN in res.refused
    assert "writable by a non-root user" in res.refused
    assert _writes(r) == [] and started == [] and _web_calls(r) == []


def test_web_configtest_cmd_owned_by_uid_1001_is_refused_before_it_runs():
    """Controller ruling 4: the configtest command is checked too, before it ever runs."""
    web = mk_web(configtest=f"{APP_BIN} -t")
    res, r = _go_with_start(
        [*preflight(), *preview(), *app_owned()], None, cfg=mk_cfg([], web=[web])
    )
    assert res.outcome == "did_not_run" and res.all_checks_ran is True
    assert res.refused is not None and APP_BIN in res.refused
    assert [c.argv[0] for c in r.calls].count(APP_BIN) == 0


def test_web_cmd_that_cannot_be_checked_is_refused_not_all_ran():
    """decision 0021: the command check could not run: refused, all_checks_ran False."""
    chain = [APACHECTL, "/usr/sbin", "/usr", "/"]
    script = [
        *preflight(),
        *preview(),
        (["stat", "-L", "-c", "%u %a %n", "--", *chain], None, UNREACH),
    ]
    res, r = _go_with_start(script, None, cfg=mk_cfg([], web=[mk_web()]))
    assert res.outcome == "did_not_run" and res.all_checks_ran is False
    assert res.refused is not None and res.refused.startswith("cannot check ")
    assert _writes(r) == []


def test_web_unsplittable_command_is_refused_before_any_write():
    """decision 0043: an operator command that does not split never reaches a shell."""
    web = mk_web(reload="apachectl -k 'graceful")
    res, r = _go_with_start([*preflight(), *preview()], None, cfg=mk_cfg([], web=[web]))
    assert res.outcome == "did_not_run" and res.all_checks_ran is True
    assert res.refused is not None and res.refused.startswith("web:apache: reload")
    assert _writes(r) == []


# ---- final review I1: the deploy window is re-checked at the change (decision 0029)


def test_restart_when_disruption_is_not_allowed_is_refused_before_any_write():
    """Final review I1: a unit that came back active since the plan would be restarted;
    with may_disrupt=False the change refuses before any write (self-closing did_not_run)."""
    started: list[int] = []
    config, host, tree = mk_cfg()
    r = FakeRunner([*preflight(), *probe(), *preview()])
    c = Clock()
    res = run_pip_change(
        r, config, host, tree, mk_row(), good_fetcher(), NOW, Waivers(), TAG,
        sleep=c.sleep, clock=c.now, pkg_holds={}, bad_releases={}, on_write_start=lambda: started.append(1),
        may_disrupt=False,
    )  # fmt: skip
    r.assert_done()
    assert res.outcome == "did_not_run" and res.all_checks_ran is True
    assert res.refused == f"would restart {UNIT} outside the deploy window (decision 0029)"
    assert res.host_hold is False and res.rollback == "not_needed"
    assert started == [] and _writes(r) == []


def test_generic_run_change_honours_may_disrupt():
    config, host, tree = mk_cfg()
    r = FakeRunner([*preflight(), *probe(), *preview()])
    c = Clock()
    res = change_mod.run_change(
        PIP_LANE, r, config, host, tree, mk_row(), good_fetcher(), NOW, Waivers(), TAG,
        sleep=c.sleep, clock=c.now, pkg_holds={}, bad_releases={}, may_disrupt=False,
    )  # fmt: skip
    r.assert_done()
    assert res.outcome == "did_not_run" and "outside the deploy window" in (res.refused or "")


def test_no_restart_planned_still_runs_when_disruption_is_not_allowed():
    """An inactive restart unit gets no pickup, so the change is not disruptive."""
    config, host, tree = mk_cfg()
    script = [
        *preflight(),
        *probe(active="inactive", pid=0),
        *preview(),
        *probe(active="inactive", pid=0),
        *lane(),
    ]
    r = FakeRunner(script)
    c = Clock()
    res = run_pip_change(
        r, config, host, tree, mk_row(), good_fetcher(), NOW, Waivers(), TAG,
        sleep=c.sleep, clock=c.now, pkg_holds={}, bad_releases={}, may_disrupt=False,
    )  # fmt: skip
    r.assert_done()
    assert res.outcome == "passed" and _restarts(r) == []


# ---- decision 0081 r4 (review r1): package holds before any write


def _held(names, host="app1", tree=TREE_PATH):
    from datetime import timedelta

    from autohotfix.state.pkg_holds import PkgHold

    until = NOW + timedelta(days=1)
    return {(host, tree, n): PkgHold(host, tree, n, until, "op", "breaks the app", 1)
            for n in names}  # fmt: skip


def test_prewrite_refuses_a_change_set_with_a_held_package():
    """review r1 #1: the pre-write re-preview's change set is checked against the package
    holds; a held name in it refuses the change before any write, naming the package."""
    config, host, tree = mk_cfg()
    r = FakeRunner([*preflight(), *probe(), *preview()])
    started: list[int] = []
    c = Clock()
    res = change_mod.run_change(
        PIP_LANE, r, config, host, tree, mk_row(), good_fetcher(), NOW, Waivers(), TAG,
        sleep=c.sleep, clock=c.now, pkg_holds=_held(["examplepkg"]), bad_releases={},
        on_write_start=lambda: started.append(1),
    )  # fmt: skip
    r.assert_done()
    assert res.outcome == "did_not_run" and started == [] and _writes(r) == []
    assert res.refused is not None
    assert res.refused.startswith("would pull in held package examplepkg (package hold by op")


def test_change_without_package_holds_read_runs_nothing():
    """review r1 #2: run_change handed no package holds (None: not read) refuses before the
    runner sees a single command."""
    config, host, tree = mk_cfg()
    r = FakeRunner([])
    res = change_mod.run_change(
        PIP_LANE, r, config, host, tree, mk_row(), good_fetcher(), NOW, Waivers(), TAG
    )
    assert res.outcome == "did_not_run" and "package holds not read" in (res.refused or "")
    assert r.calls == []
