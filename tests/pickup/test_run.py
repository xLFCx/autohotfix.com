# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Pickup planning and running (decisions 0016, 0018, 0019). FakeRunner-scripted; nothing
sleeps for real."""

from __future__ import annotations

from dataclasses import replace

import pytest

from autohotfix.config.model import Health, Pickup, Unit
from autohotfix.pickup.probe import UnitState
from autohotfix.pickup.run import PickupPlan, PickupRefused, plan_pickup, run_pickup
from autohotfix.target.runner import FakeRunner, Result, TargetUnreachable

UNIT = "exampleapp.service"
OWNER = "appowner"
CG = "/system.slice/exampleapp.service"
SHOW = [
    "systemctl",
    "show",
    "--no-pager",
    "-p",
    "LoadState,ActiveState,MainPID,ExecMainStartTimestampMonotonic,ControlGroup,ExecStart",
    "--",
    UNIT,
]
PROCS = [
    "find",
    "--",
    f"/sys/fs/cgroup{CG}",
    "-name",
    "cgroup.procs",
    "-exec",
    "cat",
    "--",
    "{}",
    "+",
]
SS = ["ss", "-Hltnp"]
H = Health("http://127.0.0.1:8080/healthz", 200)
PRECHECK = "/srv/exampleapp/venv/bin/python -c 'import app'"
PRECHECK_ARGV = ["/srv/exampleapp/venv/bin/python", "-c", "import app"]
RESTART = ["systemctl", "restart", "--", UNIT]
RELOAD = ["systemctl", "reload", "--", UNIT]
KILL = ["systemctl", "kill", "--kill-whom=main", "--signal=SIGTERM", "--", UNIT]
START = ["systemctl", "start", "--", UNIT]


def ok(text: str = "") -> Result:
    return Result(0, text.encode(), b"")


def curl(url=H.url):
    return ["curl", "-sS", "-g", "-o", "/dev/null", "-w", "%{http_code}"] + [
        "--max-time",
        "5",
        "--",
        url,
    ]


class Clock:
    def __init__(self):
        self.t = 0.0
        self.sleeps: list[float] = []

    def now(self):
        return self.t

    def sleep(self, s):
        self.sleeps.append(s)
        self.t += s


def show_text(active="active", pid=134, mono=1000):
    cg = CG if active == "active" else ""
    es = (
        "{ path=/usr/bin/exampleapp ; argv[]=/usr/bin/exampleapp --port 8080 ; "
        "ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; "
        "status=0/0 }"
    )
    return (
        f"LoadState=loaded\nActiveState={active}\nMainPID={pid}\n"
        f"ExecMainStartTimestampMonotonic={mono}\nControlGroup={cg}\nExecStart={es}\n"
    )


def ss_line(port, pid):
    return f'LISTEN 0 4096 0.0.0.0:{port} 0.0.0.0:* users:(("exampleapp",pid={pid},fd=3))\n'


def probe_calls(active="active", pid=134, mono=1000, ports=(8080,), unknown=False):
    """FakeRunner entries for one probe_unit call."""
    calls = [(SHOW, None, ok(show_text(active, pid, mono)))]
    if active == "active":
        ss = "".join(ss_line(p, pid) for p in ports)
        if unknown:
            ss += "LISTEN 0 100 127.0.0.1:25 0.0.0.0:* \n"
        calls += [(PROCS, None, ok(f"{pid}\n")), (SS, None, ok(ss))]
        if unknown:
            calls.append((["id", "-u"], None, ok("1000\n")))
    return calls


BEFORE = UnitState("loaded", "active", 134, 1000, ("/usr/bin/exampleapp",), frozenset({8080}))


def unit(kind="restart", cmd=None, secs=None, precheck=PRECHECK, health=(H,)):
    return Unit(UNIT, Pickup(kind, cmd, secs), precheck, health)


def state(*argv):
    return UnitState("loaded", "active", 134, 1000, tuple(argv), frozenset({8080}))


def go(script, plan, before=BEFORE, health=(H,), **kw):
    c = Clock()
    r = FakeRunner(script)
    res = run_pickup(r, plan, OWNER, before, health, sleep=c.sleep, clock=c.now, **kw)
    # run_pickup never raises, so a FakeRunner script mismatch would hide as "not ok".
    assert not any("AssertionError" in s.detail for s in res.steps), res.steps
    return res, r, c


# --- plan_pickup ---------------------------------------------------------

GRACEFUL = unit("graceful", cmd="systemctl kill --signal=SIGHUP -- exampleapp.service")


def test_gunicorn_changed_upgrades_graceful_to_restart():
    st = state("/srv/exampleapp/venv/bin/gunicorn", "app:app")
    p = plan_pickup(GRACEFUL, st, frozenset({"gunicorn"}))
    assert p.action == "restart" and p.cmd is None
    assert p.precheck == tuple(PRECHECK_ARGV)
    assert p.reason == (
        "server package gunicorn changed: a graceful reload would keep the old server "
        "(decision 0018)"
    )


@pytest.mark.parametrize("py", ["python", "python3", "python3.12"])
def test_python_dash_m_uses_the_module_top_level_name(py):
    st = state(f"/srv/exampleapp/venv/bin/{py}", "-m", "uvicorn.main", "app:app")
    p = plan_pickup(GRACEFUL, st, frozenset({"uvicorn"}))
    assert p.action == "restart" and "server package uvicorn changed" in p.reason


def test_unrelated_change_keeps_graceful_with_split_cmd():
    st = state("/srv/exampleapp/venv/bin/gunicorn", "app:app")
    p = plan_pickup(GRACEFUL, st, frozenset({"requests"}))
    assert p.action == "graceful"
    assert p.cmd == ("systemctl", "kill", "--signal=SIGHUP", "--", "exampleapp.service")


def test_python_without_dash_m_does_not_match_python_package():
    st = state("/usr/bin/python3", "/srv/exampleapp/run.py")
    assert plan_pickup(GRACEFUL, st, frozenset({"python3"})).action == "graceful"


def test_server_name_is_normalized_before_comparing():
    st = state("/srv/exampleapp/venv/bin/Server_Pkg", "app")
    assert plan_pickup(GRACEFUL, st, frozenset({"server-pkg"})).action == "restart"


def test_reload_is_also_upgraded_when_the_server_changed():
    st = state("/srv/exampleapp/venv/bin/gunicorn", "app:app")
    p = plan_pickup(unit("reload"), st, frozenset({"gunicorn"}))
    assert p.action == "restart" and "server package gunicorn changed" in p.reason
    assert plan_pickup(unit("reload"), st, frozenset()).action == "reload"


def test_server_upgrade_without_precheck_is_refused():
    st = state("/srv/exampleapp/venv/bin/gunicorn", "app:app")
    u = unit("graceful", cmd="kill -HUP 1", precheck=None)
    with pytest.raises(PickupRefused):
        plan_pickup(u, st, frozenset({"gunicorn"}))


@pytest.mark.parametrize("kind,secs", [("restart", None), ("drain", 20)])
def test_restart_or_drain_without_precheck_is_refused(kind, secs):
    with pytest.raises(PickupRefused) as e:
        plan_pickup(unit(kind, secs=secs, precheck=None), BEFORE, frozenset())
    assert e.value.unit == UNIT
    assert e.value.reason == f"{UNIT} has no precheck (decision 0016)"


@pytest.mark.parametrize(
    "u",
    [
        unit("graceful", cmd="kill 'unterminated"),
        unit("restart", precheck="python -c 'unterminated"),
        unit("graceful", cmd="   "),
        unit("restart", precheck="  "),
    ],
)
def test_unsplittable_or_empty_cmd_or_precheck_is_refused(u):
    with pytest.raises(PickupRefused):
        plan_pickup(u, BEFORE, frozenset())


def _st(active):
    return UnitState("loaded", active, 134, 1000, ("/usr/bin/exampleapp",), frozenset({8080}))


@pytest.mark.parametrize(
    "active", ["activating", "reloading", "deactivating", "maintenance", "refreshing", "weird"]
)
def test_transitional_unit_is_refused_naming_the_state(active):
    """decisions 0019, 0021: a unit that is settling is neither picked up nor skipped."""
    with pytest.raises(PickupRefused) as e:
        plan_pickup(unit("restart"), _st(active), frozenset())
    assert e.value.reason == f"{UNIT} is {active}: refused until it settles"


@pytest.mark.parametrize("active", ["inactive", "failed"])
def test_inactive_or_failed_unit_is_none(active):
    """decision 0019: a unit that is not running has nothing to pick up."""
    p = plan_pickup(unit("restart"), _st(active), frozenset())
    assert p.action == "none" and p.reason == "unit not running: nothing to pick up"


def test_never_wins_over_a_transitional_state():
    """decision 0018: `never` is decided first."""
    p = plan_pickup(unit("never"), _st("reloading"), frozenset())
    assert p.action == "none"


def test_never_is_none_without_precheck():
    p = plan_pickup(unit("never"), BEFORE, frozenset({"gunicorn"}))
    assert p.action == "none" and p.precheck is None and p.cmd is None


def test_drain_carries_secs():
    p = plan_pickup(unit("drain", secs=20), BEFORE, frozenset())
    assert p.action == "drain" and p.secs == 20


# --- run_pickup ----------------------------------------------------------

RPLAN = PickupPlan(UNIT, "restart", None, None, tuple(PRECHECK_ARGV), "restart")


def test_quoted_precheck_reaches_runner_as_three_argv_elements_as_owner():
    script = [
        (PRECHECK_ARGV, OWNER, ok()),
        (RESTART, None, ok()),
        *probe_calls(pid=200, mono=2000),
        *probe_calls(pid=200, mono=2000),  # settle re-probe
        (curl(), None, ok("200")),
    ]
    res, r, _ = go(script, plan_pickup(unit("restart"), BEFORE, frozenset()))
    r.assert_done()
    assert res.ok and res.all_checks_ran and res.acted
    assert len(r.calls[0].argv) == 3 and r.calls[0].as_user == OWNER
    assert r.calls[0].timeout == 120 and r.calls[1].timeout == 60


def test_failed_precheck_never_restarts():
    res, r, _ = go([(PRECHECK_ARGV, OWNER, Result(1, b"", b"ImportError"))], RPLAN)
    r.assert_done()
    assert not res.ok and not res.acted and res.all_checks_ran
    assert all(c.argv != RESTART for c in r.calls)


@pytest.mark.parametrize(
    "outcome", [TargetUnreachable("h", "x"), Result(-1, b"", b"timeout", True), RuntimeError("x")]
)
def test_precheck_that_cannot_run_is_not_acted_and_not_all_ran(outcome):
    res, r, _ = go([(PRECHECK_ARGV, OWNER, outcome)], RPLAN)
    r.assert_done()
    assert not res.ok and not res.acted and not res.all_checks_ran


def test_restart_passes_only_with_new_pid_and_later_start():
    script = [
        (PRECHECK_ARGV, OWNER, ok()),
        (RESTART, None, ok()),
        *probe_calls(pid=200, mono=2000),
        *probe_calls(pid=200, mono=2000),  # settle re-probe
        (curl(), None, ok("200")),
    ]
    res, r, _ = go(script, RPLAN)
    r.assert_done()
    assert res.ok and res.all_checks_ran and res.acted


def test_same_pid_after_restart_is_not_ok_after_30s():
    script = [(PRECHECK_ARGV, OWNER, ok()), (RESTART, None, ok())]
    script += probe_calls(pid=134, mono=1000) * 31
    script += [(curl(), None, ok("200"))]
    res, r, c = go(script, RPLAN)
    r.assert_done()
    assert not res.ok and res.all_checks_ran and res.acted
    assert c.t <= 30
    assert any("new process" in s.detail for s in res.steps if not s.ok)


def test_new_pid_but_same_start_time_is_not_a_new_process():
    script = [(PRECHECK_ARGV, OWNER, ok()), (RESTART, None, ok())]
    script += probe_calls(pid=200, mono=1000) * 31
    script += [(curl(), None, ok("200"))]
    res, r, _ = go(script, RPLAN)
    r.assert_done()
    assert not res.ok


def test_port_missing_after_30s_is_not_ok_and_named():
    script = [(PRECHECK_ARGV, OWNER, ok()), (RESTART, None, ok())]
    script += probe_calls(pid=200, mono=2000, ports=()) * 31
    script += [(curl(), None, ok("200"))]
    res, r, c = go(script, RPLAN)
    r.assert_done()
    assert not res.ok and res.all_checks_ran and c.sleeps.count(1.0) >= 30
    assert any("8080" in s.detail for s in res.steps if not s.ok)


def test_health_refused_twice_then_200_passes():
    refused = Result(7, b"000", b"curl: (7) Failed to connect")
    script = [
        (PRECHECK_ARGV, OWNER, ok()),
        (RESTART, None, ok()),
        *probe_calls(pid=200, mono=2000),
        *probe_calls(pid=200, mono=2000),  # settle re-probe
        (curl(), None, refused),
        (curl(), None, refused),
        (curl(), None, ok("200")),
    ]
    res, r, _ = go(script, RPLAN)
    r.assert_done()
    assert res.ok and res.all_checks_ran


def test_unit_comes_up_on_third_poll():
    script = [
        (PRECHECK_ARGV, OWNER, ok()),
        (RESTART, None, ok()),
        *probe_calls(active="activating", pid=0, mono=0),
        *probe_calls(pid=200, mono=2000, ports=()),
        *probe_calls(pid=200, mono=2000),
        *probe_calls(pid=200, mono=2000),  # settle re-probe
        (curl(), None, ok("200")),
    ]
    res, r, c = go(script, RPLAN)
    r.assert_done()
    assert res.ok and c.sleeps == [1.0, 1.0, 5.0]  # two polls, then the settle


def test_drain_where_systemd_restarts_the_unit_itself():
    plan = PickupPlan(UNIT, "drain", None, 20, tuple(PRECHECK_ARGV), "drain")
    script = [
        (PRECHECK_ARGV, OWNER, ok()),
        (KILL, None, ok()),
        *probe_calls(pid=134, mono=1000),  # still the old process
        *probe_calls(pid=300, mono=3000),  # Restart=always brought it back
        (START, None, ok()),  # no-op, rc 0
        *probe_calls(pid=300, mono=3000),
        *probe_calls(pid=300, mono=3000),  # settle re-probe
        (curl(), None, ok("200")),
    ]
    res, r, _ = go(script, plan)
    r.assert_done()
    assert res.ok and res.all_checks_ran and res.acted


def test_drain_stops_waiting_when_unit_goes_inactive_then_starts():
    plan = PickupPlan(UNIT, "drain", None, 20, tuple(PRECHECK_ARGV), "drain")
    script = [
        (PRECHECK_ARGV, OWNER, ok()),
        (KILL, None, ok()),
        *probe_calls(active="inactive", pid=0, mono=0),
        (START, None, ok()),
        *probe_calls(pid=301, mono=3001),
        *probe_calls(pid=301, mono=3001),  # settle re-probe
        (curl(), None, ok("200")),
    ]
    res, r, _ = go(script, plan)
    r.assert_done()
    assert res.ok


def test_graceful_runs_cmd_as_ssh_user_and_needs_no_new_pid():
    plan = PickupPlan(UNIT, "graceful", ("kill", "-HUP", "134"), None, None, "graceful")
    script = [(["kill", "-HUP", "134"], None, ok()), *probe_calls() * 2, (curl(), None, ok("200"))]
    res, r, _ = go(script, plan)
    r.assert_done()
    assert res.ok and r.calls[0].as_user is None and r.calls[0].timeout == 120


def test_reload_calls_systemctl_reload():
    plan = PickupPlan(UNIT, "reload", None, None, None, "reload")
    script = [(RELOAD, None, ok()), *probe_calls() * 2, (curl(), None, ok("200"))]
    res, r, _ = go(script, plan)
    r.assert_done()
    assert res.ok


def test_none_takes_no_action_but_checks_active_and_health():
    plan = PickupPlan(UNIT, "none", None, None, None, "never")
    script = [*probe_calls(), (curl(), None, ok("200"))]
    res, r, _ = go(script, plan)
    r.assert_done()
    assert res.ok and not res.acted and res.all_checks_ran


def test_none_on_an_inactive_unit_checks_nothing():
    plan = PickupPlan(UNIT, "none", None, None, None, "never")
    before = UnitState("loaded", "inactive", 0, 0, (), frozenset())
    res, r, _ = go([], plan, before=before)
    r.assert_done()
    assert res.ok and not res.acted and res.all_checks_ran


@pytest.mark.parametrize(
    "outcome", [TargetUnreachable("h", "x"), Result(-1, b"", b"timeout", True), RuntimeError("x")]
)
def test_action_that_cannot_complete_is_acted_not_all_ran(outcome):
    res, r, _ = go([(PRECHECK_ARGV, OWNER, ok()), (RESTART, None, outcome)], RPLAN)
    r.assert_done()
    assert not res.ok and res.acted and not res.all_checks_ran


def test_dropped_connections_after_the_restart_do_not_fail_a_good_update():
    """decision 0021 (2026-12-22): the reads of the verify are sent again; the restart, a
    write, is sent once whatever happens (see the test above for a restart that drops)."""
    down = TargetUnreachable("h", "x")
    script = [
        (PRECHECK_ARGV, OWNER, ok()),
        (RESTART, None, ok()),
        (SHOW, None, down),
        *probe_calls(pid=200, mono=2000),
        (SHOW, None, down),
        *probe_calls(pid=200, mono=2000),  # settle re-probe
        (curl(), None, down),
        (curl(), None, ok("200")),
    ]
    res, r, _ = go(script, RPLAN)
    r.assert_done()
    assert res.ok and res.all_checks_ran
    assert [c.argv for c in r.calls].count(RESTART) == 1


def test_action_rc_nonzero_is_not_ok():
    res, r, _ = go(
        [(PRECHECK_ARGV, OWNER, ok()), (RESTART, None, Result(1, b"", b"failed"))], RPLAN
    )
    r.assert_done()
    assert not res.ok and res.acted


def test_probe_failure_during_verify_is_not_all_ran():
    script = [
        (PRECHECK_ARGV, OWNER, ok()),
        (RESTART, None, ok()),
        *[(SHOW, None, TargetUnreachable("h", "x"))] * 2,
    ]
    res, r, _ = go(script, RPLAN)
    r.assert_done()
    assert not res.ok and res.acted and not res.all_checks_ran


def test_ports_unknown_after_is_not_all_ran():
    script = [
        (PRECHECK_ARGV, OWNER, ok()),
        (RESTART, None, ok()),
        *probe_calls(pid=200, mono=2000, unknown=True),
    ]
    res, r, _ = go(script, RPLAN)
    r.assert_done()
    assert not res.ok and not res.all_checks_ran


def test_ports_unknown_before_is_not_all_ran():
    before = UnitState("loaded", "active", 134, 1000, (), frozenset({8080}), False)
    script = [
        (PRECHECK_ARGV, OWNER, ok()),
        (RESTART, None, ok()),
        *probe_calls(pid=200, mono=2000),
        *probe_calls(pid=200, mono=2000),  # settle re-probe
        (curl(), None, ok("200")),
    ]
    res, r, _ = go(script, RPLAN, before=before)
    r.assert_done()
    assert not res.ok and not res.all_checks_ran


def test_health_unreachable_is_not_all_ran():
    script = [
        (PRECHECK_ARGV, OWNER, ok()),
        (RESTART, None, ok()),
        *probe_calls(pid=200, mono=2000),
        *probe_calls(pid=200, mono=2000),  # settle re-probe
        *[(curl(), None, TargetUnreachable("h", "x"))] * 31,
    ]
    res, r, _ = go(script, RPLAN)
    r.assert_done()
    assert not res.ok and not res.all_checks_ran


def test_drain_old_process_outlives_secs_then_verify_names_it():
    plan = PickupPlan(UNIT, "drain", None, 3, tuple(PRECHECK_ARGV), "drain")
    script = [(PRECHECK_ARGV, OWNER, ok()), (KILL, None, ok())]
    script += probe_calls(pid=134, mono=1000) * 4  # t=0,1,2,3
    script += [(START, None, ok())]
    script += probe_calls(pid=134, mono=1000) * 31
    script += [(curl(), None, ok("200"))]
    res, r, _ = go(script, plan)
    r.assert_done()
    assert not res.ok and res.all_checks_ran and res.acted
    assert any("still running" in s.detail for s in res.steps)
    assert any("new process" in s.detail for s in res.steps if not s.ok)


def test_drain_start_rc_nonzero_skips_verify():
    plan = PickupPlan(UNIT, "drain", None, 20, tuple(PRECHECK_ARGV), "drain")
    script = [
        (PRECHECK_ARGV, OWNER, ok()),
        (KILL, None, ok()),
        *probe_calls(active="inactive", pid=0, mono=0),
        (START, None, Result(1, b"", b"Job failed")),
    ]
    res, r, _ = go(script, plan)
    r.assert_done()
    assert not res.ok and res.acted and not res.all_checks_ran


# --- fix round 1 ---------------------------------------------------------

DPLAN = PickupPlan(UNIT, "drain", None, 3, tuple(PRECHECK_ARGV), "drain")


def test_drain_probe_failure_mid_wait_still_starts_the_unit():
    script = [
        (PRECHECK_ARGV, OWNER, ok()),
        (KILL, None, ok()),
        (SHOW, None, TargetUnreachable("h", "x")),  # cgroup vanished / probe failed
        *probe_calls(active="inactive", pid=0, mono=0),
        (START, None, ok()),
        *probe_calls(pid=301, mono=3001),
        *probe_calls(pid=301, mono=3001),  # settle re-probe
        (curl(), None, ok("200")),
    ]
    res, r, _ = go(script, DPLAN)
    r.assert_done()
    assert START in [c.argv for c in r.calls]
    assert any(s.name == "drain kill" and s.ok for s in res.steps)
    assert res.ok and res.acted


def test_drain_probe_failing_all_wait_still_starts_then_verifies():
    script = [(PRECHECK_ARGV, OWNER, ok()), (KILL, None, ok())]
    script += [(SHOW, None, TargetUnreachable("h", "x"))] * 2 * 4  # each read sent twice
    script += [(START, None, ok()), *[(SHOW, None, TargetUnreachable("h", "x"))] * 2]
    res, r, _ = go(script, DPLAN)
    r.assert_done()
    assert START in [c.argv for c in r.calls]
    assert any(s.name == "drain kill" and s.ok for s in res.steps)
    assert not res.ok and res.acted and not res.all_checks_ran


def test_drain_kill_rc_nonzero_sends_no_start():
    script = [(PRECHECK_ARGV, OWNER, ok()), (KILL, None, Result(1, b"", b"no such unit"))]
    res, r, _ = go(script, DPLAN)
    r.assert_done()
    assert START not in [c.argv for c in r.calls]
    assert not res.ok and res.acted


@pytest.mark.parametrize("action,secs", [("restart", None), ("drain", 5)])
def test_hand_built_restart_or_drain_without_precheck_is_refused_without_a_call(action, secs):
    plan = PickupPlan(UNIT, action, None, secs, None, "hand built")
    res, r, _ = go([], plan)
    assert r.calls == []
    assert not res.ok and not res.acted and not res.all_checks_ran
    assert "0016" in res.steps[-1].detail


def test_unit_that_dies_after_settle_is_not_ok():
    script = [
        (PRECHECK_ARGV, OWNER, ok()),
        (RESTART, None, ok()),
        *probe_calls(pid=200, mono=2000),
        *probe_calls(active="failed", pid=0, mono=0),
        (curl(), None, ok("200")),
    ]
    res, r, c = go(script, RPLAN)
    r.assert_done()
    assert not res.ok and res.all_checks_ran
    assert any("did not stay up" in s.detail for s in res.steps if not s.ok)
    assert 5.0 in c.sleeps


def test_unit_restarted_by_systemd_during_settle_is_not_ok():
    script = [
        (PRECHECK_ARGV, OWNER, ok()),
        (RESTART, None, ok()),
        *probe_calls(pid=200, mono=2000),
        *probe_calls(pid=250, mono=2600),  # crashed and Restart=always brought it back
        (curl(), None, ok("200")),
    ]
    res, r, _ = go(script, RPLAN)
    r.assert_done()
    assert not res.ok and any("did not stay up" in s.detail for s in res.steps)


def test_stable_unit_passes_settle():
    script = [
        (PRECHECK_ARGV, OWNER, ok()),
        (RESTART, None, ok()),
        *probe_calls(pid=200, mono=2000),
        *probe_calls(pid=200, mono=2000),
        (curl(), None, ok("200")),
    ]
    res, r, c = go(script, RPLAN)
    r.assert_done()
    assert res.ok and c.sleeps == [5.0]


def test_failed_state_after_restart_is_not_ok_immediately():
    script = [
        (PRECHECK_ARGV, OWNER, ok()),
        (RESTART, None, ok()),
        *probe_calls(active="failed", pid=0, mono=0),
    ]
    res, r, c = go(script, RPLAN, health=())
    r.assert_done()
    assert not res.ok and res.all_checks_ran and c.sleeps == []
    assert any("failed" in s.detail for s in res.steps if not s.ok)


@pytest.mark.parametrize(
    "argv,server",
    [
        (("/usr/bin/python3", "/app/run.py", "-m", "foo"), "run"),
        (("/usr/bin/python", "/srv/exampleapp/venv/bin/gunicorn", "app:app"), "gunicorn"),
        (("/usr/bin/env", "FOO=1", "gunicorn", "app:app"), "gunicorn"),
        (("env", "A=1", "B=2", "/srv/exampleapp/venv/bin/gunicorn"), "gunicorn"),
        (("/usr/bin/python3.13t", "-m", "uvicorn", "app:app"), "uvicorn"),
        (("/usr/bin/python3", "-u", "-m", "uvicorn.main"), "uvicorn"),
    ],
)
def test_server_package_rule_shapes(argv, server):
    p = plan_pickup(GRACEFUL, state(*argv), frozenset({server}))
    assert p.action == "restart" and f"server package {server} changed" in p.reason


def test_python_script_args_after_the_script_are_not_options():
    st = state("/usr/bin/python3", "/app/run.py", "-m", "foo")
    assert plan_pickup(GRACEFUL, st, frozenset({"foo"})).action == "graceful"


def test_drain_kill_timed_out_still_attempts_start_and_records_kill_once():
    script = [
        (PRECHECK_ARGV, OWNER, ok()),
        (KILL, None, Result(-1, b"", b"timeout", True)),
        (START, None, ok()),
    ]
    res, r, _ = go(script, DPLAN)
    r.assert_done()
    assert not res.ok and res.acted and not res.all_checks_ran
    assert [s.name for s in res.steps] == ["precheck", "drain kill", "start"]


@pytest.mark.parametrize(
    "u",
    [
        unit("reload"),
        unit("restart"),
        unit("restart", precheck=None),  # no precheck needed: nothing will be restarted
        unit("drain", secs=10),
        GRACEFUL,
    ],
    ids=["reload", "restart", "restart-no-precheck", "drain", "graceful"],
)
@pytest.mark.parametrize("active", ["inactive", "failed"])
def test_unit_not_running_before_is_planned_none(u, active):
    """Final review I4: a unit that was not active before the change is not picked up (a
    reload would fail, a restart would start a deliberately stopped unit)."""
    st = UnitState("loaded", active, 0, 0, ("/usr/bin/exampleapp",), frozenset())
    p = plan_pickup(u, st, frozenset({"exampleapp"}))
    assert p.action == "none" and p.cmd is None and p.precheck is None
    assert p.reason == "unit not running: nothing to pick up"


def test_ports_unknown_at_settle_is_not_all_ran():
    """Final review M3: the settle re-probe cannot tell the listener owners: a check that
    could not run, never a pass (decision 0021)."""
    script = [
        (PRECHECK_ARGV, OWNER, ok()),
        (RESTART, None, ok()),
        *probe_calls(pid=200, mono=2000),
        *probe_calls(pid=200, mono=2000, unknown=True),  # settle re-probe
    ]
    res, r, c = go(script, RPLAN)
    r.assert_done()
    assert not res.ok and res.acted and not res.all_checks_ran
    assert res.steps[-1].name == "ports" and not res.steps[-1].ok
    assert res.steps[-1].detail == "could not run: listener owners unknown"
    assert c.sleeps == [5.0]


@pytest.mark.parametrize(
    "argv",
    [
        ("/usr/bin/env", "-i", "gunicorn", "app:app"),
        ("/usr/bin/env", "--ignore-environment", "A=1", "gunicorn"),
        ("env", "-u", "HOME", "gunicorn", "app:app"),
        ("env", "-uHOME", "gunicorn"),
        ("env", "--unset=HOME", "B=2", "gunicorn"),
        ("env", "--unset", "HOME", "gunicorn"),
        ("env", "-C", "/srv/exampleapp", "gunicorn", "app:app"),
        ("env", "-C/srv/exampleapp", "gunicorn"),
        ("env", "--chdir=/srv/exampleapp", "gunicorn"),
        ("env", "--chdir", "/srv/exampleapp", "gunicorn"),
        ("env", "-i", "-u", "X", "-C", "/srv", "--", "A=1", "gunicorn"),
        ("env", "-", "A=1", "gunicorn"),
        ("env", "-i", "A=1", "/usr/bin/python3", "-m", "gunicorn"),
    ],
)
def test_server_package_skips_env_options(argv):
    """Final review M5: env's own options are skipped to find the server program."""
    p = plan_pickup(GRACEFUL, state(*argv), frozenset({"gunicorn"}))
    assert p.action == "restart" and "server package gunicorn changed" in p.reason


@pytest.mark.parametrize(
    "argv",
    [
        ("env", "-S", "gunicorn app:app"),
        ("env", "--split-string=gunicorn app:app"),
        ("env", "--split-string", "gunicorn app:app"),
        ("env", "-Sgunicorn app:app"),
        ("env", "-i", "-S", "gunicorn app:app"),
        ("env", "-u"),
        ("env", "-C"),
        ("env", "--frobnicate", "gunicorn"),
        ("env", "A=1", "-u", "X", "gunicorn"),
    ],
)
def test_server_package_unknown_for_split_string_or_odd_env(argv):
    """Final review M5: `env -S` re-splits its argument (unsupported), a missing option
    value or an unknown env option: the server cannot be told (None)."""
    from autohotfix.pickup.run import _server_package

    assert _server_package(argv) is None


def _restart_script(ports, unknown=False, n=2):
    return [
        (PRECHECK_ARGV, OWNER, ok()),
        (RESTART, None, ok()),
        *probe_calls(pid=200, mono=2000, ports=ports, unknown=unknown) * n,
        (curl(), None, ok("200")),
    ]


def test_health_that_could_not_run_is_not_all_ran():
    """decision 0021: curl missing after the restart is did-not-run, not a pass."""
    script = _restart_script((8080,))[:-1] + [(curl(), None, Result(127, b"", b"not found"))] * 40
    res, _r, _c = go(script, RPLAN)
    assert not res.ok and not res.all_checks_ran and res.acted


def test_health_refused_to_the_deadline_is_a_verdict_all_ran():
    """decision 0021: connection refused to the deadline ran and failed."""
    refused = Result(7, b"000", b"curl: (7) Failed to connect")
    script = _restart_script((8080,))[:-1] + [(curl(), None, refused)] * 40
    res, _r, _c = go(script, RPLAN)
    assert not res.ok and res.all_checks_ran


def test_ports_allowlist_replaces_the_pre_change_listeners():
    """decision 0019: ports [8080] passes though 41234 also listened before the change."""
    before = UnitState("loaded", "active", 134, 1000, (), frozenset({8080, 41234}))
    res, r, _ = go(_restart_script((8080,)), RPLAN, before=before, ports=(8080,))
    r.assert_done()
    assert res.ok and res.all_checks_ran


def test_without_an_allowlist_the_ephemeral_port_would_fail():
    before = UnitState("loaded", "active", 134, 1000, (), frozenset({8080, 41234}))
    script = _restart_script((8080,), n=31)
    res, _r, _ = go(script, RPLAN, before=before)
    assert not res.ok and any("41234" in s.detail for s in res.steps if not s.ok)


def test_allowlist_names_a_missing_listed_port():
    res, _r, _ = go(_restart_script((8080,), n=31), RPLAN, ports=(9090,))
    assert not res.ok and any("9090" in s.detail for s in res.steps if not s.ok)


def test_empty_allowlist_is_no_port_check():
    """decision 0019: ports [] means no port step, even with no listener at all."""
    res, r, _ = go(_restart_script((), n=2), RPLAN, ports=())
    r.assert_done()
    assert res.ok and res.all_checks_ran and not any(s.name == "ports" for s in res.steps)


def test_ports_unknown_stays_could_not_run_with_an_allowlist():
    """decision 0021: unknown listener owners cannot be satisfied by an allowlist."""
    res, _r, _ = go(_restart_script((8080,), unknown=True, n=1), RPLAN, ports=(8080,))
    assert not res.ok and not res.all_checks_ran


def test_before_ports_unknown_with_an_allowlist_is_could_not_run():
    """decision 0021: a non-empty allowlist does not cure unknown listener owners before."""
    before = replace(BEFORE, ports_known=False)
    res, _r, _ = go(_restart_script((8080,)), RPLAN, before=before, ports=(8080,))
    assert not res.ok and not res.all_checks_ran and res.acted
    assert any(s.name == "ports" and not s.ok for s in res.steps)


def test_rollback_verify_only_ports_unknown_with_an_allowlist_is_could_not_run():
    """decision 0021: the verify-only (check_ports) path behaves the same."""
    plan = PickupPlan(UNIT, "none", None, None, None, "verify on the old code")
    script = [*probe_calls(), (curl(), None, ok("200"))]
    before = replace(BEFORE, ports_known=False)
    res, _r, _ = go(script, plan, before=before, ports=(8080,), check_ports=True)
    assert not res.ok and not res.all_checks_ran


def test_empty_allowlist_ignores_ports_unknown_before():
    """decision 0019: ports [] = no port check, so unknown owners before do not matter."""
    before = replace(BEFORE, ports_known=False)
    res, r, _ = go(_restart_script((), n=2), RPLAN, before=before, ports=())
    r.assert_done()
    assert res.ok and res.all_checks_ran and not any(s.name == "ports" for s in res.steps)
