# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The container restart change (autohotfix/reboot/container.py, decision 0049 rule 9):
API restart of a Proxmox LXC guest, wait for a changed /proc/1 time (%Z), settle, verify the
units. One ordered script for the runner, the seams and the backend (Task 13's `Rig`): an
unexpected call, or one out of order, fails the test. Nothing contacts a host."""

from __future__ import annotations

from dataclasses import replace

import pytest

from autohotfix.apt.apply import WriteRefused
from autohotfix.engine._rollback_flow import hold_reason
from autohotfix.engine._run_reboot_plan import RebootNeed
from autohotfix.hypervisor.base import HvFailed
from autohotfix.reboot._wait import SETTLE_ARGV
from autohotfix.reboot.container import (
    IDENTITY_ARGV,
    KIND,
    LANE,
    POLL_S,
    UP_TIMEOUT_S,
    restart_container,
)
from autohotfix.target.runner import Result, TargetUnreachable
from tests.reboot.test_change import (
    ACTIVE,
    CALM_SCAN,
    DOWN,
    NET,
    QEMU,
    Rig,
    _cfg,
    _facts,
    _host,
    _pick,
)

LXC = replace(QEMU, guest_type="lxc", vmid=102)
NEED = RebootNeed("web1", ("core services hold deleted libraries: ssh.service",), (),
                  "restart_ct", "core services hold deleted libraries: ssh.service")  # fmt: skip
SETTLED = ("run", (SETTLE_ARGV, Result(0, b"running\n", b"")))


def _ident(v="1000", rc=0):
    return ("run", (IDENTITY_ARGV, Result(rc, f"{v}\n".encode(), b"")))


class Backend:
    kind = "proxmox"

    def __init__(self, rig, supports=frozenset({"snapshot", "restart_ct"}), fail=None):
        self.rig, self.supports, self.fail = rig, supports, fail
        self.hv = None

    def restart_container(self, hv, sleep, clock):
        self.hv = hv
        self.rig._next("restart_ct")
        if self.fail:
            raise self.fail


def _go(rig, backend=None, host=None, need=None, on_write_start=None):
    host = host or _host(hypervisor=LXC, units=())
    backend = backend or Backend(rig)
    res = restart_container(backend, rig, _cfg(host), host, need or NEED, "t1",
                            on_write_start or rig.on_write_start, rig.fns(), rig.sleep,
                            rig.clock)  # fmt: skip
    assert rig.errors == [], rig.errors
    assert rig.seq == [], f"scripted calls not made: {rig.seq}"
    rig.fake.assert_done()
    return res, backend


def test_constants():
    """decision 0049 rule 9: lane restart_ct, ledger kind change_restart_ct, wait 900 s."""
    assert (LANE, KIND, UP_TIMEOUT_S, POLL_S) == ("restart_ct", "change_restart_ct", 900.0, 5.0)
    assert IDENTITY_ARGV == ["stat", "-c", "%Z", "/proc/1"]


def test_restart_calls_backend_and_waits_new_init():
    """decision 0049 rule 9: net, API restart, then poll the /proc/1 time (%Z) until it
    changes (the old value keeps waiting; unreachable too), settle, verify: passed."""
    r = Rig([_ident("1000"), ("restart_ct", None), _ident("1000"),
             ("run", (IDENTITY_ARGV, TargetUnreachable("web1", "closed"))), _ident("2000"),
             SETTLED, ("facts", _facts(newest=None)), ("scan", CALM_SCAN)])  # fmt: skip
    res, b = _go(r)
    assert (res.outcome, res.all_checks_ran, res.rollback, res.host_hold) == (
        "passed", True, "not_needed", False)  # fmt: skip
    assert r.order.index("on_write_start") < r.order.index("restart_ct")
    assert b.hv.guest_type == "lxc" and r.t == 3 * POLL_S
    assert res.lane.decision.reason == LANE and res.lane.write_sent is True
    assert r.facts_kw == [False]
    assert "kernel" not in [s.name for s in res.lane.steps]


def test_units_verified_after():
    """decision 0049 rule 9: the units active before are verified again (configured unit
    through the pickup verify)."""
    host = _host(hypervisor=LXC)
    r = Rig([_ident(), ("probe", ACTIVE), ("restart_ct", None), _ident("2"), SETTLED,
             ("facts", _facts()), ("pickup", _pick()), ("scan", CALM_SCAN)])  # fmt: skip
    res, _ = _go(r, host=host)
    assert res.outcome == "passed" and len(res.pickups) == 1


def test_unit_failure_is_failed_and_holds():
    """decision 0049 rule 9: a unit down after the restart is determinate: failed, a hold
    naming the cause, no fallback for a container."""
    host = _host(hypervisor=LXC)
    r = Rig([_ident(), ("probe", ACTIVE), ("restart_ct", None), _ident("2"), SETTLED,
             ("facts", _facts()), ("pickup", _pick(ok=False)), ("probe", DOWN),
             ("scan", CALM_SCAN)])  # fmt: skip
    res, _ = _go(r, host=host)
    assert (res.outcome, res.host_hold, res.rollback) == ("failed", True, "failed")
    assert "ActiveState=failed" in " ".join(s.detail for s in res.rollback_steps)
    assert "no fallback" in hold_reason(res.rollback_steps) or any(
        "no fallback" in s.detail for s in res.rollback_steps)  # fmt: skip
    assert "grub-reboot" not in str(r.fake.calls)


def test_reboot_required_still_present_fails():
    """decision 0049 rule 9: reboot-required must be gone after the restart."""
    r = Rig([_ident(), ("restart_ct", None), _ident("2"), SETTLED,
             ("facts", _facts(required=True)), ("scan", CALM_SCAN)])  # fmt: skip
    res, _ = _go(r, host=_host(hypervisor=LXC, units=()))
    assert (res.outcome, res.host_hold) == ("failed", True)


def test_task_failure_after_start_is_failed():
    """decision 0049 rule 9: the API restart or its task failing is failed, sent, a hold
    naming the revert command; the container state is unknown."""
    r = Rig([_ident(), ("restart_ct", None)])
    res, _ = _go(r, backend=Backend(r, fail=HvFailed("task failed: exit 1")))
    assert (res.outcome, res.all_checks_ran, res.host_hold) == ("failed", False, True)
    assert res.lane.write_sent is True and res.refused is None
    revert = f"autohotfix revert show --host web1 --snapshot {NET.ref}"
    assert revert in hold_reason(res.rollback_steps)
    assert "task failed" in " ".join(s.detail for s in res.rollback_steps)


def test_never_returns_holds():
    """decision 0049 rule 9 and rule 8: no changed /proc/1 time (%Z) within 900 s is failed,
    all_checks_ran false, a hold, and the reason names the real snapshot ref."""
    waits = [_ident("1000") if i % 2 else ("run", (IDENTITY_ARGV, TargetUnreachable("w", "x")))
             for i in range(int(UP_TIMEOUT_S / POLL_S))]  # fmt: skip
    r = Rig([_ident(), ("restart_ct", None), *waits])
    res, _ = _go(r)
    assert (res.outcome, res.all_checks_ran, res.host_hold) == ("failed", False, True)
    assert r.t == pytest.approx(UP_TIMEOUT_S)
    assert f"autohotfix revert show --host web1 --snapshot {NET.ref}" in hold_reason(
        res.rollback_steps)  # fmt: skip


def test_settle_timeout_is_failed_not_all_checks_ran():
    """decision 0049 rule 9: systemd never settles inside the 900 s: failed, a hold,
    all_checks_ran false, no unit check run."""
    n = int(UP_TIMEOUT_S / POLL_S)
    starting = ("run", (SETTLE_ARGV, Result(0, b"starting\n", b"")))
    r = Rig([_ident(), ("restart_ct", None), _ident("2"), *[starting] * (n - 1),
             ("facts", _facts())])  # fmt: skip
    res, _ = _go(r, host=_host(hypervisor=LXC, units=()))
    assert (res.outcome, res.all_checks_ran, res.host_hold) == ("failed", False, True)


def test_backend_without_restart_ct_refused_before_write():
    """decision 0049 rule 9: a backend that cannot restart a container is did_not_run with
    needs_you before any call: no probe, no on_write_start."""
    r = Rig([])
    res, _ = _go(r, backend=Backend(r, supports=frozenset({"snapshot"})))
    assert (res.outcome, res.host_hold) == ("did_not_run", False)
    assert res.needs_you and "restart_ct" not in r.order and r.order == []


def test_qemu_guest_refused_before_write():
    """decision 0049 rule 9: a guest that is not an lxc: did_not_run before any write."""
    r = Rig([])
    res, _ = _go(r, host=_host(hypervisor=QEMU, units=()))
    assert res.outcome == "did_not_run" and r.order == []


@pytest.mark.parametrize("how", ["rc", "garbage", "unreachable", "units"])
def test_precheck_failure_is_did_not_run_without_on_write_start(how):
    """decisions 0021, 0049: an identity probe that fails or does not parse, or a units
    probe that fails, is did_not_run; nothing is sent."""
    host = _host(hypervisor=LXC)
    seq = {"rc": [_ident(rc=1)], "garbage": [_ident("abc")],
           "unreachable": [("run", (IDENTITY_ARGV, TargetUnreachable("w", "x")))],
           "units": [_ident(), ("probe", RuntimeError("gone"))]}[how]  # fmt: skip
    r = Rig(seq)
    res, _ = _go(r, host=host)
    assert (res.outcome, res.all_checks_ran, res.lane.write_sent) == ("did_not_run", False, False)
    assert "on_write_start" not in r.order and "restart_ct" not in r.order


def test_net_refused_is_did_not_run_before_write():
    """decisions 0047, 0048: the net could not be taken: nothing is restarted."""

    def refuse():
        raise WriteRefused("safety net snapshot not taken: busy")

    r = Rig([_ident()])
    res, _ = _go(r, host=_host(hypervisor=LXC, units=()), on_write_start=refuse)
    assert (res.outcome, res.refused_before_write) == ("did_not_run", True)
    assert "restart_ct" not in r.order


def test_wrong_need_kind_is_a_caller_error():
    r = Rig([])
    with pytest.raises(ValueError):
        _go(r, need=replace(NEED, kind="reboot"))
