# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Generic net planning, pure (decisions 0048, 0051)."""

from autohotfix.config.model import Hypervisor
from autohotfix.hypervisor.base import Capacity, GuestFacts
from autohotfix.hypervisor.plan import NetPlan, need_snapshot, plan_net

GIB = 1024**3
MAC = "aa:bb:cc:dd:ee:01"


def _hv(pre="snapshot", kind="proxmox"):
    return Hypervisor(kind, "c1", 101, "pve1.example", "qemu", pre, "pbs1", None)


def _cap(free=10 * GIB, need=2 * GIB, ok=True, why="", where="datastore1"):
    return Capacity(where, free, need, ok, why)


def _guest(macs=(MAC,), cap=None, backup=None):
    return GuestFacts("101", "pve1.example", True, frozenset(macs), (cap or _cap(),), backup)


SNAP = frozenset({"snapshot"})
ALL = frozenset({"snapshot", "backup", "restart_ct"})


def test_identity_mac_mismatch_is_needs_you():
    """decision 0048 rule 1: no common MAC means nothing touches the guest."""
    p = plan_net(_hv(), ALL, _guest(macs=("aa:bb:cc:dd:ee:99",)), frozenset({MAC}), host_id="web1")
    assert not p.ok and p.kind == "snapshot"
    assert p.why.startswith("guest 101 does not match host web1: ")
    q = plan_net(_hv("backup"), ALL, _guest(macs=()), frozenset({MAC}))
    assert not q.ok and "does not match host" in q.why


def test_need_snapshot_formula():
    """decision 0048 rule 3."""
    assert need_snapshot(0) == 2 * GIB
    assert need_snapshot(20 * GIB) == 2 * GIB
    assert need_snapshot(100 * GIB) == 10 * GIB


def test_snapshot_space_rule_boundary():
    """decision 0048 rule 3: equal is ok, one byte under is a shortfall."""
    ok = plan_net(_hv(), SNAP, _guest(cap=_cap(free=2 * GIB)), frozenset({MAC}))
    assert ok == NetPlan("snapshot", True, "")
    bad = plan_net(_hv(), SNAP, _guest(cap=_cap(free=2 * GIB - 1)), frozenset({MAC}))
    assert not bad.ok
    assert bad.why == "not enough space on datastore1: 1.9 GiB free, needs 2.0 GiB"


def test_snapshot_not_capable_why_passes_through():
    """decision 0048 rule 2: the backend's why is the message, before any space check."""
    why = "disk scsi0 on nfs1 (dir) cannot be snapshotted; use pre_risky backup"
    cap = _cap(free=0, ok=False, why=why)
    p = plan_net(_hv(), SNAP, _guest(cap=cap), frozenset({MAC}))
    assert p == NetPlan("snapshot", False, why)


def test_backup_on_kind_without_backup_is_needs_you():
    """decision 0051 rule 1 (vmware/hyperv)."""
    for kind in ("vmware", "hyperv"):
        p = plan_net(_hv("backup", kind), SNAP, _guest(), frozenset({MAC}))
        assert p == NetPlan(
            "backup", False, "backup nets are Proxmox-only for now; use pre_risky snapshot"
        )


def test_backup_capacity_and_space():
    """decision 0048 rule 3: backup needs the sum of the disks on the backup storage."""
    mk = lambda free, ok=True: _guest(
        backup=_cap(free=free, need=50 * GIB, ok=ok, why="storage pbs1 is not active", where="pbs1")
    )
    assert plan_net(_hv("backup"), ALL, mk(50 * GIB), frozenset({MAC})).ok
    short = plan_net(_hv("backup"), ALL, mk(50 * GIB - 1), frozenset({MAC}))
    assert short.why == "not enough space on pbs1: 49.9 GiB free, needs 50.0 GiB"
    assert plan_net(_hv("backup"), ALL, mk(99 * GIB, ok=False), frozenset({MAC})).why == (
        "storage pbs1 is not active"
    )
    none = plan_net(_hv("backup"), ALL, _guest(), frozenset({MAC}))
    assert not none.ok and none.kind == "backup"


def test_pre_risky_none_plans_none_ok():
    """decision 0048: an explicit none takes nothing and needs no identity proof."""
    p = plan_net(_hv("none"), SNAP, _guest(macs=()), frozenset({MAC}))
    assert p == NetPlan("none", True, "")
