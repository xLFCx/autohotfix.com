# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Reboot reasons and the planned reboot row (engine/_run_reboot_plan.py, decisions 0031,
0035, 0049): pure functions over hosts built in the test, plus `run_once` with fake boot
facts, apt and stale scans. Nothing contacts a host or the network."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime

import pytest

from autohotfix.apt.parse import AptUpgrade
from autohotfix.apt.preview import AptPlan, AptRow
from autohotfix.config.model import Apt, Host, Hypervisor, Windows
from autohotfix.engine._run_apt import AptFns
from autohotfix.engine._run_reboot_plan import RebootFns, RebootNeed, reboot_need, reboot_row
from autohotfix.engine._run_stale import PID1_WHY, StaleFns
from autohotfix.engine.schedule import RowPlan
from autohotfix.lanes.result import Step
from autohotfix.reboot.facts import BootFacts, BootProbeFailed
from autohotfix.stale.detect import StaleScan
from tests.engine.test_run import Env, _doc, _host

INSIDE = datetime(2026, 11, 24, 3, 30, tzinfo=UTC)
OUTSIDE = datetime(2026, 11, 24, 12, 0, tzinfo=UTC)
CALM = BootFacts("6.1.0-1-amd64", "boot-1", False, "6.1.0-1-amd64")
QEMU = Hypervisor("proxmox", "lab", 101, "pve1", "qemu", "snapshot", None)


def _web(**kw) -> Host:
    base = Host(
        id="web1", addr="192.0.2.10", ssh_user="autohotfix", sudo=True, os="debian12",
        approved=True, paused_until=None,
        windows=Windows((("10:00", "14:00"),), (("03:00", "05:00"),), "UTC"),
        reboot="allowed", reboot_group=None, hypervisor=QEMU,
        apt=Apt(True, (), ()), trees=(), units=(), web=(), low_risk_during_watch=False,
    )  # fmt: skip
    return replace(base, **kw)


def _pkg(name, new="1.0-2"):
    up = AptUpgrade(name, "1.0-1", new, "amd64", "debian", name)
    return AptRow(up, "reboot_work", f"{name} needs a reboot")


def _stale(name, why="core service: needs a reboot", status="reboot_work"):
    return RowPlan("web1", "stale", name, None, None, status, why, None)


def _need(**kw):
    return reboot_need(_web(), kw.pop("facts", CALM), kw.pop("pkgs", ()), kw.pop("stale", ()),
                       kw.pop("pve", False), kw.pop("lxc", False))  # fmt: skip


def test_reasons_each():
    """decisions 0035/0037/0049: each reason alone makes a need; none makes no row."""
    assert _need() is None
    n = _need(pkgs=[_pkg("linux-image-6.1.0-2-amd64")])
    assert n.kind == "reboot" and "linux-image-6.1.0-2-amd64" in n.why
    n = _need(facts=replace(CALM, reboot_required=True))
    assert n.reasons == ("/var/run/reboot-required is present",)
    n = _need(facts=replace(CALM, newest="6.1.0-2-amd64"))
    assert "6.1.0-1-amd64 is not the newest installed (6.1.0-2-amd64)" in n.why
    n = _need(stale=[_stale("dbus.service")])
    assert n.reasons == ("core services hold deleted libraries: dbus.service",)
    n = _need(stale=[_stale("systemd", PID1_WHY + " (decision 0037)")])
    assert n.reasons == ("pid 1 holds a deleted library",)
    assert _need(stale=[_stale("x.service", status="needs_you")]) is None


def test_no_newest_kernel_is_no_kernel_reason():
    """decision 0049: running != newest is a reason only when newest is known."""
    assert _need(facts=replace(CALM, newest=None)) is None


def test_pve_node_is_needs_you_with_steps():
    """decisions 0035/0049: a Proxmox node is never rebooted by the appliance."""
    n = _need(pkgs=[_pkg("proxmox-kernel-6.8", "6.8.12-1")], pve=True)
    assert n.kind == "node_steps"
    row = reboot_row(_web(), n, INSIDE)
    assert row.status == "needs_you" and (row.tree, row.name) == ("reboot", "reboot")
    assert "migrate or shut down its guests" in row.why
    assert "apt-get install proxmox-kernel-6.8=6.8.12-1; reboot" in row.why


def test_proxmox_lxc_is_restart_ct_and_kernel_pkgs_refused():
    """decision 0049: a container restarts; kernel packages in it are refused."""
    lxc = Hypervisor("proxmox", "lab", 101, "pve1", "lxc", "snapshot", None)
    only = _need(facts=replace(CALM, reboot_required=True), lxc=True)
    assert only.kind == "restart_ct"
    assert reboot_row(_web(hypervisor=lxc), only, INSIDE).status == "apply_in_window"
    kern = _need(pkgs=[_pkg("linux-image-6.1.0-2-amd64")], lxc=True)
    row = reboot_row(_web(hypervisor=lxc), kern, INSIDE)
    assert kern.kind == "refused" and row.status == "refused"
    assert "kernel packages have no effect in a container; exclude them" in row.why
    mixed = _need(
        pkgs=[_pkg("linux-image-6.1.0-2-amd64")],
        facts=replace(CALM, reboot_required=True),
        lxc=True,
    )
    assert mixed.kind == "refused"
    assert "exclude them: linux-image-6.1.0-2-amd64" in mixed.why
    assert "restarted for: /var/run/reboot-required is present" in mixed.why
    # the shared kernel's version is not a reason inside a container
    assert _need(facts=replace(CALM, newest="6.1.0-2-amd64"), lxc=True) is None


@pytest.mark.parametrize(("kind", "cluster"), [("vmware", "esx"), ("hyperv", "hv")])
def test_vmware_and_hyperv_guests_are_reboots(kind, cluster):
    """decision 0049: any hypervisor kind other than a Proxmox lxc is a reboot."""
    hv = Hypervisor(
        kind, cluster, None, None, None, "snapshot", None, "11111111-2222-3333-4444-555555555555"
    )
    n = _need(facts=replace(CALM, reboot_required=True))
    assert n.kind == "reboot"
    assert reboot_row(_web(hypervisor=hv), n, INSIDE).status == "apply_in_window"


def test_reboot_never_refused():
    """decision 0049: host.reboot never is refused, in or out of the window."""
    n = _need(facts=replace(CALM, reboot_required=True))
    for now in (INSIDE, OUTSIDE):
        row = reboot_row(_web(reboot="never"), n, now)
        assert row.status == "refused" and row.why == "reboot is never for this host"


def test_reboot_ask_names_command():
    """decision 0049: ask is needs_you naming `autohotfix reboot --host <id>`."""
    n = _need(facts=replace(CALM, reboot_required=True))
    row = reboot_row(_web(reboot="ask"), n, OUTSIDE)
    assert row.status == "needs_you"
    assert "autohotfix reboot --host web1 --by … --reason …" in row.why
    assert "/var/run/reboot-required is present" in row.why


def test_reboot_allowed_outside_window_has_next_start():
    """decisions 0031/0049: allowed is automatic only inside the reboot window."""
    n = _need(facts=replace(CALM, reboot_required=True))
    out = reboot_row(_web(), n, OUTSIDE)
    assert out.status == "outside_window" and out.when == "2026-11-25T03:00:00+00:00"
    assert reboot_row(_web(), n, INSIDE).status == "apply_in_window"
    none = reboot_row(_web(windows=Windows((), (), "UTC")), n, INSIDE)
    assert none.status == "outside_window" and none.when is None


def test_no_hypervisor_needs_you_no_net():
    """decisions 0048/0049: a reboot with no hypervisor block has no net: needs_you."""
    n = _need(facts=replace(CALM, reboot_required=True))
    row = reboot_row(_web(hypervisor=None), n, INSIDE)
    assert row.status == "needs_you" and "safety net" in row.why
    assert isinstance(n, RebootNeed)


# --- the runner side, through run_once ---------------------------------------------------


def _facts(**kw):
    return lambda runner: replace(CALM, **kw)


def _rows(env, **kw):
    return [r for r in env.run(**kw).rows if r.tree == "reboot"]


def _apt(rows, pve=False):
    return AptFns(
        plan=lambda runner, host: AptPlan(tuple(rows), Step("apt-get update", True, ""), pve)
    )


def _env(mk, hv=None, **hostkw):
    h = _host("web1", "192.0.2.10", [])
    h["windows"]["reboot"] = [["03:00", "05:00"]]
    h.update(hostkw)
    if hv:
        h["hypervisor"] = {"kind": "proxmox", "cluster": "lab", "vmid": 101, "node": "pve1",
                           "guest_type": hv, "pre_risky": "snapshot"}  # fmt: skip
    return mk(_doc([h]))


@pytest.fixture
def mk(tmp_path):
    n = iter(range(1000))

    def make(doc):
        d = tmp_path / f"env{next(n)}"
        d.mkdir()
        return Env(d, doc)

    return make


def test_run_adds_one_reboot_row_from_apt_reboot_work(mk):
    """decisions 0035/0049: apt reboot_work rows become ONE reboot row and the host's need."""
    env = _env(mk, hv="qemu", reboot="ask")
    apt = _apt([_pkg("linux-image-6.1.0-2-amd64"), _pkg("dkms")])
    rows = _rows(env, apt=apt, reboot=RebootFns(facts=_facts()))
    assert [(r.status, r.name) for r in rows] == [("needs_you", "reboot")]
    assert "linux-image-6.1.0-2-amd64, dkms" in rows[0].why


def test_run_pid1_and_core_stale_are_reasons(mk):
    """decision 0037/0049: plan 6's pid 1 and core-service rows are reboot reasons."""
    env = _env(mk, hv="qemu", reboot="ask")
    scan = StaleScan(
        {"dbus.service": ("/usr/lib/x86_64-linux-gnu/libexample.so.3",)}, ((1, "systemd"),)
    )
    stale = StaleFns(scan=lambda r: scan, pve_node=lambda r: False)
    rows = _rows(env, stale=stale, reboot=RebootFns(facts=_facts()))
    assert len(rows) == 1 and "dbus.service" in rows[0].why and "pid 1" in rows[0].why


def test_run_pve_node_from_the_apt_plan(mk):
    """decision 0049: the apt plan's pve_node decides node_steps."""
    env = _env(mk, hv="qemu", reboot="allowed")
    rows = _rows(env, apt=_apt([_pkg("pve-manager")], pve=True),
                 reboot=RebootFns(facts=_facts()))  # fmt: skip
    assert rows[0].status == "needs_you" and "Proxmox node" in rows[0].why


def test_run_no_reasons_no_row(mk):
    """decision 0049: nothing asks for a reboot: no reboot row."""
    assert _rows(_env(mk, hv="qemu"), reboot=RebootFns(facts=_facts())) == []


def test_linux_version_missing_is_did_not_run(mk):
    """decision 0021/0049: a failed boot-fact probe is a did_not_run reboot row."""

    def boom(runner):
        raise BootProbeFailed("sh -c linux-version: rc 127")

    rows = _rows(_env(mk, hv="qemu"), reboot=RebootFns(facts=boom))
    assert [r.status for r in rows] == ["did_not_run"] and "rc 127" in rows[0].why


def test_run_keeps_the_need_for_the_phase(mk):
    """decision 0031: the host's need is kept in the run state for the reboot phase."""
    from autohotfix.engine import _run_host

    seen = {}
    real = _run_host.run_changes

    def spy(ctx, cfg, host, store, st, *a):
        seen.update(st.reboot_needs)
        return real(ctx, cfg, host, store, st, *a)

    env = _env(mk, hv="qemu", reboot="ask")
    mp = pytest.MonkeyPatch()
    mp.setattr(_run_host, "run_changes", spy)
    try:
        env.run(apt=_apt([_pkg("grub-pc")]), reboot=RebootFns(facts=_facts()))
    finally:
        mp.undo()
    assert seen["web1"].kind == "reboot" and seen["web1"].packages[0].up.name == "grub-pc"
