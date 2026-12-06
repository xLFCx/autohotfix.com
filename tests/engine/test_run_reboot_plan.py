# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Reboot reasons and the planned reboot row (engine/_run_reboot_plan.py, decisions 0031,
0035, 0049): pure functions over hosts built in the test, plus `run_once` with fake boot
facts, apt and stale scans. Nothing contacts a host or the network."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime

import pytest

from autohotfix.apt.mode import AptMode
from autohotfix.apt.parse import AptUpgrade
from autohotfix.apt.preview import AptPlan, AptRow
from autohotfix.config.model import Apt, Host, Hypervisor, Windows
from autohotfix.engine._run_apt import AptFns
from autohotfix.engine._run_reboot_plan import RebootNeed, reboot_need, reboot_row
from autohotfix.engine._run_stale import PID1_WHY, StaleFns
from autohotfix.engine.schedule import RowPlan
from autohotfix.lanes.result import Step
from autohotfix.reboot.facts import BootFacts, BootProbeFailed
from autohotfix.reboot.fns import RebootFns
from autohotfix.stale.detect import StaleScan
from tests.engine.test_run import NOW as NOW_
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
    assert "have no effect in a container; exclude them" in row.why and "dkms" in row.why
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
    assert none.status == "needs_you" and "no reboot window is configured" in none.why


def test_no_hypervisor_needs_you_no_net():
    """decisions 0048/0049: a reboot with no hypervisor block has no net: needs_you."""
    n = _need(facts=replace(CALM, reboot_required=True))
    row = reboot_row(_web(hypervisor=None), n, INSIDE)
    assert row.status == "needs_you" and "add a hypervisor block" in row.why
    assert isinstance(n, RebootNeed)


# --- the runner side, through run_once ---------------------------------------------------


def _facts(**kw):
    return lambda runner, **k: replace(CALM, **kw)


def _plan_only(monkeypatch=None):
    """The planned rows: the reboot phase (tests/engine/test_run_reboot.py) is stubbed out,
    so a planned `apply_in_window` row stays in the report."""
    from autohotfix.engine import run

    mp = monkeypatch or pytest.MonkeyPatch()
    mp.setattr(run, "reboot_phase", lambda *a, **k: [])
    return mp


def _rows(env, **kw):
    mp = _plan_only()
    try:
        return [r for r in env.run(**kw).rows if r.tree == "reboot"]
    finally:
        mp.undo()


def _apt(rows, pve=False, watch=False):
    why = "unattended-upgrades on" if watch else "unattended-upgrades not installed"
    return AptFns(
        plan=lambda runner, host, **kw: AptPlan(tuple(rows), Step("apt-get update", True, ""), pve),
        mode=lambda runner: AptMode(watch, why, None, None),  # decision 0080 r1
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

    def boom(runner, **kw):
        raise BootProbeFailed("sh -c linux-version: rc 127")

    rows = _rows(_env(mk, hv="qemu"), reboot=RebootFns(facts=boom))
    assert [r.status for r in rows] == ["did_not_run"] and "rc 127" in rows[0].why


def _needs(env, **kw):
    """(reboot rows, st.reboot_needs) of one run."""
    from autohotfix.engine import _run_host

    seen = {}
    real = _run_host.run_changes

    def spy(ctx, cfg, host, store, st, *a):
        seen.update(st.reboot_needs)
        return real(ctx, cfg, host, store, st, *a)

    mp = _plan_only()
    mp.setattr(_run_host, "run_changes", spy)
    try:
        rep = env.run(**kw)
    finally:
        mp.undo()
    return [r for r in rep.rows if r.tree == "reboot"], seen


def _w(h):
    h["windows"]["reboot"] = [["11:00", "13:00"]]  # NOW is 12:00 UTC


def test_run_keeps_only_eligible_needs_for_the_phase(mk):
    """decision 0031/0049 (I1): only an `apply_in_window` need reaches the reboot phase."""
    env = mk(_doc([_hostdoc("qemu", "allowed", inside=True)]))
    rows, seen = _needs(env, apt=_apt([_pkg("grub-pc")]), reboot=RebootFns(facts=_facts()))
    assert rows[0].status == "apply_in_window"
    assert seen["web1"].kind == "reboot" and seen["web1"].packages[0].up.name == "grub-pc"


def test_run_keeps_rollback_copies_of_a_host_with_a_reboot_need(mk, monkeypatch):
    """ruling S (decision 0048 rule 6): the host pass tells prune to keep the deb cache when
    the host has a reboot need this run; without one it does not."""
    from autohotfix.engine import _run_host

    calls = []
    monkeypatch.setattr(_run_host, "prune_host", lambda *a: calls.append(a[6]) or [])
    env = mk(_doc([_hostdoc("qemu", "allowed", inside=True)]))
    _needs(env, apt=_apt([_pkg("grub-pc")]), reboot=RebootFns(facts=_facts()))
    env2 = mk(_doc([_hostdoc("qemu", "allowed", inside=True)]))
    _needs(env2, apt=_apt([]), reboot=RebootFns(facts=_facts()))
    assert calls == [True, False]


def _hostdoc(guest="qemu", reboot="allowed", inside=False, cluster="lab", none=False):
    h = _host("web1", "192.0.2.10", [])
    if inside:
        _w(h)
    else:
        h["windows"]["reboot"] = [["03:00", "05:00"]]
    h["reboot"] = reboot
    if none:
        return h
    h["hypervisor"] = {"kind": "proxmox", "cluster": cluster, "vmid": 101, "node": "pve1",
                       "guest_type": guest, "pre_risky": "snapshot"}  # fmt: skip
    return h


@pytest.mark.parametrize(
    ("label", "hostdoc", "pve", "pkg"),
    [
        ("never", {"reboot": "never", "inside": True}, False, "grub-pc"),
        ("ask", {"reboot": "ask", "inside": True}, False, "grub-pc"),
        ("pve node", {"inside": True}, True, "pve-manager"),
        ("no hypervisor", {"inside": True, "none": True}, False, "grub-pc"),
        ("lxc kernel", {"guest": "lxc", "inside": True}, False, "linux-image-6.1.0-2-amd64"),
        ("outside window", {"inside": False}, False, "grub-pc"),
    ],
)
def test_run_hands_nothing_to_the_phase_unless_eligible(mk, label, hostdoc, pve, pkg):
    """decision 0031/0049 (I1): never/ask/node/no-net/lxc-kernel/outside need is not handed on."""
    env = mk(_doc([_hostdoc(**hostdoc)]))
    rows, seen = _needs(env, apt=_apt([_pkg(pkg)], pve=pve), reboot=RebootFns(facts=_facts()))
    assert rows and rows[0].status != "apply_in_window", label
    assert seen == {}


def test_run_did_not_run_hands_nothing_to_the_phase(mk):
    """decision 0021/0031 (I1): a failed boot-fact read stores no need."""

    def boom(runner, **kw):
        raise BootProbeFailed("x")

    env = mk(_doc([_hostdoc(inside=True)]))
    rows, seen = _needs(env, reboot=RebootFns(facts=boom))
    assert rows[0].status == "did_not_run" and seen == {}


def _plan(host_id="web1"):
    from autohotfix.engine._run_plan import HostPlan

    return HostPlan()


def test_open_needs_human_on_reboot_tree_blocks(mk, monkeypatch):
    """decision 0023 (I2): an open needs-human on tree reboot: needs_human row, no need."""
    from types import SimpleNamespace

    from autohotfix.engine import _run_reboot_plan as m

    nh = SimpleNamespace(host="web1", tree="reboot", tag="run-1", at="2026-11-24T00:00:00+00:00")
    monkeypatch.setattr(m, "open_needs_human", lambda store: [nh])
    env = mk(_doc([_hostdoc(inside=True)]))
    ctx = env.ctx(reboot=RebootFns(facts=_facts(reboot_required=True)))
    plan = _plan()
    m.plan_reboot(ctx, None, _web(), None, SimpleNamespace(stop=None), None, plan, NOW_)
    assert [r.status for r in plan.rows] == ["needs_human"] and plan.reboot_need is None


def test_stop_flag_is_did_not_run(mk):
    """decision 0034 (I2): a stopped run reads no facts and stores no need."""
    from types import SimpleNamespace

    from autohotfix.engine import _run_reboot_plan as m

    ctx = SimpleNamespace(reboot=RebootFns(facts=lambda *a, **k: 1 / 0))
    plan = _plan()
    st = SimpleNamespace(stop=("did_not_run", "kill switch"))
    m.plan_reboot(ctx, None, _web(), None, st, None, plan, NOW_)
    assert [r.status for r in plan.rows] == ["did_not_run"] and plan.reboot_need is None


def test_apt_plan_failed_is_did_not_run(mk):
    """decision 0021 (I2 minor): apt enabled but its plan failed: no need from partial reasons."""
    env = mk(_doc([_hostdoc(inside=True)]))

    def bad(runner, host, **kw):
        raise RuntimeError("boom")

    rows, seen = _needs(
        env, apt=replace(_apt([]), plan=bad), reboot=RebootFns(facts=_facts(reboot_required=True))
    )
    assert [r.status for r in rows] == ["did_not_run"] and seen == {}


def _kinds(env, facts_kw=None, pkgs=(), guest_kind=None):
    calls = []

    def facts(runner, **kw):
        calls.append(kw)
        return replace(CALM, **(facts_kw or {}))

    rows = _rows(env, apt=_apt(pkgs), reboot=RebootFns(facts=facts))
    return rows, calls


def test_lxc_skips_the_kernel_probe_and_refuses_every_reboot_pkg(mk):
    """decision 0049 (I4/I5/I6): lxc facts without the kernel probe; all reboot_work refused."""
    env = mk(_doc([_hostdoc("lxc", inside=True)]))
    rows, calls = _kinds(env, pkgs=[_pkg("linux-image-6.1.0-2-amd64"), _pkg("dkms")])
    assert calls == [{"kernel": False}]
    assert (
        rows[0].status == "refused"
        and "exclude them: linux-image-6.1.0-2-amd64, dkms" in rows[0].why
    )


def test_lxc_reboot_required_is_a_container_restart(mk):
    """decision 0049 (I6): reboot-required in an lxc is restart_ct, an eligible row."""
    env = mk(_doc([_hostdoc("lxc", inside=True)]))
    rows, _ = _kinds(env, {"reboot_required": True})
    assert rows[0].status == "apply_in_window" and rows[0].why.startswith("container restart")


@pytest.mark.parametrize("kind", ["vmware", "hyperv"])
def test_vmware_and_hyperv_guests_through_config_are_reboots(mk, kind):
    """decision 0049 (I6): a vmware or hyperv guest is a reboot, kernel probe included."""
    h = _hostdoc(inside=True)
    vm = "11111111-2222-3333-4444-555555555555"
    h["hypervisor"] = {"kind": kind, "cluster": "hvconn", "vm": vm, "pre_risky": "snapshot"}
    doc = _doc([h])
    conn = ({"id": "hvconn", "kind": "vmware", "url": "https://esx1.example", "user": "svc",
             "tls_fingerprint": "ab" * 32} if kind == "vmware"
            else {"id": "hvconn", "kind": "hyperv", "addr": "hv1.example", "ssh_user": "svc"})  # fmt: skip
    doc["hypervisors"] = [conn]
    env = mk(doc)
    rows, calls = _kinds(env, {"reboot_required": True})
    assert calls == [{"kernel": True}]
    assert rows[0].status == "apply_in_window" and rows[0].why.startswith("reboot needed")


def test_failed_preview_reads_no_facts_and_hands_nothing_on(mk):
    """decision 0015/0031: apt off, an earlier preview changed the target: did_not_run, no probe."""
    from autohotfix.engine import _run_host

    h = _hostdoc(inside=True)
    h["apt"] = {"enabled": False}
    env = mk(_doc([h]))
    calls = []

    def facts(runner, **kw):
        calls.append(kw)
        return replace(CALM, reboot_required=True)

    real = _run_host.plan_host

    def bad_plan(*a, **k):
        plan = real(*a, **k)
        plan.failed.append("web1: a preview changed the target")
        return plan

    mp = pytest.MonkeyPatch()
    mp.setattr(_run_host, "plan_host", bad_plan)
    try:
        rows, seen = _needs(env, reboot=RebootFns(facts=facts))
    finally:
        mp.undo()
    assert [r.status for r in rows] == ["did_not_run"] and "decision 0015" in rows[0].why
    assert seen == {} and calls == []


def test_watch_mode_hands_no_package_to_the_reboot_plan(mk):
    """ruling R7 (decision 0080 r3): the reboot change installs the packages it is handed, so
    a watch-mode host with a pending kernel upgrade hands the reboot plan none: no row from
    the package alone. It still reboots on its facts (a newer kernel installed, e.g. by
    unattended-upgrades), with no package to install first."""
    kernel = _pkg("linux-image-6.1.0-2-amd64")
    env = mk(_doc([_hostdoc("qemu", "allowed", inside=True)]))
    rows, seen = _needs(env, apt=_apt([kernel], watch=True), reboot=RebootFns(facts=_facts()))
    assert rows == [] and seen == {}
    newer = _facts(newest="6.1.0-2-amd64")
    env2 = mk(_doc([_hostdoc("qemu", "allowed", inside=True)]))
    rows, seen = _needs(env2, apt=_apt([kernel], watch=True), reboot=RebootFns(facts=newer))
    assert [r.status for r in rows] == ["apply_in_window"] and "packages" not in rows[0].why
    assert seen["web1"].packages == () and "not the newest installed" in rows[0].why
    env3 = mk(_doc([_hostdoc("qemu", "allowed", inside=True)]))  # install mode: handed on
    rows, seen = _needs(env3, apt=_apt([kernel]), reboot=RebootFns(facts=_facts()))
    assert [a.up.name for a in seen["web1"].packages] == ["linux-image-6.1.0-2-amd64"]


# --- ruling R30 (I3): a failed apt plan blocks the reboot only outside watch mode ---------


def _boom(runner, host, **kw):
    raise RuntimeError("boom")


_DBUS = StaleScan({"dbus.service": ("/usr/lib/x86_64-linux-gnu/libexample.so.3",)}, ())


def test_config_off_host_with_a_failed_apt_plan_keeps_its_stale_reboot(mk):
    """R30: on an `apt.enabled: false` host (always watch mode) a failed apt plan does not
    hide the stale core unit's reboot reason: the reboot plan never hands packages on there."""
    h = _hostdoc(inside=True)
    h["apt"] = {"enabled": False}
    env = mk(_doc([h]))
    stale = StaleFns(scan=lambda r: _DBUS, pve_node=lambda r: False)
    rows, seen = _needs(env, apt=replace(_apt([]), plan=_boom), stale=stale,
                        reboot=RebootFns(facts=_facts()))  # fmt: skip
    assert [r.status for r in rows] == ["apply_in_window"] and "dbus.service" in rows[0].why
    assert seen["web1"].packages == ()


def test_watch_host_with_a_busy_escalated_plan_reboots_onto_a_newer_kernel(mk, monkeypatch):
    """R30: a watch host whose apt plan is did_not_run (a busy dpkg escalated, 0080 r4) still
    reboots onto the newer kernel unattended-upgrades installed, with no package handed on."""
    from autohotfix.apt.probe import AptBusy
    from autohotfix.engine import _run_apt

    def busy(runner, host, **kw):
        raise AptBusy("lock")

    monkeypatch.setattr(_run_apt, "busy_status", lambda *a: "did_not_run")
    env = mk(_doc([_hostdoc("qemu", "allowed", inside=True)]))
    rep_rows, seen = _needs(env, apt=replace(_apt([], watch=True), plan=busy),
                            reboot=RebootFns(facts=_facts(newest="6.1.0-2-amd64")))  # fmt: skip
    assert [r.status for r in rep_rows] == ["apply_in_window"]
    assert "not the newest installed" in rep_rows[0].why and seen["web1"].packages == ()


def test_install_host_with_a_failed_apt_plan_is_still_blocked(mk):
    """R30: in install mode (or a mode not read) the plan could have handed packages on, so a
    failed plan still blocks: did_not_run, nothing handed to the phase."""
    env = mk(_doc([_hostdoc("qemu", "allowed", inside=True)]))
    stale = StaleFns(scan=lambda r: _DBUS, pve_node=lambda r: False)
    rows, seen = _needs(env, apt=replace(_apt([]), plan=_boom), stale=stale,
                        reboot=RebootFns(facts=_facts(newest="6.1.0-2-amd64")))  # fmt: skip
    assert [r.status for r in rows] == ["did_not_run"] and seen == {}
    assert "apt could not be planned" in rows[0].why


def test_a_non_bool_watch_hands_no_package_to_the_reboot(mk):
    """M1: only `watch is False` is install mode; a mode read of any other value hands the
    reboot plan no package (it would install them)."""
    kernel = _pkg("linux-image-6.1.0-2-amd64")
    env = mk(_doc([_hostdoc("qemu", "allowed", inside=True)]))
    apt = replace(_apt([kernel]), mode=lambda runner: AptMode(None, "odd", None, None))
    rows, seen = _needs(env, apt=apt, reboot=RebootFns(facts=_facts()))
    assert rows == [] and seen == {}
