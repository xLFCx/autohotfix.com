# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""A container with no hypervisor block (plan 9 final review, decisions 0021, 0049, 0058):
the config cannot say it is an lxc guest, so the target's `systemd-detect-virt --container`
does. The real `boot_facts` runs on a scripted runner that has NO `linux-version` (rc 127 in
a container): the newest-kernel probe must not run, so the reboot row is never did_not_run.
Under watch the row is `watch` and the run exits 0; approved, it is needs_you (no net)."""

from __future__ import annotations

from autohotfix.engine.run import exit_code
from autohotfix.reboot.facts import BOOT_ID, CONTAINER, REBOOT_REQUIRED, UNAME, boot_facts
from autohotfix.reboot.fns import RebootFns
from autohotfix.target.runner import FakeRunner, Result
from tests.engine.test_run import Env, _doc, _host
from tests.engine.test_run_reboot_plan import _plan_only

SCRIPT = [
    (UNAME, None, Result(0, b"6.12.0-1-amd64\n", b"")),
    (BOOT_ID, None, Result(0, b"boot-1\n", b"")),
    (REBOOT_REQUIRED, None, Result(0, b"", b"")),  # reboot-required present: one reason
    (CONTAINER, None, Result(0, b"lxc\n", b"")),
]  # no NEWEST_KERNEL entry: a call to it fails the FakeRunner


def _env(tmp_path, approved):
    h = _host("web1", "192.0.2.10", [])
    h["reboot"] = "allowed"
    h["windows"]["reboot"] = [["00:00", "23:59"]]
    h.pop("hypervisor", None)
    h["approved"] = approved
    h["low_risk_during_watch"] = not approved
    return Env(tmp_path, _doc([h]))


def _run(env):
    runners = []

    def facts(runner, **kw):
        r = FakeRunner(list(SCRIPT))
        runners.append((r, kw))
        return boot_facts(r, **kw)

    mp = _plan_only()
    try:
        rep = env.run(reboot=RebootFns(facts=facts))
    finally:
        mp.undo()
    for r, kw in runners:
        r.assert_done()
        assert kw == {"kernel": True}  # the config does not say lxc: the target is asked
    assert runners
    return rep, [r for r in rep.rows if r.tree == "reboot"]


def test_container_without_hypervisor_under_watch_is_watch_and_exits_0(tmp_path):
    rep, rows = _run(_env(tmp_path, approved=False))
    assert [(r.status, r.why) for r in rows] == [
        ("watch", "waits for sign-off: reboot work (decision 0058)")
    ]
    assert rep.outcome == "passed" and exit_code(rep) == 0


def test_container_without_hypervisor_approved_is_needs_you_no_net(tmp_path):
    _, rows = _run(_env(tmp_path, approved=True))
    assert [r.status for r in rows] == ["needs_you"]
    assert "add a hypervisor block" in rows[0].why
    assert "/var/run/reboot-required is present" in rows[0].why


def test_container_without_hypervisor_reboot_work_packages_refused(tmp_path):
    """decision 0049 ruling L: a detected container is treated as an lxc guest, so a
    reboot_work package (it acts on the node) is refused, as for a configured lxc guest."""
    from tests.engine.test_run_reboot_plan import _apt, _pkg

    env = _env(tmp_path, approved=True)
    mp = _plan_only()
    try:
        facts = RebootFns(facts=lambda runner, **kw: boot_facts(FakeRunner(list(SCRIPT)), **kw))
        rep = env.run(apt=_apt([_pkg("linux-image-6.12.0-2-amd64")]), reboot=facts)
    finally:
        mp.undo()
    rows = [r for r in rep.rows if r.tree == "reboot"]
    assert [r.status for r in rows] == ["refused"]
    assert "no effect in a container" in rows[0].why
