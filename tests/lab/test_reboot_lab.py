# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Real container restart and VM reboot against a Proxmox lab (decision 0049).

Proxmox only (VMware and Hyper-V have no lab). Both tests call the production changes
directly, with `pre_risky: none` (no net: test_net_lab covers nets) and an `on_write_start`
that records `change_started` in a tmp ledger, as the reboot turn does:

- `test_container_restart_lab` (``NET_VARS`` + ``AHF_LAB_UNIT`` / ``AHF_LAB_HEALTH``):
  `reboot.container.restart_container` on the lab container: the start time of its init
  changes, the configured unit is verified (health 200), the result is passed.
- `test_reboot_lab` (``NET_VARS`` + ``VM_VARS``), on the lab VM:
  1. `grub-reboot` the OLDER kernel's version-specific entry (`reboot.grub.fallback_entry`
     on the grub.cfg `read_grub` read), `systemctl reboot`, wait until it runs that kernel;
  2. a `reboot.change.reboot_host` change for the need "running kernel is not the newest"
     boots the newest kernel (the GRUB default) and verifies: passed;
  3. `uname -r` is the newest kernel afterwards.
  The VM is always put back on the newest kernel (next_entry unset, a reboot) when the body
  failed half way.

Safety: only allowlisted vmids (``AHF_LAB_ALLOWED_VMIDS``); before any write the host the SSH
runner reaches is proven to be the configured guest (a shared MAC, 0048 rule 1) and must be
running: the tests never start a guest. The token secret is never printed.
"""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from autohotfix.engine._run_reboot_plan import RebootNeed, reboot_need
from autohotfix.reboot.change import reboot_host
from autohotfix.reboot.container import IDENTITY_ARGV, restart_container
from autohotfix.reboot.facts import boot_facts
from autohotfix.reboot.fns import RebootFns
from autohotfix.reboot.grub import fallback_entry
from autohotfix.reboot.grub_read import read_grub
from autohotfix.state.store import Store
from autohotfix.target.runner import SshRunner, TargetUnreachable
from tests.lab.test_change_lab import _body_then_restore
from tests.lab.test_net_lab import (
    NET_VARS,
    checked_vmid,
    lab_config,
    lab_doc,
    lab_env_set,
    new_tag,
    prove_guest,
    wait_ssh,
)

CT_VARS = (*NET_VARS, "AHF_LAB_UNIT", "AHF_LAB_HEALTH")
VM_VARS = (
    "AHF_LAB_VM_HOST",
    "AHF_LAB_VM_VMID",
    "AHF_LAB_VM_KNOWN_HOSTS",
    "AHF_LAB_VM_OLD_KERNEL",
    "AHF_LAB_VM_NEW_KERNEL",
)
BOOT_WAIT_S = 900.0


def _steps(res) -> list[tuple[str, bool, str]]:
    steps = [*(res.lane.steps if res.lane else ()), *res.rollback_steps]
    return [(s.name, s.ok, s.detail[:160]) for s in steps]


def _on_start(db: Path, host_id: str, tag: str, lane: str, calls: list[str]):
    def hook():
        store = Store(db)
        try:
            store.ledger_append("change_started", host_id, {"host": host_id, "tag": tag,
                                "tree": "reboot", "lane": lane, "waivers": {}})  # fmt: skip
        finally:
            store.close()
        calls.append(tag)
        # pre_risky none: no net to return

    return hook


def _sh(runner, argv: list[str], timeout: float = 60.0) -> str:
    res = runner.run(argv, timeout=timeout)
    assert res.rc == 0, (argv, res.rc, res.stderr[-300:])
    return res.stdout.decode("utf-8", "replace").strip()


@pytest.mark.skipif(not lab_env_set(CT_VARS), reason="AHF_LAB_* not set")
def test_container_restart_lab(tmp_path):
    vmid = checked_vmid("AHF_LAB_CT_VMID")
    kh = Path(os.environ["AHF_LAB_KNOWN_HOSTS"])
    unit = os.environ["AHF_LAB_UNIT"]
    units = [{"name": unit, "pickup": "restart",
              "health": [{"url": os.environ["AHF_LAB_HEALTH"], "expect": 200}]}]  # fmt: skip
    doc = lab_doc("lab", os.environ["AHF_LAB_HOST"], vmid, "lxc", "none", units)
    _, db, conf = lab_config(tmp_path / "ct", doc)
    host = conf.hosts[0]
    runner = SshRunner(host, Path(os.environ["AHF_LAB_KEY"]), kh)
    _, backend, _ = prove_guest(conf, host, runner, Path(os.environ["AHF_LAB_PVE_SECRETS_DIR"]), kh)
    assert _sh(runner, ["systemctl", "is-active", "--", unit]) == "active", f"{unit} not active"
    init0 = _sh(runner, list(IDENTITY_ARGV))
    need = RebootNeed(host.id, ("lab: container restart",), (), "restart_ct",
                      "lab: container restart")  # fmt: skip
    tag, calls = new_tag("ct"), []
    res = restart_container(backend, runner, conf, host, need, tag,
                            _on_start(db, host.id, tag, "restart_ct", calls), RebootFns(),
                            time.sleep, time.monotonic)  # fmt: skip
    print("LAB-OBSERVED", res.outcome, res.all_checks_ran, _steps(res))
    assert calls == [tag], calls
    assert (res.outcome, res.all_checks_ran, res.host_hold) == ("passed", True, False), _steps(res)
    names = {n: ok for n, ok, _ in _steps(res)}
    assert names.get("restart container") is True and names.get("back up") is True, names
    wait_ssh(runner)
    assert _sh(runner, list(IDENTITY_ARGV)) != init0, "the container's init did not change"
    assert _sh(runner, ["systemctl", "is-active", "--", unit]) == "active", f"{unit} not active"


def _wait_kernel(runner, kernel: str, old_boot: str) -> str:
    """Wait for a new boot running ``kernel``; returns what it runs at the deadline or then."""
    deadline = time.monotonic() + BOOT_WAIT_S
    last = "no answer yet"
    while time.monotonic() < deadline:
        time.sleep(10)
        try:
            f = boot_facts(runner, kernel=False)
        except Exception as e:  # noqa: BLE001 - rebooting: keep waiting
            last = type(e).__name__
            continue
        last = f"running {f.running}"
        if f.boot_id != old_boot:
            return f.running
    pytest.fail(f"no new boot within {BOOT_WAIT_S:g}s (last: {last}); expected {kernel}")


def _reboot(runner) -> None:
    try:
        runner.run(["systemctl", "reboot"], timeout=60.0)
    except TargetUnreachable:
        pass  # the connection dropped: sent


@pytest.mark.skipif(not lab_env_set((*NET_VARS, *VM_VARS)), reason="AHF_LAB_VM_* not set")
def test_reboot_lab(tmp_path):
    vmid = checked_vmid("AHF_LAB_VM_VMID")
    old, new = os.environ["AHF_LAB_VM_OLD_KERNEL"], os.environ["AHF_LAB_VM_NEW_KERNEL"]
    kh = Path(os.environ["AHF_LAB_VM_KNOWN_HOSTS"])
    key = Path(os.environ.get("AHF_LAB_VM_KEY") or os.environ["AHF_LAB_KEY"])
    _, db, conf = lab_config(tmp_path / "vm",
                             lab_doc("labvm", os.environ["AHF_LAB_VM_HOST"], vmid, "qemu", "none"))  # fmt: skip
    host = conf.hosts[0]
    runner = SshRunner(host, key, kh)
    prove_guest(conf, host, runner, Path(os.environ["AHF_LAB_PVE_SECRETS_DIR"]), kh)
    f0 = boot_facts(runner)
    assert f0.newest == new, f"newest installed kernel is {f0.newest}, expected {new}"
    installed = _sh(runner, ["linux-version", "list"]).split()
    assert old in installed and old != new, f"{old} is not installed: {installed}"
    g = read_grub(runner)
    assert g.cfg is not None and g.next_entry, f"GRUB next_entry not usable: {g.why}"
    entry = fallback_entry(g.cfg, old)
    assert entry, f"no version-specific GRUB entry boots {old}"
    observed: dict[str, object] = {"entry": entry, "start": f0.running}

    def body() -> None:
        # 1. boot the older kernel once.
        f = boot_facts(runner)
        if f.running != old:
            _sh(runner, ["grub-reboot", entry])
            _reboot(runner)
            got = _wait_kernel(runner, old, f.boot_id)
            assert got == old, f"grub-reboot {entry}: booted {got}, expected {old}"
        f = boot_facts(runner)
        assert (f.running, f.newest) == (old, new), f

        # 2. the reboot change boots the newest kernel and verifies.
        need = reboot_need(host, f, (), (), False, False)
        assert need is not None and need.kind == "reboot", need
        assert any("is not the newest installed" in r for r in need.reasons), need.reasons
        tag, calls = new_tag("vm"), []
        res = reboot_host(runner, conf, host, need, tag,
                          _on_start(db, host.id, tag, "reboot", calls), RebootFns(),
                          time.sleep, time.monotonic)  # fmt: skip
        observed["change"] = (res.outcome, res.all_checks_ran, _steps(res))
        assert calls == [tag], calls
        got = (res.outcome, res.all_checks_ran, res.host_hold)
        assert got == ("passed", True, False), _steps(res)

        # 3. the newest kernel runs.
        assert _sh(runner, ["uname", "-r"]) == new

    def restore() -> list[str]:
        errors: list[str] = []
        try:
            wait_ssh(runner, BOOT_WAIT_S)
            _sh(runner, ["grub-editenv", "/boot/grub/grubenv", "unset", "next_entry"])
            f = boot_facts(runner, kernel=False)
            if f.running != new:
                _reboot(runner)
                if (got := _wait_kernel(runner, new, f.boot_id)) != new:
                    errors.append(f"restore boot: running {got}, expected {new}")
        except (Exception, pytest.fail.Exception) as e:  # noqa: BLE001 - report, never lose it
            errors.append(f"restore: {type(e).__name__}: {e}")
        return errors

    _body_then_restore(body, restore)
    print("LAB-OBSERVED", observed)
    assert _sh(runner, ["uname", "-r"]) == new
