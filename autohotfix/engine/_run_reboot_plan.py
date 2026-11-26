# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Why a host needs a reboot, and its planned reboot row (decisions 0031, 0035, 0049).

`reboot_need` (pure) joins the reasons of one host: pending `reboot_work` apt packages
(0035), `/var/run/reboot-required`, a running kernel that is not the newest installed, and
the stale core units or pid 1 that plan 6 already found (0037). No reason: no need, no row.

`reboot_row` (pure) turns a need into the host's ONE row (tree and name ``reboot``):
- by host kind: a Proxmox node is `needs_you` with steps (never rebooted by the appliance);
  a Proxmox lxc guest is a container restart, and kernel/bootloader packages there are
  `refused` (a container shares its node's kernel); everything else is a reboot;
- by `host.reboot` (0049): never -> refused; ask -> needs_you naming the command; allowed ->
  automatic only inside the reboot window, else outside_window with the next start (the
  phase and the groups are `_run_reboot`, decision 0031).
A reboot or restart needs the host's safety net (0048): no hypervisor block is needs_you.
`plan_reboot` is the runner side: it reads the boot facts (a failed probe is did_not_run).
"""

from __future__ import annotations

import shlex
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from fnmatch import fnmatchcase
from typing import Literal

from autohotfix.apt.preview import AptRow
from autohotfix.config.access import hypervisor_for
from autohotfix.config.model import Config, Host
from autohotfix.config.window import in_window, next_window_start
from autohotfix.engine._run_stale import PID1_WHY, STALE
from autohotfix.engine.schedule import RowPlan, Status
from autohotfix.reboot.facts import BootFacts, BootProbeFailed, boot_facts

REBOOT = "reboot"
PKG_REASON = "packages that need a reboot: "
NO_NET = "a reboot needs a safety net; set hypervisor.pre_risky (decision 0048)"
# Kernel and bootloader packages: no effect inside a container (decision 0049).
KERNEL_PATTERNS = (
    "linux-image-*", "linux-modules-*", "linux-headers-*", "linux-generic*",
    "linux-virtual*", "linux-signed-*", "pve-kernel-*", "proxmox-kernel-*",
    "grub*", "shim*", "systemd-boot*",
)  # fmt: skip


@dataclass(frozen=True)
class RebootFns:
    """The reboot reads `run` calls (`RunCtx.reboot`); tests inject fakes."""

    facts: Callable[..., BootFacts] = boot_facts


@dataclass(frozen=True)
class RebootNeed:
    host: str
    reasons: tuple[str, ...]
    packages: tuple[AptRow, ...]
    kind: Literal["reboot", "restart_ct", "node_steps", "refused"]
    why: str


def _is_kernel(name: str) -> bool:
    return any(fnmatchcase(name, p) for p in KERNEL_PATTERNS)


def _pkg_arg(a: AptRow) -> str:
    return shlex.quote(f"{a.up.qualified}={a.up.new}" if a.up.new else a.up.qualified)


def reboot_need(
    host: Host,
    facts: BootFacts,
    packages: Sequence[AptRow],
    stale_rows: Sequence[RowPlan],
    pve_node: bool,
    lxc: bool,
) -> RebootNeed | None:
    """The need of one host, or None when nothing asks for a reboot."""
    pkgs = tuple(a for a in packages if a.status == "reboot_work")
    pid1 = any(r.status == "reboot_work" and r.why.startswith(PID1_WHY) for r in stale_rows)
    core = [r.name for r in stale_rows if r.status == "reboot_work"
            and not r.why.startswith(PID1_WHY)]  # fmt: skip
    reasons: list[str] = []
    if pkgs:
        reasons.append(PKG_REASON + ", ".join(a.up.qualified for a in pkgs))
    if facts.reboot_required:
        reasons.append("/var/run/reboot-required is present")
    if not lxc and facts.newest is not None and facts.running != facts.newest:
        reasons.append(f"running kernel {facts.running} is not the newest installed "
                       f"({facts.newest})")  # fmt: skip
    if core:
        reasons.append("core services hold deleted libraries: " + ", ".join(core))
    if pid1:
        reasons.append("pid 1 holds a deleted library")
    if not reasons:
        return None
    joined = "; ".join(reasons)
    if pve_node:
        exact = " ".join(_pkg_arg(a) for a in pkgs)
        run = f"apt-get install {exact}; reboot" if exact else "reboot"
        why = f"Proxmox node: migrate or shut down its guests, then run: {run} ({joined})"
        return RebootNeed(host.id, tuple(reasons), pkgs, "node_steps", why)
    if lxc:
        kern = [a for a in pkgs if _is_kernel(a.up.name)]
        if kern:
            other = [r for r in reasons if not r.startswith(PKG_REASON)]
            if extra := [a.up.qualified for a in pkgs if a not in kern]:
                other.insert(0, PKG_REASON + ", ".join(extra))
            names = ", ".join(a.up.qualified for a in kern)
            why = f"kernel packages have no effect in a container; exclude them: {names}"
            if other:
                why += f"; the container would otherwise be restarted for: {'; '.join(other)}"
            return RebootNeed(host.id, tuple(reasons), pkgs, "refused", why)
        return RebootNeed(host.id, tuple(reasons), pkgs, "restart_ct", joined)
    return RebootNeed(host.id, tuple(reasons), pkgs, "reboot", joined)


def _iso(dt: datetime | None) -> str | None:
    return None if dt is None else dt.astimezone(UTC).isoformat(timespec="seconds")


def _row(host: Host, status: Status, why: str, when: str | None = None) -> RowPlan:
    return RowPlan(host.id, REBOOT, REBOOT, None, None, status, why, when)


def reboot_row(host: Host, need: RebootNeed, now: datetime) -> RowPlan:
    """The host's reboot row (decision 0049)."""
    what = "container restart" if need.kind == "restart_ct" else "reboot"
    if need.kind == "refused":
        return _row(host, "refused", need.why)
    if host.reboot == "never":
        return _row(host, "refused", "reboot is never for this host")
    if need.kind == "node_steps":
        return _row(host, "needs_you", need.why)
    if host.hypervisor is None:
        return _row(host, "needs_you", f"{need.why}; {NO_NET}")
    if host.reboot == "ask":
        cmd = f"autohotfix reboot --host {host.id} --by … --reason …"
        return _row(host, "needs_you", f"{what} needed ({need.why}); run `{cmd}`")
    if in_window(host.windows, "reboot", now):
        return _row(host, "apply_in_window", f"{what} needed: {need.why} (decision 0049)")
    nxt = _iso(next_window_start(host.windows, "reboot", now))
    why = f"{what} needed: {need.why}; outside the reboot window"
    return _row(host, "outside_window", why if nxt else f"{why}; none configured", nxt)


def plan_reboot(ctx, cfg: Config, host: Host, runner, plan, now: datetime) -> None:
    """Add the host's reboot row to its `HostPlan`; keep the need in `plan.reboot_need`."""
    try:
        facts = ctx.reboot.facts(runner)
        if plan.apt is not None:
            pve = plan.apt.pve_node
        elif plan.stale is not None:
            pve = plan.stale.pve_node
        else:
            pve = ctx.stale.pve_node(runner)
        hv = hypervisor_for(cfg, host.id)
    except BootProbeFailed as e:
        plan.rows.append(_row(host, "did_not_run", f"boot facts: {e.reason} (decision 0021)"))
        return
    except Exception as e:  # noqa: BLE001 - a read that did not complete: did_not_run
        why = f"cannot plan the reboot: {type(e).__name__}: {e}"[:300]
        plan.rows.append(_row(host, "did_not_run", why))
        return
    lxc = hv is not None and hv[1].kind == "proxmox" and hv[0].guest_type == "lxc"
    pkgs = plan.apt.rows if plan.apt is not None else ()
    stale = [r for r in plan.rows if r.tree == STALE]
    need = reboot_need(host, facts, pkgs, stale, pve, lxc)
    plan.reboot_need = need
    if need is not None:
        plan.rows.append(reboot_row(host, need, now))
