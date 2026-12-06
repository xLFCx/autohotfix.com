# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Why a host needs a reboot, and its planned reboot row (decisions 0031, 0035, 0049).

`reboot_need` (pure) joins the reasons of one host: pending `reboot_work` apt packages
(0035; only from an install-mode apt plan, decision 0080 r3), `/var/run/reboot-required`, a
running kernel that is not the newest installed, and the stale core units or pid 1 that
plan 6 already found (0037). No reason: no need, no row. A failed apt plan makes the need
did_not_run (its reasons are incomplete) unless the host is known to be in watch mode (ruling
R30: config off, or a mode read that is not install mode), where no package is handed on.

`reboot_row` (pure) turns a need into the host's ONE row (tree and name ``reboot``):
- by host kind: a Proxmox node is `needs_you` with steps (never rebooted by the appliance);
  a Proxmox lxc guest, or a target whose `systemd-detect-virt --container` says it is one,
  is a container restart, and kernel/bootloader packages there are
  `refused` (a container shares its node's kernel); everything else is a reboot;
- by `host.reboot` (0049): never -> refused; ask -> needs_you naming the command; allowed ->
  automatic only inside the reboot window, else outside_window with the next start (the
  phase and the groups are `_run_reboot`, decision 0031).
A reboot or restart needs the host's safety net (0048): no hypervisor block is needs_you.
`plan_reboot` is the runner side: it reads the boot facts (a failed probe is did_not_run).
"""

from __future__ import annotations

import shlex
from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Literal

from autohotfix.apt.preview import AptRow
from autohotfix.config.access import hypervisor_for
from autohotfix.config.model import Config, Host
from autohotfix.config.window import in_window, next_window_start
from autohotfix.engine._run_apt import install_mode
from autohotfix.engine._run_stale import PID1_WHY, STALE
from autohotfix.engine.schedule import RowPlan, Status
from autohotfix.reboot.facts import BootFacts, BootProbeFailed
from autohotfix.state.needs_human import open_needs_human

REBOOT = "reboot"
PKG_REASON = "packages that need a reboot: "
NO_NET = (
    "a reboot needs a safety net: add a hypervisor block (or set pre_risky: none) (decision 0048)"
)


@dataclass(frozen=True)
class RebootNeed:
    host: str
    reasons: tuple[str, ...]
    packages: tuple[AptRow, ...]
    kind: Literal["reboot", "restart_ct", "node_steps", "refused"]
    why: str
    # Ruling R: the boot the need was read on, and the host's last ledger row id when it was
    # handed to the phase; the turn refuses when either moved (a reboot happened meanwhile).
    boot_id: str | None = None
    ledger_id: int | None = None


def _pkg_arg(a: AptRow) -> str:
    return shlex.quote(f"{a.up.qualified}={a.up.new}" if a.up.new else a.up.qualified)


def reboot_need(host: Host, facts: BootFacts, packages: Sequence[AptRow],
                stale_rows: Sequence[RowPlan], pve_node: bool,
                lxc: bool) -> RebootNeed | None:  # fmt: skip
    """The need of one host, or None when nothing asks for a reboot; it carries the boot id
    it was read on (ruling R)."""
    need = _need(host, facts, packages, stale_rows, pve_node, lxc)
    return None if need is None else replace(need, boot_id=facts.boot_id)


def _need(
    host: Host,
    facts: BootFacts,
    packages: Sequence[AptRow],
    stale_rows: Sequence[RowPlan],
    pve_node: bool,
    lxc: bool,
) -> RebootNeed | None:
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
    if lxc:  # every reboot_work package acts on the node, not on the container (ruling L)
        if pkgs:
            other = [r for r in reasons if not r.startswith(PKG_REASON)]
            names = ", ".join(a.up.qualified for a in pkgs)
            why = ("reboot_work packages (kernel, firmware, microcode, dkms) have no effect in a "
                   f"container; exclude them: {names}")  # fmt: skip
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
    if need.kind == "node_steps":  # steps first: they say what a person does, never or not
        return _row(host, "needs_you", need.why)
    if host.reboot == "never":
        return _row(host, "refused", "reboot is never for this host")
    if host.hypervisor is None:
        return _row(host, "needs_you", f"{need.why}; {NO_NET}")
    if host.reboot == "ask":
        cmd = f"autohotfix reboot --host {host.id} --by … --reason …"
        return _row(host, "needs_you", f"{what} needed ({need.why}); run `{cmd}`")
    if not host.windows.reboot:
        why = f"{what} needed ({need.why}); reboot: allowed but no reboot window is configured"
        return _row(host, "needs_you", why)
    if in_window(host.windows, "reboot", now):
        return _row(host, "apply_in_window", f"{what} needed: {need.why} (decision 0049)")
    nxt = _iso(next_window_start(host.windows, "reboot", now))
    return _row(
        host, "outside_window", f"{what} needed: {need.why}; outside the reboot window", nxt
    )


def read_need(ctx, cfg: Config, host: Host, store, st, runner, plan) -> RebootNeed | RowPlan | None:
    """The host's need from the plan's apt and stale reasons and its boot facts; a RowPlan
    when the reasons cannot be read or a needs-human blocks; None when nothing asks for a
    reboot. Shared by the host pass and `autohotfix reboot` (`_cli_reboot`)."""
    if st.stop is not None:
        return _row(host, "did_not_run", st.stop[1])
    if plan.failed:  # the host's state is suspect: read nothing, hand nothing on (0015)
        return _row(host, "did_not_run", "not read: an earlier preview on this host changed "
                    "the target (decision 0015)")  # fmt: skip
    try:
        nh = [n for n in open_needs_human(store) if n.host == host.id and n.tree == REBOOT]
    except Exception as e:  # noqa: BLE001 - cannot prove nothing is open: no more writes
        st.stop = ("did_not_run", f"cannot read the needs-human list: {_exc(e)}")
        return _row(host, "did_not_run", st.stop[1])
    if nh:
        why = (
            f"open needs-human result {nh[-1].tag} since {nh[-1].at}: ack it first (decision 0023)"
        )
        return _row(host, "needs_human", why)
    # Ruling R30: a failed apt plan blocks only where the plan could hand packages on (install
    # mode, or a mode not read); a watch host (config off always is) reboots on its facts alone.
    watch = not host.apt.enabled or (plan.apt_mode is not None and not install_mode(plan.apt_mode))
    if (
        plan.apt is None
        and not watch
        and any(r.tree == "apt" and r.status == "did_not_run" for r in plan.rows)
    ):
        return _row(host, "did_not_run", "apt could not be planned, so the reboot reasons are "
                    "incomplete")  # fmt: skip
    try:
        hv = hypervisor_for(cfg, host.id)
        lxc = hv is not None and hv[1].kind == "proxmox" and hv[0].guest_type == "lxc"
        facts = ctx.reboot.facts(runner, kernel=not lxc)  # a container has no kernel of its own
        lxc = lxc or facts.container  # the target says container: treat it as one (0049)
        if plan.apt is not None:
            pve = plan.apt.pve_node
        elif plan.stale is not None:
            pve = plan.stale.pve_node
        else:
            pve = ctx.stale.pve_node(runner)
    except BootProbeFailed as e:
        return _row(host, "did_not_run", f"boot facts: {e.reason} (decision 0021)")
    except Exception as e:  # noqa: BLE001 - a read that did not complete: did_not_run
        return _row(host, "did_not_run", f"cannot plan the reboot: {_exc(e)}")
    # Ruling R7 (decision 0080 r3): the reboot change INSTALLS the packages it is handed, so
    # only an install-mode plan hands any; in watch mode the host reboots on its facts alone.
    install = plan.apt is not None and host.apt.enabled and install_mode(plan.apt_mode)  # M1
    pkgs = plan.apt.rows if install else ()
    stale = [r for r in plan.rows if r.tree == STALE]
    return reboot_need(host, facts, pkgs, stale, pve, lxc)


def plan_reboot(ctx, cfg: Config, host: Host, store, st, runner, plan, now: datetime) -> None:
    """Add the host's reboot row to its `HostPlan`. `plan.reboot_need` is set ONLY when the
    row is `apply_in_window`: it is the hand-off to the reboot phase (decision 0031). The
    need's key (host, reboot, reboot) is marked seen, so the phase knows how long it has
    waited (decisions 0030, 0049 rule 4); a row that could not read the need keeps it."""
    got = read_need(ctx, cfg, host, store, st, runner, plan)
    key = (host.id, REBOOT, REBOOT)
    if isinstance(got, RowPlan):
        plan.rows.append(got)
        plan.carry_keys.add(key)  # no reading this run: keep the waiting-since (0030)
        return
    if got is None:
        return
    plan.keys.append(key)
    planned = reboot_row(host, got, now)
    plan.rows.append(planned)
    if planned.status == "apply_in_window":
        try:  # ruling R: a reboot recorded after this row moved the ledger past it
            rows = store.ledger(host.id)
        except Exception as e:  # noqa: BLE001 - cannot pin the need: hand nothing on
            why = f"cannot read the ledger to plan the reboot: {_exc(e)}"
            plan.rows[-1] = _row(host, "did_not_run", why)
            return
        plan.reboot_need = replace(got, ledger_id=rows[-1].id if rows else 0)


def _exc(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:300]
