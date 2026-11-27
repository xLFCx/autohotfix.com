# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The ONE reboot seam (ruling M): what the reboot plan (`_run_reboot_plan`), the reboot
phase (`_run_reboot`) and the reboot change (`reboot.change`) call on a host. `RunCtx.reboot`
holds it; tests inject fakes. `change` / `restart_ct` are the two changes (looked up when
called: `reboot.change` imports this module); `machine_id` is the appliance's own
`/etc/machine-id` (the self-guard, ruling P)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from autohotfix.apt.apply import apply_apt
from autohotfix.apt.rollback import rollback_apt
from autohotfix.lanes.result import LaneResult, RollbackResult
from autohotfix.pickup.probe import UnitState, probe_unit
from autohotfix.pickup.run import PickupResult, run_pickup
from autohotfix.reboot.copies import missing_copy
from autohotfix.reboot.facts import BootFacts, boot_facts
from autohotfix.reboot.grub_read import GrubView, read_grub
from autohotfix.reboot.selfguard import local_machine_id
from autohotfix.stale.detect import StaleScan, stale_units


def _reboot_host(*a, **k):
    from autohotfix.reboot.change import reboot_host  # looked up when called

    return reboot_host(*a, **k)


def _restart_container(*a, **k):
    from autohotfix.reboot.container import restart_container  # looked up when called

    return restart_container(*a, **k)


@dataclass(frozen=True)
class RebootFns:
    facts: Callable[..., BootFacts] = boot_facts
    read_grub: Callable[..., GrubView] = read_grub
    apply: Callable[..., LaneResult] = apply_apt
    rollback: Callable[..., RollbackResult] = rollback_apt
    pickup: Callable[..., PickupResult] = run_pickup
    probe: Callable[..., UnitState] = probe_unit
    scan: Callable[..., StaleScan] = stale_units
    change: Callable = _reboot_host
    restart_ct: Callable = _restart_container
    machine_id: Callable[[], str] = local_machine_id
    copies: Callable[..., str | None] = missing_copy  # ruling S: the rollback copies exist
