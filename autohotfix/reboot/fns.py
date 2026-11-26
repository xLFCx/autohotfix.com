# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The ONE reboot seam (ruling M): what the reboot plan (`_run_reboot_plan`) and the reboot
change (`reboot.change`) call on a host. `RunCtx.reboot` holds it; tests inject fakes."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from autohotfix.apt.apply import apply_apt
from autohotfix.apt.rollback import rollback_apt
from autohotfix.lanes.result import LaneResult, RollbackResult
from autohotfix.pickup.probe import UnitState, probe_unit
from autohotfix.pickup.run import PickupResult, run_pickup
from autohotfix.reboot.facts import BootFacts, boot_facts
from autohotfix.reboot.grub_read import GrubView, read_grub
from autohotfix.stale.detect import StaleScan, stale_units


@dataclass(frozen=True)
class RebootFns:
    facts: Callable[..., BootFacts] = boot_facts
    read_grub: Callable[..., GrubView] = read_grub
    apply: Callable[..., LaneResult] = apply_apt
    rollback: Callable[..., RollbackResult] = rollback_apt
    pickup: Callable[..., PickupResult] = run_pickup
    probe: Callable[..., UnitState] = probe_unit
    scan: Callable[..., StaleScan] = stale_units
