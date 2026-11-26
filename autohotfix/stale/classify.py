# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Decide what to do with a unit that still runs deleted libraries (decision 0037)."""

from __future__ import annotations

from collections.abc import Mapping
from fnmatch import fnmatchcase
from typing import Literal

from autohotfix.config.model import Unit

Outcome = Literal["restart", "reboot_work", "never", "not_in_config"]

# Core services: restarting them drops the bus, the network, a tunnel or a login session.
CORE = (
    "dbus*",
    "systemd-*",
    "networking.service",
    "NetworkManager*",
    "wg-quick@*",
    "openvpn*",
    "user@*",
    "getty@*",
    "serial-getty@*",
    "auditd.service",
)
PVE = ("pve*", "corosync*", "ceph*")


def _any(name: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatchcase(name, p) for p in patterns)


def classify_unit(unit: str, cfg_units: Mapping[str, Unit], pve_node: bool) -> Outcome:
    if _any(unit, CORE) or (pve_node and _any(unit, PVE)):
        return "reboot_work"
    cfg = cfg_units.get(unit)
    if cfg is None:
        return "not_in_config"
    return "never" if cfg.pickup.kind == "never" else "restart"
