# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Classifying stale units (decision 0037)."""

from __future__ import annotations

import pytest

from autohotfix.config.model import Pickup, Unit
from autohotfix.stale.classify import classify_unit


def unit(name: str, kind: str = "restart") -> Unit:
    return Unit(name, Pickup(kind, None, None), None, ())  # type: ignore[arg-type]


CFG = {
    "ssh.service": unit("ssh.service"),
    "exampleworker.service": unit("exampleworker.service", "never"),
    "pveproxy.service": unit("pveproxy.service"),
}


@pytest.mark.parametrize(
    "name",
    [
        "dbus.service",
        "dbus-broker.service",
        "systemd-logind.service",
        "systemd-networkd.service",
        "networking.service",
        "NetworkManager.service",
        "wg-quick@wg0.service",
        "openvpn@client.service",
        "user@1000.service",
        "getty@tty1.service",
        "serial-getty@ttyS0.service",
        "auditd.service",
    ],
)
def test_core_units_need_a_reboot_even_when_in_config(name):
    """decision 0037: core services mean a reboot instead of a restart."""
    cfg = {name: unit(name)}
    assert classify_unit(name, cfg, False) == "reboot_work"


def test_ssh_in_config_with_restart_is_restart():
    assert classify_unit("ssh.service", CFG, False) == "restart"


@pytest.mark.parametrize("name", ["pveproxy.service", "corosync.service", "ceph-osd@1.service"])
def test_proxmox_units_are_reboot_work_only_on_a_pve_node(name):
    assert classify_unit(name, CFG, True) == "reboot_work"
    assert classify_unit(name, CFG, False) != "reboot_work"


def test_pickup_never_is_never():
    assert classify_unit("exampleworker.service", CFG, False) == "never"


def test_unknown_unit_is_not_in_config():
    assert classify_unit("exampleother.service", CFG, False) == "not_in_config"
