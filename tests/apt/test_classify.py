# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Classifying apt upgrades (decisions 0035 and 0036)."""

from __future__ import annotations

import pytest

from autohotfix.apt.classify import classify, is_risky_name
from autohotfix.apt.parse import AptUpgrade


def up(name: str, origin: str = "Debian:12/stable") -> AptUpgrade:
    return AptUpgrade(name, "1.0-1", "1.0-2", "amd64", origin)


def cl(name: str, *, exclude=(), origins_off=(), pve_node=False, origin="Debian:12/stable") -> str:
    return classify(up(name, origin), exclude=exclude, origins_off=origins_off, pve_node=pve_node)


@pytest.mark.parametrize(
    "name",
    [
        "linux-image-6.1.0-28-amd64",
        "linux-modules-6.8.0-1-generic",
        "linux-headers-6.1.0-28-amd64",
        "linux-generic-hwe-22.04",
        "linux-virtual",
        "linux-signed-image-6.1",
        "pve-kernel-6.5.13-1-pve",
        "proxmox-kernel-6.8",
        "grub-efi-amd64",
        "grub2-common",
        "shim-signed",
        "systemd-boot",
        "intel-microcode",
        "amd64-microcode",
        "firmware-misc-nonfree",
    ],
)
def test_0035_kernel_boot_microcode_is_reboot_work(name):
    """decision 0035: never in the automatic set."""
    assert cl(name) == "reboot_work"


def test_0035_reboot_work_beats_exclude_and_origin():
    assert cl("grub-efi-amd64", exclude=("grub*",), origins_off=("Debian",)) == "reboot_work"


def test_0035_pve_packages_only_on_a_pve_node():
    for name in ("proxmox-ve", "pve-manager", "pve-qemu-kvm"):
        assert cl(name, pve_node=True) == "reboot_work"
        assert cl(name, pve_node=False) == "auto"


def test_plain_package_is_auto():
    assert cl("curl") == "auto"
    assert cl("libc6") == "auto"  # risky is a separate question (0036)


def test_exclude_globs_and_exact_names():
    ex = ("examplepkg", "lib*-dev")
    assert cl("examplepkg", exclude=ex) == "excluded"
    assert cl("libfoo-dev", exclude=ex) == "excluded"
    assert cl("examplepkg2", exclude=ex) == "auto"
    assert cl("libfoo", exclude=ex) == "auto"


def test_origins_off_matches_label_of_any_origin():
    assert cl("x-app", origins_off=("Docker CE",), origin="Docker CE:bookworm") == "origin_off"
    assert (
        cl("x-app", origins_off=("Docker CE",), origin="Debian:12/stable, Docker CE:bookworm")
        == "origin_off"
    )
    assert cl("x-app", origins_off=("Docker CE",), origin="Debian:12/stable") == "auto"
    assert cl("x-app", origins_off=("Docker",), origin="Docker CE:bookworm") == "auto"


def test_exclude_wins_over_origin_off():
    assert cl("x-app", exclude=("x-app",), origins_off=("Debian",)) == "excluded"


@pytest.mark.parametrize(
    "name",
    [
        "libc6",
        "libc-bin",
        "libssl3",
        "libssl-dev",
        "openssl",
        "systemd",
        "systemd-sysv",
        "libsystemd0",
        "udev",
        "dbus",
        "dbus-daemon",
        "apache2",
        "apache2-utils",
        "nginx",
        "nginx-common",
        "openssh-server",
    ],
)
def test_0036_risky_names(name):
    """decision 0036: a name that restarts a service on upgrade is risky."""
    assert is_risky_name(name)


@pytest.mark.parametrize("name", ["curl", "openssh-client", "libcurl4", "examplepkg", "libc6-dev"])
def test_0036_ordinary_names_are_not_risky(name):
    assert not is_risky_name(name)


def test_origins_off_matches_each_label_of_a_real_multi_origin():
    origin = "Debian-Security:13/stable-security, Debian:13.8/stable"
    assert cl("x-app", origins_off=("Debian",), origin=origin) == "origin_off"
    assert cl("x-app", origins_off=("Debian-Security",), origin=origin) == "origin_off"
    assert cl("x-app", origins_off=("Other",), origin=origin) == "auto"
