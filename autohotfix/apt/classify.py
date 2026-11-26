# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Classify one apt upgrade (decisions 0035 and 0036). Pure."""

from __future__ import annotations

from fnmatch import fnmatchcase
from typing import Literal

from autohotfix.apt.parse import AptUpgrade

Verdict = Literal["auto", "reboot_work", "excluded", "origin_off", "origin_unknown"]

# Decision 0035: kernel, bootloader, microcode, firmware and DKMS modules are reboot work,
# never automatic (DKMS and linux-firmware added 2026-11-25, op).
REBOOT_WORK_PATTERNS: tuple[str, ...] = (
    "linux-image-*", "linux-modules-*", "linux-headers-*", "linux-generic*",
    "linux-virtual*", "linux-signed-*",
    "pve-kernel-*", "proxmox-kernel-*",
    "grub*", "shim*", "systemd-boot*",
    "*-microcode", "firmware-*", "linux-firmware*",
    "dkms", "*-dkms",
)  # fmt: skip
PVE_NODE_PACKAGES: tuple[str, ...] = ("proxmox-ve", "pve-manager", "pve-qemu-kvm")

# Decision 0036: a package of this name class restarts something on upgrade.
RISKY_NAMES: tuple[str, ...] = (
    "libc6", "libc-bin", "libssl*", "openssl", "systemd*", "libsystemd*", "udev",
    "dbus*", "apache2*", "nginx*", "openssh-server",
)  # fmt: skip


def _matches(name: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatchcase(name, p) for p in patterns)


def is_risky_name(name: str) -> bool:
    return _matches(name, RISKY_NAMES)


def classify(
    up: AptUpgrade,
    *,
    exclude: tuple[str, ...],
    origins_off: tuple[str, ...],
    pve_node: bool,
    origins: frozenset[str] | None,
) -> Verdict:
    """0035 first (a safety rule no config can lift), then config exclusions.

    ``origins``: the apt Origin (``o=``) and Label (``l=``) of every package file offering
    the new version (`apt.policy`), None when that could not be read: `origin_unknown`,
    never automatic. An upgrade offered by several files is `origin_off` when ANY of their
    Origins or Labels is switched off: the person said not to take from there.
    """
    if _matches(up.name, REBOOT_WORK_PATTERNS) or (pve_node and up.name in PVE_NODE_PACKAGES):
        return "reboot_work"
    if _matches(up.name, exclude):
        return "excluded"
    if origins is None:
        return "origin_unknown"
    if origins & set(origins_off):
        return "origin_off"
    return "auto"
