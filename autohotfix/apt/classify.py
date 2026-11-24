# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Classify one apt upgrade (decisions 0035 and 0036). Pure."""

from __future__ import annotations

from fnmatch import fnmatchcase
from typing import Literal

from autohotfix.apt.parse import AptUpgrade

Verdict = Literal["auto", "reboot_work", "excluded", "origin_off"]

# Decision 0035: kernel, bootloader and microcode are reboot work, never automatic.
REBOOT_WORK_PATTERNS: tuple[str, ...] = (
    "linux-image-*", "linux-modules-*", "linux-headers-*", "linux-generic*",
    "linux-virtual*", "linux-signed-*",
    "pve-kernel-*", "proxmox-kernel-*",
    "grub*", "shim*", "systemd-boot*",
    "*-microcode", "firmware-*",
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


def _origin_labels(origin: str) -> set[str]:
    """`Debian:12/stable, Docker CE:bookworm` -> {'Debian', 'Docker CE'}."""
    return {part.strip().split(":", 1)[0] for part in origin.split(",") if part.strip()}


def classify(
    up: AptUpgrade,
    *,
    exclude: tuple[str, ...],
    origins_off: tuple[str, ...],
    pve_node: bool,
) -> Verdict:
    """0035 first (a safety rule no config can lift), then config exclusions.

    An upgrade offered by several origins is `origin_off` when ANY of them is
    switched off: the person said not to take from that origin.
    """
    if _matches(up.name, REBOOT_WORK_PATTERNS) or (pve_node and up.name in PVE_NODE_PACKAGES):
        return "reboot_work"
    if _matches(up.name, exclude):
        return "excluded"
    if _origin_labels(up.origin) & set(origins_off):
        return "origin_off"
    return "auto"
