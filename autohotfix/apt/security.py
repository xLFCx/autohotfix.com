# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Label a pending apt upgrade security, regular or unknown, and the priority packages (apt
watch design section 2). Pure."""

from __future__ import annotations

from fnmatch import fnmatchcase
from typing import Literal

Label = Literal["security", "regular", "unknown"]

# Built in, documented, not configurable in 0.1.3.
PRIORITY: tuple[str, ...] = (
    "openssl", "libssl*", "linux-image-*", "linux-signed-*", "grub*", "shim*", "nginx*",
    "postgresql*", "docker*", "containerd*", "openvpn*", "openssh-server", "sudo", "libc6",
)  # fmt: skip


def label(suites: frozenset[str] | None) -> Label:
    """security when ANY offering file's archive or codename ends in `-security` (Debian
    `trixie-security`; Ubuntu `noble-security` is the archive, with the bare codename in
    `n=`, and the same version is also published to `-updates`); unknown when None."""
    if suites is None:
        return "unknown"
    return "security" if any(s.endswith("-security") for s in suites) else "regular"


def is_priority(name: str) -> bool:
    return any(fnmatchcase(name, p) for p in PRIORITY)
