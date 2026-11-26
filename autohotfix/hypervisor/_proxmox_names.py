# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Strict checks on every name and id that reaches a Proxmox path (decisions 0043, 0048, 0051)."""

import re

from autohotfix.hypervisor.base import HvFailed

_SNAP = re.compile(r"autohotfix-\d{8}-\d{4}-[0-9a-f]{8}")
_STORAGE = re.compile(r"[A-Za-z][A-Za-z0-9._-]{0,62}")
_NODE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,62}")
_DIR_EXT = r"(tar\.zst|tar\.gz|tar\.lzo|tar|vma\.zst|vma\.gz|vma\.lzo|vma)"
NOTES_PREFIX = "notes:"


def snapshot_name(name: object) -> str:
    if not isinstance(name, str) or not _SNAP.fullmatch(name):
        raise HvFailed(f"refusing snapshot name {name!r}: not an autohotfix snapshot name")
    return name


def storage_id(s: object) -> str:
    if not isinstance(s, str) or not _STORAGE.fullmatch(s):
        raise HvFailed(f"refusing storage id {s!r}")
    return s


def node_name(s: object) -> str:
    if not isinstance(s, str) or not _NODE.fullmatch(s):
        raise HvFailed(f"refusing node name {s!r}")
    return s


def volid(v: object, storage: str, vmid: int) -> str:
    """A backup volid of THIS guest on THIS storage, in one of the two shapes Proxmox writes."""
    pre = re.escape(storage) + ":backup/"
    dir_form = rf"{pre}vzdump-(lxc|qemu)-{vmid}-\d{{4}}_\d\d_\d\d-\d\d_\d\d_\d\d\.{_DIR_EXT}"
    pbs_form = rf"{pre}(ct|vm)/{vmid}/\d{{4}}-\d\d-\d\dT\d\d:\d\d:\d\dZ"
    if not isinstance(v, str) or not (re.fullmatch(dir_form, v) or re.fullmatch(pbs_form, v)):
        raise HvFailed(f"refusing backup volid {v!r}: not a backup of guest {vmid} on {storage}")
    return v


def notes(text: object) -> str:
    """The marker stored in the backup notes; it must come back byte for byte."""
    if not isinstance(text, str) or not text or any(x in text for x in ("{{", "\\", "\n", "\r")):
        raise HvFailed("backup description must be non-empty, one line, without '{{' or backslash")
    return text
