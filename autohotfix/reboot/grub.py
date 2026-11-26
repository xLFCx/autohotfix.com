# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The GRUB fallback entry (decisions 0028, 0049). Pure: parses text, does no I/O.

`fallback_entry` reads the text of /boot/grub/grub.cfg and returns the menuentry id path
that `grub-reboot` takes to boot a given kernel once (`<submenu id>><entry id>` when the
entry sits in a submenu). None means there is no fallback: the cfg has no `next_entry`
handling, or no version-specific, non-recovery entry boots that kernel (the version-less
`gnulinux-simple-*` entry boots the newest kernel, so it is never a fallback).
"""

from __future__ import annotations

import re

_ENTRY_RE = re.compile(r"^\s*(menuentry|submenu)\s.*\{\s*$")
_ID_RE = re.compile(r"\$menuentry_id_option\s+'([^']+)'")
_LINUX_RE = re.compile(r"^\s*linux(?:efi|16)?\s+(\S+)")


def _boots(path: str, kernel: str) -> bool:
    base = path.rsplit("/", 1)[-1]
    return base in (f"vmlinuz-{kernel}", f"vmlinux-{kernel}")


def _specific(eid: str, kernel: str) -> bool:
    """A version-specific, non-recovery id. `gnulinux-simple-*` boots the NEWEST kernel."""
    return kernel in eid and "recovery" not in eid and "simple" not in eid


def fallback_entry(grub_cfg: str, kernel: str) -> str | None:
    """The `grub-reboot` entry path booting ``kernel``, or None when it cannot be built."""
    if not kernel or "next_entry" not in grub_cfg:
        return None
    depth = 0
    stack: list[list] = []  # [kind, id, depth_before, booted]
    for line in grub_cfg.splitlines():
        if _ENTRY_RE.match(line):
            m = _ID_RE.search(line)
            stack.append([line.split()[0], m.group(1) if m else None, depth, False])
        elif stack and stack[-1][0] == "menuentry":
            m = _LINUX_RE.match(line)
            if m and _boots(m.group(1), kernel):
                stack[-1][3] = True
        depth += line.count("{") - line.count("}")
        if stack and depth <= stack[-1][2]:
            kind, eid, _, booted = stack.pop()
            if kind == "menuentry" and booted and eid and _specific(eid, kernel):
                ids = [s[1] for s in stack if s[0] == "submenu"]
                if all(ids):
                    return ">".join([*ids, eid])
    return None
