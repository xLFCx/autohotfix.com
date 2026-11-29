# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Read what the GRUB fallback needs (decisions 0028, 0049 rule 7). Read-only, fixed argv.

`next_entry` support is detected from three facts, all needed by `grub-reboot <entry>`:
- `/boot/grub/grub.cfg` is readable and handles `next_entry` (the `${next_entry}` block that
  GRUB's 00_header writes; `fallback_entry` checks the text);
- `/usr/sbin/grub-reboot` exists and is executable (it writes `next_entry` to grubenv);
- `grub-editenv /boot/grub/grubenv list` answers rc 0 (a grubenv GRUB can load and grub-reboot
  can write). `GRUB_DEFAULT=saved` is NOT required: next_entry is read on every boot.
A missing grub.cfg, grub-reboot or grubenv is "not supported" (needs_you, never a write).
First, the host must actually boot through /boot/grub: a host booted by systemd-boot (its
EFI variable `LoaderInfo-<systemd-boot vendor GUID>` exists) or through proxmox-boot-tool
(`/etc/kernel/proxmox-boot-uuids` exists) may keep a leftover grub.cfg and grub-reboot whose
next_entry does nothing at boot: "not supported" too.
A probe that could not run raises `BootProbeFailed` (decision 0021).
"""

from __future__ import annotations

from dataclasses import dataclass

from autohotfix.reboot.facts import BootProbeFailed, _run
from autohotfix.target.runner import Runner

GRUB_CFG = ["cat", "--", "/boot/grub/grub.cfg"]
GRUB_REBOOT_BIN = ["test", "-x", "/usr/sbin/grub-reboot"]
GRUB_ENV = ["grub-editenv", "/boot/grub/grubenv", "list"]
SYSTEMD_BOOT = ["test", "-e",
                ("/sys/firmware/efi/efivars/"
                 "LoaderInfo-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f")]  # fmt: skip
PROXMOX_BOOT = ["test", "-e", "/etc/kernel/proxmox-boot-uuids"]


@dataclass(frozen=True)
class GrubView:
    cfg: str | None  # the grub.cfg text; None when there is none
    next_entry: bool  # grub-reboot and a usable grubenv are present
    why: str  # why next_entry is not supported ("" when it is)


def read_grub(runner: Runner) -> GrubView:
    if _run(runner, SYSTEMD_BOOT, ok=(0, 1)).rc == 0:
        return GrubView(None, False, "the host boots through systemd-boot, not GRUB")
    if _run(runner, PROXMOX_BOOT, ok=(0, 1)).rc == 0:
        return GrubView(None, False, "the host boots through proxmox-boot-tool, not /boot/grub")
    res = _run(runner, GRUB_CFG, ok=(0, 1))
    if res.rc == 1:
        err = res.stderr.decode("utf-8", "replace")
        if "No such file" not in err:  # e.g. permission denied: could not look
            raise BootProbeFailed(f"cat /boot/grub/grub.cfg: rc 1: {err.strip()[:200]}")
        return GrubView(None, False, "no /boot/grub/grub.cfg")
    cfg = res.stdout.decode("utf-8", "replace")
    if _run(runner, GRUB_REBOOT_BIN, ok=(0, 1)).rc != 0:
        return GrubView(cfg, False, "grub-reboot is not installed")
    if _run(runner, GRUB_ENV, ok=(0, 1)).rc != 0:
        return GrubView(cfg, False, "no usable /boot/grub/grubenv")
    return GrubView(cfg, True, "")
