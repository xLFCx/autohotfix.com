# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Reading what the GRUB fallback needs (autohotfix/reboot/grub_read.py, decisions 0028,
0049): fixed argv lists; missing pieces are "not supported", a probe that could not run is
`BootProbeFailed` (decision 0021)."""

from __future__ import annotations

import pytest

from autohotfix.reboot.facts import BootProbeFailed
from autohotfix.reboot.grub_read import (
    GRUB_CFG,
    GRUB_ENV,
    GRUB_REBOOT_BIN,
    PROXMOX_BOOT,
    SYSTEMD_BOOT,
    GrubView,
    read_grub,
)
from autohotfix.target.runner import FakeRunner, Result, TargetUnreachable


def _r(rc=0, out=b"", err=b"", **kw):
    return Result(rc, out, err, **kw)


# not booted by systemd-boot, no proxmox-boot-tool: the host boots through /boot/grub
BOOT = [(SYSTEMD_BOOT, None, _r(1)), (PROXMOX_BOOT, None, _r(1))]


def test_supported_reads_three_fixed_probes():
    """decision 0049 rule 7: grub.cfg, grub-reboot and a grubenv grub-editenv can list."""
    r = FakeRunner([*BOOT, (GRUB_CFG, None, _r(out=b"cfg")), (GRUB_REBOOT_BIN, None, _r()),
                    (GRUB_ENV, None, _r(out=b"saved_entry=0\n"))])  # fmt: skip
    assert read_grub(r) == GrubView("cfg", True, "")
    r.assert_done()


@pytest.mark.parametrize("script,why", [
    ([(GRUB_CFG, None, _r(1, err=b"cat: /boot/grub/grub.cfg: No such file or directory"))],
     "no /boot/grub/grub.cfg"),
    ([(GRUB_CFG, None, _r(out=b"cfg")), (GRUB_REBOOT_BIN, None, _r(1))],
     "grub-reboot is not installed"),
    ([(GRUB_CFG, None, _r(out=b"cfg")), (GRUB_REBOOT_BIN, None, _r()), (GRUB_ENV, None, _r(1))],
     "no usable /boot/grub/grubenv"),
])  # fmt: skip
def test_missing_piece_is_not_supported(script, why):
    """decision 0049 rule 7: a missing piece is "not supported" (needs_you), never a write."""
    g = read_grub(FakeRunner(BOOT + script))
    assert (g.next_entry, g.why) == (False, why)


@pytest.mark.parametrize("outcome", [
    TargetUnreachable("web1", "closed"), _r(124, timed_out=True),
    _r(1, err=b"cat: /boot/grub/grub.cfg: Permission denied"), _r(2),
])  # fmt: skip
def test_could_not_look_raises(outcome):
    """decision 0021: unreachable, timed out, permission denied: BootProbeFailed."""
    with pytest.raises(BootProbeFailed):
        read_grub(FakeRunner([*BOOT, (GRUB_CFG, None, outcome)]))


def test_boot_probes_are_fixed_test_e():
    """decision 0043: fixed argv lists, the systemd-boot EFI variable and proxmox-boot-tool."""
    var = "/sys/firmware/efi/efivars/LoaderInfo-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
    assert SYSTEMD_BOOT == ["test", "-e", var]
    assert PROXMOX_BOOT == ["test", "-e", "/etc/kernel/proxmox-boot-uuids"]


def test_systemd_boot_host_is_not_supported():
    """decision 0049 rule 7: a host booted by systemd-boot may keep a leftover grub.cfg and
    grub-reboot; GRUB's next_entry would do nothing there: no fallback, nothing else read."""
    g = read_grub(FakeRunner([(SYSTEMD_BOOT, None, _r(0))]))
    assert g.next_entry is False and "systemd-boot" in g.why


def test_proxmox_boot_tool_host_is_not_supported():
    """decision 0049 rule 7: a host booted through proxmox-boot-tool (its ESPs, not
    /boot/grub): no fallback."""
    g = read_grub(FakeRunner([(SYSTEMD_BOOT, None, _r(1)), (PROXMOX_BOOT, None, _r(0))]))
    assert g.next_entry is False and "proxmox-boot-tool" in g.why


@pytest.mark.parametrize("i", [0, 1])
def test_boot_probe_that_cannot_run_refuses(i):
    """decision 0021: a boot probe that could not run refuses (did_not_run), never a pass."""
    script = [*BOOT[:i], (BOOT[i][0], None, TargetUnreachable("web1", "closed"))]
    with pytest.raises(BootProbeFailed):
        read_grub(FakeRunner(script))
