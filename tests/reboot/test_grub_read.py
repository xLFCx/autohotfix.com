# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Reading what the GRUB fallback needs (autohotfix/reboot/grub_read.py, decisions 0028,
0049): fixed argv lists; missing pieces are "not supported", a probe that could not run is
`BootProbeFailed` (decision 0021)."""

from __future__ import annotations

import pytest

from autohotfix.reboot.facts import BootProbeFailed
from autohotfix.reboot.grub_read import GRUB_CFG, GRUB_ENV, GRUB_REBOOT_BIN, GrubView, read_grub
from autohotfix.target.runner import FakeRunner, Result, TargetUnreachable


def _r(rc=0, out=b"", err=b"", **kw):
    return Result(rc, out, err, **kw)


def test_supported_reads_three_fixed_probes():
    """decision 0049 rule 7: grub.cfg, grub-reboot and a grubenv grub-editenv can list."""
    r = FakeRunner([(GRUB_CFG, None, _r(out=b"cfg")), (GRUB_REBOOT_BIN, None, _r()),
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
    g = read_grub(FakeRunner(script))
    assert (g.next_entry, g.why) == (False, why)


@pytest.mark.parametrize("outcome", [
    TargetUnreachable("web1", "closed"), _r(124, timed_out=True),
    _r(1, err=b"cat: /boot/grub/grub.cfg: Permission denied"), _r(2),
])  # fmt: skip
def test_could_not_look_raises(outcome):
    """decision 0021: unreachable, timed out, permission denied: BootProbeFailed."""
    with pytest.raises(BootProbeFailed):
        read_grub(FakeRunner([(GRUB_CFG, None, outcome)]))
