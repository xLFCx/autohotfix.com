# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""One snapshot-name rule for every hypervisor backend (decisions 0043, 0048, 0051)."""

import pytest

from autohotfix.hypervisor import _proxmox_names, hyperv, names, vmware
from autohotfix.hypervisor.base import HvFailed

CHECKS = [names.valid_snapshot_name, _proxmox_names.snapshot_name, vmware.snapshot_name,
          hyperv.snapshot_name]  # fmt: skip


@pytest.mark.parametrize("check", CHECKS)
def test_unicode_digits_refused(check):
    """decisions 0043, 0048: only ASCII digits; `\\d` would admit Arabic-Indic or fullwidth ones."""
    assert check("autohotfix-20261126-0300-0a1b2c3d") == "autohotfix-20261126-0300-0a1b2c3d"
    for bad in (
        "autohotfix-\u0662\u0660\u0662\u0666\u0661\u0661\u0662\u0666-0300-0a1b2c3d",
        "autohotfix-20261126-\uff10\uff13\uff10\uff10-0a1b2c3d",
        "autohotfix-20261126-0300-0a1b2c3d\n",
        "autohotfix-20261126-0300-0A1B2C3D",
        None,
    ):
        with pytest.raises(HvFailed, match="not an autohotfix snapshot name"):
            check(bad)


def test_one_shared_pattern():
    """decision 0051: every backend uses the single shared pattern."""
    assert names.SNAPSHOT_NAME_RE.pattern == r"autohotfix-[0-9]{8}-[0-9]{4}-[0-9a-f]{8}"
    for mod in (_proxmox_names, vmware, hyperv):
        assert not hasattr(mod, "_SNAP")
