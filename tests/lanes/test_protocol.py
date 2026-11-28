# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Plan 4 task 5: the lane protocol, and lane code that never finds a step by position."""

from __future__ import annotations

import re
from pathlib import Path

import autohotfix.lanes as lanes_pkg


def test_no_lane_code_identifies_a_step_by_its_position():
    """Global constraint: each lane reports refusals through its Decision or a named field,
    never `steps[-1]`."""
    root = Path(lanes_pkg.__file__).parent
    files = sorted(root.rglob("*.py"))
    assert len(files) > 5  # positive control: the walk found the lane modules
    hits = [
        f"{p.relative_to(root)}:{i}"
        for p in files
        for i, line in enumerate(p.read_text().splitlines(), 1)
        if re.search(r"steps\s*\[\s*-\s*1\s*\]", line)
    ]
    assert hits == []


def test_pip_lane_satisfies_the_protocol():
    from autohotfix.engine.decide import Change, Decision
    from autohotfix.lanes.pip import PIP_LANE
    from autohotfix.lanes.protocol import Lane
    from autohotfix.versions.scheme import PEP440

    lane: Lane = PIP_LANE
    assert (lane.kind, lane.scheme) == ("pip", PEP440)
    for meth in ("preview", "apply", "rollback", "changed_names"):
        assert callable(getattr(lane, meth))
    d = Decision(
        "apply",
        "ok",
        None,
        (
            Change("Example_Pkg", "1.0", "1.1"),
            Change("same", "2.0", "2.0.0"),
            Change("x", None, "1"),
        ),
    )
    assert lane.changed_names(d) == frozenset({"example-pkg", "x"})
    assert lane.changed_names(None) == frozenset()


def test_rollback_result_lives_in_lanes_result():
    from autohotfix.lanes import result

    assert result.RollbackResult(True, True, ()).ok is True


def test_both_lanes_offer_direct_installed_and_inventory_failed_carries_its_reason():
    from autohotfix.lanes.npm import NPM_LANE
    from autohotfix.lanes.pip import PIP_LANE
    from autohotfix.lanes.protocol import InventoryFailed, Lane

    for lane in (PIP_LANE, NPM_LANE):
        checked: Lane = lane
        assert callable(checked.direct_installed)
    e = InventoryFailed("lock unreadable")
    assert (e.reason, str(e)) == ("lock unreadable", "lock unreadable")


def test_lanes_declare_osv_ecosystem():
    """Decision 0064 r1: the ecosystem name OSV uses for each lane."""
    from autohotfix.lanes.npm import NPM_LANE
    from autohotfix.lanes.pip import PIP_LANE

    assert (PIP_LANE.osv_ecosystem, NPM_LANE.osv_ecosystem) == ("PyPI", "npm")
