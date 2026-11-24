# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The apt package snapshot reaches the ledger only as a count and a digest."""

from __future__ import annotations

import hashlib
import json

from autohotfix.engine.payload import lane_payload
from autohotfix.lanes.result import LaneResult


def lane(snap):
    return LaneResult("passed", True, None, (), (), (), pkg_snapshot=snap)


def test_full_map_is_not_serialised():
    snap = {"b": "2\tii", "a": "1\tii"}
    out = lane_payload(lane(snap))
    text = hashlib.sha256(b"a\t1\tii\nb\t2\tii\n").hexdigest()
    assert out["pkg_snapshot"] == {"count": 2, "sha256": text}
    assert "2\tii" not in json.dumps(out) and out["artifacts"] == {}


def test_empty_snapshot_is_omitted():
    assert "pkg_snapshot" not in lane_payload(lane({}))
