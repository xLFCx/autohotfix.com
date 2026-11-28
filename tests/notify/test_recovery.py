# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Every alert source has a recovery owner (decision 0061)."""

from __future__ import annotations

from autohotfix.notify import alerts
from autohotfix.notify._recovery import OWNED


def test_every_source_has_recovery_owner():
    """decision 0061: a source without an OWNED entry could never be held back when unread, so
    its keys would read as RECOVERED while the source is down (0021)."""
    assert set(OWNED) == {n for n, _ in alerts.SOURCES}
