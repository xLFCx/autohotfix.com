# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Fixtures for the alert tests: a fresh store and an injected ledger clock (decision 0061)."""

from __future__ import annotations

import pytest

from autohotfix.state import store as store_mod
from autohotfix.state.store import Store
from tests.notify._alert_fx import T0


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "s.db")
    yield s
    s.close()


@pytest.fixture
def clock(monkeypatch):
    t = {"now": T0}
    monkeypatch.setattr(store_mod, "_now", lambda: t["now"].isoformat(timespec="microseconds"))
    return t
