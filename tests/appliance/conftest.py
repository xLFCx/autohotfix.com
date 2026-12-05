# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The appliance's users (`autohotfix`, `nginx`) do not exist on a test machine: every name
resolves to the uid/gid running the tests, so the real fchown calls (to oneself) succeed as any
user, and an owner check that expects "the board" or "root" sees the test's own files. Tests that
assert WHO gets WHAT record names through firstboot's chown seam."""

from __future__ import annotations

import os

import pytest

from autohotfix.appliance import rootio


@pytest.fixture(autouse=True)
def _appliance_ids(monkeypatch):
    monkeypatch.setattr(rootio, "uid_of", lambda user: os.geteuid())
    monkeypatch.setattr(rootio, "gid_of", lambda group: os.getegid())
