# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
import urllib.request

import pytest


@pytest.fixture(autouse=True)
def _no_network(request, monkeypatch):
    """Everything except the UrllibFetcher unit tests must never touch urlopen."""
    if request.node.get_closest_marker("urllib"):
        return

    def boom(*a, **k):
        raise AssertionError("urllib.request.urlopen touched in a non-Urllib test")

    monkeypatch.setattr(urllib.request, "urlopen", boom)
