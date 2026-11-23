# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
import urllib.request

import pytest


@pytest.fixture(autouse=True)
def _no_network(request, monkeypatch):
    """Every test except the `urllib`-marked UrllibFetcher unit tests must never open a URL."""
    if request.node.get_closest_marker("urllib"):
        return

    def boom(*a, **k):
        raise AssertionError("urllib.request.urlopen touched in a non-Urllib test")

    monkeypatch.setattr(urllib.request, "urlopen", boom)
    monkeypatch.setattr(urllib.request.OpenerDirector, "open", boom)
