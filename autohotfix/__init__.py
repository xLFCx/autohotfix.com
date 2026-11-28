# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""autohotfix: a careful, logged, reversible updater for a small fleet (stdlib only)."""

from importlib.metadata import PackageNotFoundError, version

SOURCE_URL = "https://autohotfix.com/source"  # AGPL source offer; every board page links it
try:
    __version__ = version("autohotfix")
except PackageNotFoundError:  # not installed (a bare checkout): say so, never guess
    __version__ = "0.0.0+unknown"
