# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""autohotfix: a careful, logged, reversible updater for a small fleet (stdlib only)."""

from importlib.metadata import PackageNotFoundError, version

# The AGPL source offer; every board page links it. Each release is a tag there (v0.1.0, ...).
SOURCE_URL = "https://github.com/xLFCx/autohotfix.com"
try:
    __version__ = version("autohotfix")
except PackageNotFoundError:  # not installed (a bare checkout): say so, never guess
    __version__ = "0.0.0+unknown"
