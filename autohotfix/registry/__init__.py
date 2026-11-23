# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Registry facts for the release-age floor; a failed lookup is did-not-run, never a pass."""

from autohotfix.registry.fetch import Fetcher, FetchError, NotFound, UrllibFetcher
from autohotfix.registry.pypi import LookupFailed, ReleaseInfo, pypi_release

__all__ = [
    "FetchError",
    "Fetcher",
    "LookupFailed",
    "NotFound",
    "ReleaseInfo",
    "UrllibFetcher",
    "pypi_release",
]
