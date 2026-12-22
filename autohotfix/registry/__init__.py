# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Registry facts for the release-age floor; a failed lookup is did-not-run, never a pass."""

from autohotfix.registry.fetch import Fetcher, FetchError, NotFound, UrllibFetcher
from autohotfix.registry.memo import MemoFetcher, fresh
from autohotfix.registry.npm import NPM_FETCH_MAX_BYTES, npm_release
from autohotfix.registry.pypi import LookupFailed, ReleaseInfo, pypi_release
from autohotfix.registry.releases import npm_releases, pypi_releases

__all__ = [
    "NPM_FETCH_MAX_BYTES",
    "FetchError",
    "Fetcher",
    "LookupFailed",
    "MemoFetcher",
    "NotFound",
    "ReleaseInfo",
    "UrllibFetcher",
    "fresh",
    "npm_release",
    "npm_releases",
    "pypi_release",
    "pypi_releases",
]
