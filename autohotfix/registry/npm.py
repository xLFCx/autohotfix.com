# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""npm release facts (exists, published time, deprecated) from the registry packument.

npm has no yank: a version carrying a non-empty `deprecated` message counts as yanked, so
a deprecated target is refused (decision 0003). published_at is `time[version]`.
"""

from __future__ import annotations

from datetime import datetime

from autohotfix.registry.fetch import Fetcher, FetchError, NotFound
from autohotfix.registry.memo import fields, get_kept
from autohotfix.registry.pypi import LookupFailed, ReleaseInfo, _parse_time
from autohotfix.versions.semver import SemVer, npm_package_name

# Packuments are large; the CLI builds UrllibFetcher(max_bytes=NPM_FETCH_MAX_BYTES) for npm.
NPM_FETCH_MAX_BYTES = 64_000_000
NPM_BASE = "https://registry.npmjs.org/"  # the registry the about page lists (decision 0068)


def packument(fetcher: Fetcher, name: str, timeout: float) -> object:
    """The npm document of a VALIDATED name, cut to what the lookups read."""
    # safe only because the caller validated the name to the npm charset
    return get_kept(fetcher, NPM_BASE + name.replace("/", "%2F"), timeout, _keep)


def _keep(body: object) -> object:
    out = fields(body, ("versions", "time"))
    if isinstance(out, dict) and isinstance(out.get("versions"), dict):
        out["versions"] = {v: fields(e, ("deprecated",)) for v, e in out["versions"].items()}
    return out


def npm_release(fetcher: Fetcher, name: str, version: str, timeout: float = 10.0) -> ReleaseInfo:
    """A bad name (a lock path included) or version is a LookupFailed before any fetch."""
    try:
        npm_package_name(name)
        SemVer.parse(version)
    except (ValueError, TypeError) as e:
        raise LookupFailed(str(name), str(version), f"invalid name or version: {e}") from e
    try:
        body = packument(fetcher, name, timeout)
    except NotFound:
        return ReleaseInfo(name, version, None, False, False)
    except FetchError as e:
        raise LookupFailed(name, version, f"fetch failed: {e.reason}") from e
    try:
        return _facts(body, name, version)
    except LookupFailed:
        raise
    except (ValueError, TypeError, KeyError) as e:
        raise LookupFailed(name, version, f"unexpected response: {e}") from e


def _facts(body: object, name: str, version: str) -> ReleaseInfo:
    if not isinstance(body, dict):
        raise LookupFailed(name, version, "response is not an object")
    versions = body.get("versions")
    if not isinstance(versions, dict):
        raise LookupFailed(name, version, "response missing versions")
    if version not in versions:
        return ReleaseInfo(name, version, None, False, False)
    entry = versions[version]
    if not isinstance(entry, dict):
        raise LookupFailed(name, version, "version entry is not an object")
    deprecated = entry.get("deprecated", "")
    if not isinstance(deprecated, str):
        raise LookupFailed(name, version, "deprecated is not a string")
    times = body.get("time")
    if not isinstance(times, dict):
        raise LookupFailed(name, version, "response missing time")
    published: datetime = _parse_time(times.get(version))
    return ReleaseInfo(name, version, published, bool(deprecated), True)
