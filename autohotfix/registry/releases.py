# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Every release of a package (PyPI and npm), for the target picker (decisions 0001, 0002).

A bad name, a failed fetch or a body of the wrong shape is LookupFailed(name, "*", ...):
the lookup did not run to a verdict, never an empty list. An npm version with no `time`
entry has published_at None (never a candidate); a present but unparseable time fails the
lookup. Bodies can be large.
"""

from __future__ import annotations

from datetime import datetime
from urllib.parse import quote

from autohotfix.registry.fetch import Fetcher, FetchError
from autohotfix.registry.pypi import LookupFailed, ReleaseInfo, _parse_time
from autohotfix.versions import InvalidVersion, Version, normalize_name
from autohotfix.versions.semver import SemVer, npm_package_name


def _get(fetcher: Fetcher, url: str, name: str, timeout: float) -> dict[str, object]:
    try:
        body = fetcher.get_json(url, timeout)
    except FetchError as e:  # NotFound too: a package the caller listed must exist
        raise LookupFailed(name, "*", f"fetch failed: {e.reason}") from e
    if not isinstance(body, dict):
        raise LookupFailed(name, "*", "response is not an object")
    return body


def pypi_releases(fetcher: Fetcher, name: str, timeout: float = 10.0) -> tuple[ReleaseInfo, ...]:
    try:
        norm = normalize_name(name)
    except (ValueError, TypeError) as e:
        raise LookupFailed(str(name), "*", f"invalid name: {e}") from e
    body = _get(fetcher, f"https://pypi.org/pypi/{quote(norm, safe='')}/json", name, timeout)
    releases = body.get("releases")
    if not isinstance(releases, dict):
        raise LookupFailed(name, "*", "response missing releases")
    out = []
    for version, files in releases.items():
        try:
            Version.parse(version)
        except (ValueError, InvalidVersion, TypeError):
            continue  # not a version we can order: never a candidate
        if not isinstance(files, list) or not files:
            continue
        try:
            out.append(_pypi_release(name, version, files))
        except (ValueError, TypeError) as e:
            raise LookupFailed(name, "*", f"unexpected response for {version}: {e}") from e
    return tuple(out)


def _pypi_release(name: str, version: str, files: list[object]) -> ReleaseInfo:
    times: list[datetime] = []
    yanked = True
    for f in files:
        if not isinstance(f, dict):
            raise TypeError("file entry is not an object")
        fy = f.get("yanked", False)
        if not isinstance(fy, bool):
            raise TypeError("file yanked is not a boolean")
        yanked = yanked and fy
        times.append(_parse_time(f.get("upload_time_iso_8601")))
    # newest file, as pypi_release: a wheel added late is a young artifact (decision 0002)
    return ReleaseInfo(name, version, max(times), yanked, True)


def npm_releases(fetcher: Fetcher, name: str, timeout: float = 10.0) -> tuple[ReleaseInfo, ...]:
    try:
        npm_package_name(name)
    except (ValueError, TypeError) as e:
        raise LookupFailed(str(name), "*", f"invalid name: {e}") from e
    # safe only because the name was validated to the npm charset above
    body = _get(fetcher, "https://registry.npmjs.org/" + name.replace("/", "%2F"), name, timeout)
    versions, times = body.get("versions"), body.get("time")
    if not isinstance(versions, dict):
        raise LookupFailed(name, "*", "response missing versions")
    if not isinstance(times, dict):
        raise LookupFailed(name, "*", "response missing time")
    out = []
    for version, entry in versions.items():
        try:
            SemVer.parse(version)
        except (ValueError, TypeError):
            continue
        if not isinstance(entry, dict):
            raise LookupFailed(name, "*", f"version entry {version} is not an object")
        deprecated = entry.get("deprecated", "")
        if not isinstance(deprecated, str):
            raise LookupFailed(name, "*", f"deprecated of {version} is not a string")
        if version not in times:  # final review M1: never a candidate (pick_target skips it)
            out.append(ReleaseInfo(name, version, None, bool(deprecated), True))
            continue
        try:
            published = _parse_time(times[version])  # present but bad: fail closed
        except (ValueError, TypeError) as e:
            raise LookupFailed(name, "*", f"unexpected time for {version}: {e}") from e
        out.append(ReleaseInfo(name, version, published, bool(deprecated), True))
    return tuple(out)
