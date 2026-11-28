# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""PyPI release facts (exists, published time, yanked) from the public JSON API.

published_at is the upload time of the release's NEWEST file (decision 0002): a wheel added
today to an old release is a day-old artifact, so the age floor starts from it. yanked is the
release-level flag, or any file's flag.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from urllib.parse import quote

from autohotfix.registry.fetch import Fetcher, FetchError, NotFound
from autohotfix.versions import InvalidVersion, Version, normalize_name

PYPI_BASE = "https://pypi.org/"  # the registry the about page lists (decision 0068)


class LookupFailed(Exception):
    """The lookup did not run to a verdict. Callers report did-not-run, never a pass."""

    def __init__(self, name: str, version: str, reason: str) -> None:
        super().__init__(f"{name}=={version}: {reason}")
        self.name = name
        self.version = version
        self.reason = reason


@dataclass(frozen=True)
class ReleaseInfo:
    name: str
    version: str
    published_at: datetime | None
    yanked: bool
    exists: bool


def _parse_time(value: object) -> datetime:
    if not isinstance(value, str):
        raise TypeError("upload time missing")
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError("upload time has no timezone")
    return dt


def pypi_release(fetcher: Fetcher, name: str, version: str, timeout: float = 10.0) -> ReleaseInfo:
    try:
        normalize_name(name)
        want = Version.parse(version)
    except (ValueError, InvalidVersion, TypeError) as e:
        raise LookupFailed(str(name), str(version), f"invalid name or version: {e}") from e
    url = f"{PYPI_BASE}pypi/{quote(name, safe='')}/{quote(version, safe='')}/json"
    try:
        body = fetcher.get_json(url, timeout)
    except NotFound:
        return ReleaseInfo(name, version, None, False, False)
    except FetchError as e:
        raise LookupFailed(name, version, f"fetch failed: {e.reason}") from e
    try:
        return _facts(body, name, version, want)
    except LookupFailed:
        raise
    except (ValueError, TypeError, KeyError, InvalidVersion) as e:
        raise LookupFailed(name, version, f"unexpected response: {e}") from e


def _facts(body: object, name: str, version: str, want: Version) -> ReleaseInfo:
    if not isinstance(body, dict):
        raise LookupFailed(name, version, "response is not an object")
    info, urls = body.get("info"), body.get("urls")
    if not isinstance(info, dict) or not isinstance(urls, list):
        raise LookupFailed(name, version, "response missing info or urls")
    got = info.get("version")
    if not isinstance(got, str):
        raise LookupFailed(name, version, "response missing info.version")
    if Version.parse(got) != want:
        raise LookupFailed(name, version, "registry returned a different version")
    if not urls:
        raise LookupFailed(name, version, "no files")
    yanked = info.get("yanked", False)
    if not isinstance(yanked, bool):
        raise LookupFailed(name, version, "info.yanked is not a boolean")
    times = []
    for f in urls:
        if not isinstance(f, dict):
            raise LookupFailed(name, version, "file entry is not an object")
        fy = f.get("yanked", False)
        if not isinstance(fy, bool):
            raise LookupFailed(name, version, "file yanked is not a boolean")
        yanked = yanked or fy
        times.append(_parse_time(f.get("upload_time_iso_8601")))
    return ReleaseInfo(name, version, max(times), yanked, True)
