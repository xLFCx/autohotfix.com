# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""PyPI release facts (exists, published time, yanked) from the public JSON API.

published_at is the upload time of the release's NEWEST file (decision 0002): a wheel added
today to an old release is a day-old artifact, so the age floor starts from it. yanked is the
release-level flag, or any file's flag. sha256 is every file's published digest: the pip lane
installs only an artifact whose digest is one of them; metadata_sha256 is every wheel's
core-metadata digest, which proves an installed copy came from PyPI (decision 0002, amended
2026-12-05).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import quote

from autohotfix.registry.fetch import Fetcher, FetchError, NotFound
from autohotfix.registry.memo import fields, get_kept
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
    sha256: frozenset[str] = field(default=frozenset(), compare=False)
    # each wheel's core-metadata (PEP 658/714) sha256: an installed METADATA file matches one
    # of them when that copy came from PyPI (0002, amended 2026-12-05, B5 review R1)
    metadata_sha256: frozenset[str] = field(default=frozenset(), compare=False)
    # each file's `Requires-Python`, None = any; only `pypi_releases` fills it (0001)
    requires_python: tuple[str | None, ...] = field(default=(), compare=False)


_SHA256 = re.compile(r"[0-9a-f]{64}")


def _parse_time(value: object) -> datetime:
    if not isinstance(value, str):
        raise TypeError("upload time missing")
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError("upload time has no timezone")
    return dt


def _keep(body: object) -> object:
    out = fields(body, ("info", "urls"))
    if isinstance(out, dict) and "info" in out:
        out["info"] = fields(out["info"], ("version", "yanked"))  # never the long description
    return out


def pypi_release(fetcher: Fetcher, name: str, version: str, timeout: float = 10.0) -> ReleaseInfo:
    try:
        normalize_name(name)
        want = Version.parse(version)
    except (ValueError, InvalidVersion, TypeError) as e:
        raise LookupFailed(str(name), str(version), f"invalid name or version: {e}") from e
    url = f"{PYPI_BASE}pypi/{quote(name, safe='')}/{quote(version, safe='')}/json"
    try:
        body = get_kept(fetcher, url, timeout, _keep)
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
    digests: set[str] = set()
    meta: set[str] = set()
    for f in urls:
        if not isinstance(f, dict):
            raise LookupFailed(name, version, "file entry is not an object")
        fy = f.get("yanked", False)
        if not isinstance(fy, bool):
            raise LookupFailed(name, version, "file yanked is not a boolean")
        yanked = yanked or fy
        times.append(_parse_time(f.get("upload_time_iso_8601")))
        d = f.get("digests")
        h = d.get("sha256") if isinstance(d, dict) else None
        if type(h) is str and _SHA256.fullmatch(h):
            digests.add(h)
        for key in ("core-metadata", "data-dist-info-metadata"):
            cm = f.get(key)
            mh = cm.get("sha256") if isinstance(cm, dict) else None
            if type(mh) is str and _SHA256.fullmatch(mh):
                meta.add(mh)
    return ReleaseInfo(name, version, max(times), yanked, True, frozenset(digests), frozenset(meta))
