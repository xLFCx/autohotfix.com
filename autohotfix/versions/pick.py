# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Choose the version a package should move to (decisions 0001, 0002, 0005, 0007).

Pure: the caller passes the release list and the clock. The target is an exact version, the
newest same-major release at least `min_age_h` old; never a downgrade, a yank, a prerelease
or a major bump (a major is only reported, for the operator).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from autohotfix.registry.pypi import ReleaseInfo
from autohotfix.versions.scheme import Scheme


@dataclass(frozen=True)
class Pick:
    target: str | None
    newer_waiting: tuple[str, datetime] | None
    major: str | None
    reason: str


def pick_target(
    installed: str,
    releases: Sequence[ReleaseInfo],
    scheme: Scheme,
    now: datetime,
    min_age_h: int,
) -> Pick:
    try:
        have = scheme.parse(installed)
    except (ValueError, TypeError):
        return Pick(None, None, None, f"installed version {installed} does not parse")
    floor = timedelta(hours=min_age_h)
    cands: list[tuple[Any, ReleaseInfo]] = []
    for r in releases:
        if r.yanked or r.published_at is None:
            continue
        try:
            v = scheme.parse(r.version)
        except (ValueError, TypeError):
            continue
        if scheme.is_prerelease(v) or not v > have:
            continue
        cands.append((v, r))
    cands.sort(key=lambda c: c[0])
    same = [c for c in cands if not scheme.is_major_bump(have, c[0])]
    major = next((r.version for v, r in reversed(cands) if scheme.is_major_bump(have, v)), None)
    ripe = [c for c in same if now - c[1].published_at >= floor]  # type: ignore[operator]
    target = ripe[-1] if ripe else None
    young = [c for c in same if now - c[1].published_at < floor]  # type: ignore[operator]
    young = [c for c in young if target is None or c[0] > target[0]]
    waiting = None
    if young:
        r = young[-1][1]
        waiting = (r.version, r.published_at + floor)  # type: ignore[operator]
    if target is not None:
        reason = f"newest same-major release at least {min_age_h} h old"
    elif waiting is not None:
        reason = f"{waiting[0]} is newer but younger than {min_age_h} h"
    elif major is not None:
        reason = f"only a major bump ({major}) is newer; majors are never automatic"
    else:
        reason = "up to date"
    return Pick(target[1].version if target else None, waiting, major, reason)
