# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Pure decision: apply / wait / refuse / hold / did_not_run (decisions 0001-0011).

No I/O and no clock reads: `now` is passed in.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal

from autohotfix.registry.pypi import LookupFailed, ReleaseInfo
from autohotfix.versions import InvalidVersion, Version, is_major_bump, normalize_name

Verdict = Literal["apply", "wait", "refuse", "hold", "did_not_run"]


@dataclass(frozen=True)
class Change:
    name: str
    old: str | None  # None = newly added package
    new: str


@dataclass(frozen=True)
class Row:
    host_id: str
    tree: str
    named: tuple[tuple[str, str], ...]  # (name, target version)


@dataclass(frozen=True)
class Waivers:
    allow_new_packages: bool = False
    allow_major: bool = False


@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    reason: str
    eligible_at: datetime | None
    changes: tuple[Change, ...]


@dataclass(frozen=True)
class _C:
    change: Change
    name: str  # normalised
    old: Version | None
    new: Version


def _parse(v: str) -> Version:
    return Version.parse(v)


def _prepare(changes: tuple[Change, ...]) -> tuple[list[_C], list[str], list[Change]]:
    """Returns (parsed non-no-op changes, unparseable messages, all kept changes)."""
    good: list[_C] = []
    bad: list[str] = []
    kept: list[Change] = []
    for c in changes:
        try:
            name = normalize_name(c.name)
            new = _parse(c.new)
            old = None if c.old is None else _parse(c.old)
        except (ValueError, InvalidVersion, TypeError):
            bad.append(f"{c.name} ({c.old!r} -> {c.new!r})")
            kept.append(c)
            continue
        if old is not None and old == new:
            continue
        good.append(_C(c, name, old, new))
        kept.append(c)
    return good, bad, kept


def _sort_key(c: Change) -> str:
    try:
        return normalize_name(c.name)
    except ValueError:
        return c.name.lower()


def _names(items: list[str]) -> str:
    return ", ".join(sorted(items))


def decide(
    row: Row,
    changes: tuple[Change, ...],
    facts: Mapping[tuple[str, str], ReleaseInfo | LookupFailed],
    now: datetime,
    min_age_h: int,
    waivers: Waivers,
    held: str | None = None,
    blocked_by: str | None = None,
) -> Decision:
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    if isinstance(min_age_h, bool) or not isinstance(min_age_h, int) or min_age_h < 1:
        raise ValueError("min_age_h must be an int >= 1")

    good, bad, kept = _prepare(changes)
    out = tuple(sorted(kept, key=_sort_key))

    def d(verdict: Verdict, reason: str, eligible_at: datetime | None = None) -> Decision:
        return Decision(verdict, reason, eligible_at, out)

    if held:
        return d("hold", held)
    if blocked_by:
        return d("hold", f"blocked by {blocked_by}")
    try:
        named = {normalize_name(n): _parse(v) for n, v in row.named}
    except (ValueError, InvalidVersion, TypeError):
        return d("did_not_run", "unparseable version or name in the row's named packages")
    if bad:
        return d("did_not_run", f"unparseable version: {_names(bad)}")
    if not good:
        return d("refuse", "nothing to change")
    good.sort(key=lambda c: c.name)

    # 0004: every needed fact must be present and a real answer.
    missing: list[str] = []
    failed: list[str] = []
    infos: dict[str, ReleaseInfo] = {}
    for c in good:
        f = facts.get((c.name, str(c.new)))
        if f is None:
            missing.append(f"{c.name}=={c.new}")
        elif isinstance(f, LookupFailed):
            failed.append(f"{c.name}=={c.new} ({f.reason})")
        else:
            infos[c.name] = f
    if failed:
        return d("did_not_run", f"lookup failed: {_names(failed)}")
    if missing:
        return d("did_not_run", f"no registry facts for {_names(missing)}")

    # 0003
    gone = [f"{c.name}=={c.new}" for c in good if not infos[c.name].exists]
    if gone:
        return d("refuse", f"not found {_names(gone)}")
    yanked = [f"{c.name}=={c.new}" for c in good if infos[c.name].yanked]
    if yanked:
        return d("refuse", f"yanked {_names(yanked)}")

    # 0001: a named package must land exactly on its target.
    wrong = [
        f"resolver chose {c.new} for {c.name}, expected {named[c.name]}"
        for c in good
        if c.name in named and named[c.name] != c.new
    ]
    if wrong:
        return d("refuse", "; ".join(wrong))

    # 0005
    down = [c.name for c in good if c.old is not None and c.old > c.new]
    if down:
        return d("refuse", f"downgrade {_names(down)}")
    # 0006
    added = [c.name for c in good if c.old is None]
    if added and not waivers.allow_new_packages:
        return d("refuse", f"adds package {_names(added)}")
    # 0007
    majors = [
        c.name
        for c in good
        if c.old is not None and c.name in named and is_major_bump(c.old, c.new)
    ]
    if majors and not waivers.allow_major:
        return d("refuse", f"major {_names(majors)}")
    # 0008 (no waiver in v1)
    nested = [
        c.name
        for c in good
        if c.old is not None and c.name not in named and is_major_bump(c.old, c.new)
    ]
    if nested:
        return d("refuse", f"nested major {_names(nested)}")

    # 0002
    no_time = [c.name for c in good if infos[c.name].published_at is None]
    if no_time:
        return d("did_not_run", f"no publish time for {_names(no_time)}")
    floor = timedelta(hours=min_age_h)
    young: list[tuple[str, datetime]] = []
    for c in good:
        at = infos[c.name].published_at
        assert at is not None
        if now < at + floor:
            young.append((c.name, at + floor))
    if young:
        eligible = max(t for _, t in young)
        return d(
            "wait",
            f"too new {_names([n for n, _ in young])} (eligible {eligible.isoformat()})",
            eligible,
        )
    return d("apply", "ok")
