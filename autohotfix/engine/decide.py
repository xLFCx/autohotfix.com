# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Pure decision: apply / wait / refuse / hold / held_upstream / did_not_run (decisions
0001-0011, 0081: an upstream pin is `held_upstream`, a host hold stays `hold`).

No I/O and no clock reads: `now` is passed in.

Facts contract: a mapping of (name, version) -> ReleaseInfo | LookupFailed. Keys are
canonicalised (normalised name, parsed version, so 1.2 == 1.2.0); a fact's own name/version
must match its key; one change per package (duplicates are did_not_run).

Every parse, name normalisation and major test goes through `scheme` (default PEP 440, the
pip lane); a scheme's parse errors are ValueError subclasses.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Literal

from autohotfix.registry.pypi import LookupFailed, ReleaseInfo
from autohotfix.versions.scheme import PEP440, Scheme

Verdict = Literal["apply", "wait", "refuse", "hold", "held_upstream", "did_not_run"]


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
    waive_age: bool = False  # decision 0066: skips the 0002 floor only, for one hand-run row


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
    old: Any  # a parsed version of the scheme, or None
    new: Any


def _prepare(
    changes: tuple[Change, ...], s: Scheme
) -> tuple[list[_C], list[str], list[Change], dict[str, list[str]], dict[str, Any]]:
    """Returns (parsed non-no-op changes, unparseable messages, kept changes,
    conflicting versions per duplicated normalised name, no-op name -> version)."""
    good: list[_C] = []
    bad: list[str] = []
    kept: list[Change] = []
    noops: dict[str, Any] = {}
    seen: dict[str, list[str]] = {}
    for c in changes:
        try:
            name = s.normalize_name(c.name)
            new = s.parse(c.new)
            old = None if c.old is None else s.parse(c.old)
        except (ValueError, TypeError):
            bad.append(f"{c.name} ({c.old!r} -> {c.new!r})")
            kept.append(c)
            continue
        seen.setdefault(name, []).append(c.new)
        if old is not None and old == new:
            noops[name] = new
            continue
        good.append(_C(c, name, old, new))
        kept.append(c)
    dups = {n: sorted(v) for n, v in seen.items() if len(v) > 1}
    return good, bad, kept, dups, noops


def _sort_key(c: Change, s: Scheme) -> str:
    try:
        return s.normalize_name(c.name)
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
    scheme: Scheme = PEP440,
) -> Decision:
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    if (
        isinstance(min_age_h, bool)
        or not isinstance(min_age_h, int)
        or min_age_h < 1
        or min_age_h > 8760
    ):
        raise ValueError("min_age_h must be an int in 1..8760")

    s = scheme
    good, bad, kept, dups, noops = _prepare(changes, s)
    out = tuple(sorted(kept, key=lambda c: (_sort_key(c, s), c.new)))

    def d(verdict: Verdict, reason: str, eligible_at: datetime | None = None) -> Decision:
        return Decision(verdict, reason, eligible_at, out)

    if held is not None:  # 0011: any hold, even one without a reason
        return d("hold", held or "held: (no reason given)")
    if blocked_by:
        return d("held_upstream", f"blocked by {blocked_by}")  # 0081: the text is the group key
    named: dict[str, Any] = {}
    try:
        clash: list[str] = []
        for n, v in row.named:
            key = s.normalize_name(n)
            if key in named:
                clash.append(key)
            named[key] = s.parse(v)
    except (ValueError, TypeError):
        return d("did_not_run", "unparseable version or name in the row's named packages")
    if clash:
        return d("did_not_run", f"conflicting named targets for {_names(sorted(set(clash)))}")
    if bad:
        return d("did_not_run", f"unparseable version: {_names(bad)}")
    if dups:
        return d(
            "did_not_run",
            "; ".join(
                f"conflicting changes for {n}: {', '.join(v)}" for n, v in sorted(dups.items())
            ),
        )
    if not good:
        return d("refuse", "nothing to change")
    good.sort(key=lambda c: c.name)

    # Facts are canonicalised: key (normalised name, parsed version).
    view: dict[tuple[str, Any], object] = {}
    try:
        for (fn, fv), fact in facts.items():
            k = (s.normalize_name(fn), s.parse(fv))
            if k in view:
                return d("did_not_run", f"conflicting registry facts for {k[0]}=={k[1]}")
            view[k] = fact
    except (ValueError, TypeError):
        return d("did_not_run", "unparseable key in registry facts")

    # 0004: every needed fact must be present and a real answer.
    missing: list[str] = []
    failed: list[str] = []
    invalid: list[str] = []
    infos: dict[str, ReleaseInfo] = {}
    for c in good:
        f = view.get((c.name, c.new))
        if f is None:
            missing.append(f"{c.name}=={c.new}")
        elif isinstance(f, (ReleaseInfo, LookupFailed)):
            try:
                same = s.normalize_name(f.name) == c.name and s.parse(f.version) == c.new
            except (ValueError, TypeError):
                same = False
            if not same:
                invalid.append(f"{c.name}=={c.new}")
            elif isinstance(f, LookupFailed):
                failed.append(f"{c.name}=={c.new} ({f.reason})")
            else:
                infos[c.name] = f
        else:
            invalid.append(f"{c.name}=={c.new}")
    if failed:
        return d("did_not_run", f"lookup failed: {_names(failed)}")
    if invalid:
        return d("did_not_run", f"registry facts mismatch for {_names(invalid)}")
    if missing:
        return d("did_not_run", f"no registry facts for {_names(missing)}")
    # A flag that is not exactly a bool is never read by truthiness.
    malformed = [
        f"{c.name}=={c.new}"
        for c in good
        if type(infos[c.name].yanked) is not bool or type(infos[c.name].exists) is not bool
    ]
    if malformed:
        return d("did_not_run", f"registry facts malformed for {_names(malformed)}")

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

    # 0001: every named target must actually be installed (or already be there).
    absent = [
        f"resolver did not install {n}, expected {t}"
        for n, t in sorted(named.items())
        if not any(c.name == n and c.new == t for c in good) and noops.get(n) != t
    ]
    if absent:
        return d("refuse", "; ".join(absent))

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
        if c.old is not None and c.name in named and s.is_major_bump(c.old, c.new)
    ]
    if majors and not waivers.allow_major:
        return d("refuse", f"major {_names(majors)}")
    # 0008 (no waiver in v1)
    nested = [
        c.name
        for c in good
        if c.old is not None and c.name not in named and s.is_major_bump(c.old, c.new)
    ]
    if nested:
        return d("refuse", f"nested major {_names(nested)}")

    # 0002
    def _stamp(n: str) -> datetime | None:
        at = infos[n].published_at
        return at if at is not None and at.utcoffset() is not None else None

    no_time = [c.name for c in good if _stamp(c.name) is None]
    if no_time:
        return d("did_not_run", f"no publish time for {_names(no_time)}")
    floor = timedelta(hours=min_age_h)
    young: list[tuple[str, datetime]] = []
    for c in good:
        at = _stamp(c.name)
        assert at is not None
        if now < at + floor and not (waivers.waive_age and c.name in named):  # 0066: named only
            young.append((c.name, at + floor))
    if young:
        eligible = max(t for _, t in young)
        return d(
            "wait",
            f"too new {_names([n for n, _ in young])} (eligible {eligible.isoformat()})",
            eligible,
        )
    return d("apply", "ok")
