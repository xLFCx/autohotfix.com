# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Which OSV `fixed` version applies to the installed version, and the smallest release that
reaches it (decision 0064 rule 4, decision 0065 rule 3).

Pure, stdlib only. Every doubt resolves toward "no known fix": a range or entry that is
malformed, unparseable, of an unread type or for another package contributes nothing, and
never raises. The OSV document is shared across the pass and is only read here.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Any

from autohotfix.cve import Vuln
from autohotfix.registry.pypi import ReleaseInfo
from autohotfix.versions.scheme import Scheme

_READ = ("ECOSYSTEM", "SEMVER")
_KINDS = ("introduced", "fixed", "last_affected")
# At one version a fix closes the old interval before an introduction opens the next.
_ORDER = {"fixed": 0, "last_affected": 1, "introduced": 2}
_NO_FIX = object()


class _Bad(Exception):
    """A range that cannot be read: it is dropped, never answered."""


def _events(raw: Any, scheme: Scheme) -> list[tuple[Any, int, str, str]]:
    if not isinstance(raw, list):
        raise _Bad
    out = []
    for e in raw:
        if not isinstance(e, dict) or len(e) != 1:
            raise _Bad
        ((kind, val),) = e.items()
        if kind not in _KINDS or not isinstance(val, str):
            raise _Bad
        if kind == "introduced" and val == "0":
            key: Any = (0, None)  # lower than every version, and not parsed
        else:
            try:
                key = (1, scheme.parse(val))
            except (ValueError, TypeError):
                raise _Bad from None
        out.append((key, _ORDER[kind], kind, val))
    out.sort(key=lambda t: (t[0], t[1]))
    return out


def _range_fix(raw: Any, have: Any, scheme: Scheme) -> Any:
    """The fix of the interval holding `have`: a version string, `_NO_FIX` (affected, nothing
    fixes it), or None (not inside any interval)."""
    start: Any = None
    for key, _, kind, val in _events(raw, scheme):
        if kind == "introduced":
            if start is None:
                start = key
            continue
        if start is None:
            continue  # a close with nothing open says nothing
        if start != (0, None) and key[0] == 1 and not key[1] > start[1]:
            raise _Bad  # an interval that ends at or before its start
        above = start == (0, None) or have >= start[1]
        if kind == "fixed" and above and have < key[1]:
            return val
        if kind == "last_affected" and above and have <= key[1]:
            return _NO_FIX
        start = None
    if start is not None and (start == (0, None) or have >= start[1]):
        return _NO_FIX  # open-ended interval
    return None


def _package_matches(entry: Any, ecosystem: str, name: str, scheme: Scheme) -> bool:
    pkg = entry.get("package") if isinstance(entry, dict) else None
    if not isinstance(pkg, dict) or pkg.get("ecosystem") != ecosystem:
        return False
    n = pkg.get("name")
    if not isinstance(n, str):
        return False
    try:
        return scheme.normalize_name(n) == scheme.normalize_name(name)
    except (ValueError, TypeError):
        return False


def _scan(
    v: Vuln, ecosystem: str, name: str, have: Any, scheme: Scheme
) -> tuple[bool, bool, list[str]]:
    """(unreadable, unfixed, fixes) over the ranges that name this package.

    unreadable: a matching ECOSYSTEM/SEMVER range could not be read (decision 0064 rule 4: a
    version that does not parse means no known fix). unfixed: an interval holding `have` has no
    fix. fixes: the fixes of the intervals holding `have`. Other packages and range types
    (GIT) are skipped. An entry whose package cannot be read cannot be matched: skipped.
    """
    entries = v.doc.get("affected") if isinstance(v.doc, dict) else None
    bad = unfixed = False
    found: list[str] = []
    if not isinstance(entries, list):
        return bad, unfixed, found
    for entry in entries:
        if not _package_matches(entry, ecosystem, name, scheme):
            continue
        ranges = entry.get("ranges")
        if not isinstance(ranges, list):
            bad = True
            continue
        for r in ranges:
            if not isinstance(r, dict):
                bad = True
                continue
            if r.get("type") not in _READ:
                continue
            try:
                res = _range_fix(r.get("events"), have, scheme)
            except _Bad:
                bad = True
                continue
            if res is _NO_FIX:
                unfixed = True
            elif res is not None:
                found.append(res)
    return bad, unfixed, found


def fix_for(v: Vuln, ecosystem: str, name: str, installed: str, scheme: Scheme) -> str | None:
    """The version that fixes `v` for the installed version, or None (decision 0064 rule 4).

    Only ECOSYSTEM and SEMVER ranges of entries for this package are read. None whenever
    anything is in doubt: an unreadable range for this package (even beside a readable fix), or
    an interval holding the installed version with no fix (last_affected, or open). Several
    fixes (several entries) resolve to the highest, which clears all of them.
    """
    try:
        have = scheme.parse(installed)
        bad, unfixed, found = _scan(v, ecosystem, name, have, scheme)
        if bad or unfixed or not found:
            return None
        return max(found, key=scheme.parse)
    except (ValueError, TypeError):
        return None


def still_affected(
    vulns: Sequence[Vuln], ecosystem: str, name: str, version: str, scheme: Scheme
) -> tuple[Vuln, ...]:
    """The vulns whose ranges still hold `version` (decision 0065 rule 3). An unreadable
    matching range, or a version that does not parse, counts as affected: fail safe."""
    try:
        have = scheme.parse(version)
    except (ValueError, TypeError):
        return tuple(vulns)
    out = []
    for v in vulns:
        try:
            bad, unfixed, found = _scan(v, ecosystem, name, have, scheme)
        except (ValueError, TypeError):
            bad = True
        if bad or unfixed or found:
            out.append(v)
    return tuple(out)


def need(
    vulns: tuple[Vuln, ...], ecosystem: str, name: str, installed: str, scheme: Scheme
) -> tuple[str | None, tuple[Vuln, ...]]:
    """(the version that fixes every vulnerability with a known fix, those with none)."""
    fixed: list[tuple[Any, str]] = []
    unfixed: list[Vuln] = []
    for v in vulns:
        f = fix_for(v, ecosystem, name, installed, scheme)
        if f is None:
            unfixed.append(v)
        else:
            fixed.append((scheme.parse(f), f))
    top = max(fixed, key=lambda t: t[0])[1] if fixed else None
    return top, tuple(unfixed)


def fixes(vulns: Sequence[Vuln], ecosystem: str, name: str, target: str, scheme: Scheme) -> bool:
    """True when `vulns` (the ones with a known fix; need() lists the others) is not empty and
    none of them still affects `target` (decision 0065 rule 3)."""
    return bool(vulns) and not still_affected(vulns, ecosystem, name, target, scheme)


def smallest_fix(
    installed: str,
    releases: Sequence[ReleaseInfo],
    scheme: Scheme,
    now: datetime,
    min_age_h: int,
    need: str,
    vulns: Sequence[Vuln],
    ecosystem: str,
    name: str,
) -> tuple[str | None, tuple[str, datetime] | None, str | None]:
    """(ripe, young, major) for decision 0065 rule 3.

    ripe: the smallest same-major, final, unyanked release >= need at least `min_age_h` old.
    young: with no ripe, the smallest such release still under the floor, and when it ripens.
    A candidate that any of `vulns` (those with a known fix) still affects is skipped.
    major: with neither, the smallest major-bump release >= need (reported, never automatic).
    """
    try:
        have = scheme.parse(installed)
        goal = scheme.parse(need)
    except (ValueError, TypeError):
        return None, None, None
    floor = timedelta(hours=min_age_h)
    cands: list[tuple[Any, ReleaseInfo]] = []
    for r in releases:
        if r.yanked or r.published_at is None:
            continue
        try:
            pv = scheme.parse(r.version)
        except (ValueError, TypeError):
            continue
        if scheme.is_prerelease(pv) or pv < goal or not pv > have:
            continue
        if still_affected(vulns, ecosystem, name, r.version, scheme):
            continue
        cands.append((pv, r))
    cands.sort(key=lambda c: c[0])
    same = [c for c in cands if not scheme.is_major_bump(have, c[0])]
    for _, r in same:
        if now - r.published_at >= floor:  # type: ignore[operator]
            return r.version, None, None
    if same:
        r = same[0][1]
        return None, (r.version, r.published_at + floor), None  # type: ignore[operator]
    major = next((r.version for _, r in cands), None)
    return None, None, major
