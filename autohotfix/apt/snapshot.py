# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Whole-system package snapshot, so an apply or rollback cannot change anything unseen (decision
0020).

`apply` and `rollback` verify the named packages with `installed()`; this catches the rest:
a package removed, newly installed, or moved by a dependency the install pulled in.
"""

from __future__ import annotations

from collections.abc import Collection

from autohotfix.apt.probe import _QUERY_FORMAT, AptProbeFailed, _run, _text


def snapshot(runner) -> dict[str, str]:
    """name -> 'version<TAB>status' for every package dpkg knows (any status, compared as text)."""
    res = _run(runner, ["dpkg-query", "-W", "-f", _QUERY_FORMAT], "dpkg-query (all packages)",
               read_only=True)  # fmt: skip
    if res.rc != 0:
        raise AptProbeFailed(f"dpkg-query (all packages): rc {res.rc}")
    out: dict[str, str] = {}
    for line in _text(res.stdout).splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) != 3 or not parts[0] or parts[0] in out:
            raise AptProbeFailed(f"dpkg-query (all packages): unreadable row {line!r}")
        status = parts[2].strip()
        if status[1:2] == "n":  # not-installed (un, pn, ...): dpkg adds/drops these freely
            continue
        out[parts[0]] = f"{parts[1]}\t{status}"
    if not out:
        raise AptProbeFailed("dpkg-query (all packages): empty listing")
    return out


def diff(before: dict[str, str], after: dict[str, str], skip: Collection[str]) -> list[str]:
    """Packages outside `skip` that were added, removed or changed."""
    skipped = set(skip)
    found = []
    for n in sorted((set(before) | set(after)) - skipped):
        if n not in after:
            found.append(f"{n} removed")
        elif n not in before:
            found.append(f"{n} newly installed")
        elif before[n] != after[n]:
            found.append(f"{n} changed")
    return found


def describe(found: list[str]) -> str:
    return "; ".join(found)


def skip_names(pairs) -> set[str]:
    """Names a change set may legitimately move: bare, and native multiarch `name:arch`."""
    out: set[str] = set()
    for name, arch in pairs:
        bare = name.partition(":")[0]
        out |= {name, bare}
        if arch:
            out.add(f"{bare}:{arch}")
    return out
