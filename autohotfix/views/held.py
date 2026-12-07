# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Held upstream section's groups (decision 0081 r3, r4): pure, no I/O, no clock.

One group per blocker, built from the newest run's `held_upstream` rows and the open package
holds:
- each open package hold is its own group (also with no row yet), keyed by the hold itself;
  a row joins it when its (host, tree, package) is the hold's, or when its why says it would
  pull in that held package on the same host and tree;
- a row blocked by another package's range groups by its lane's "blocked by ..." segment (the
  why up to the first "; ");
- a row with a vulnerability that has no fixed release (`unfixed` not empty) groups per package;
- any other held_upstream row groups by its why up to the first "; ": never dropped.
Sorted: first every group holding a vulnerable row (`vulnerable`, the one test of that, used
by the section, the Hosts dot and the vuln_unfixed alert), then by kind (vulnerable, package
holds, blocked), then most rows first, then the blocker text. Each group lists its rows'
vulnerability ids (`vulns`), so a package hold or a pin never hides one (0081 r3).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Literal

from autohotfix.state.pkg_holds import APT_TREE, PULL_IN, Key, PkgHold, normalize, why

HELD = "held_upstream"
Kind = Literal["vulnerable", "held", "blocked"]
_ORDER: dict[str, int] = {"vulnerable": 0, "held": 1, "blocked": 2}
_BLOCKED = "blocked by "
_PULL = re.compile(rf"(?:\A|; ){re.escape(PULL_IN)} (\S+) \(")
CLEARS_BLOCKED = "by itself when the pin moves"
CLEARS_VULN = "by itself when a fixed release appears"
CLEARS_OTHER = "by itself at the run that no longer finds it"


@dataclass
class Group:
    kind: Kind
    blocker: str
    package: str
    rows: list[dict] = field(default_factory=list)
    holds: list[PkgHold] = field(default_factory=list)
    since: str | None = None
    clears: str = ""
    vulns: list[str] = field(default_factory=list)  # the ids its rows carry, sorted


def vulnerable(r: Mapping) -> bool:
    """The one "is this row vulnerable" test (decision 0081 r3): the row carries a known
    vulnerability, with a fixed release (`vulns`) or without one (`unfixed`)."""
    return bool(r.get("vulns")) or bool(r.get("unfixed"))


def held_vulnerable(r: Mapping) -> bool:
    """A `held_upstream` row that carries a known vulnerability: held, never hidden."""
    return r.get("status") == HELD and vulnerable(r)


def vulnerable_group(g: Group) -> bool:
    return any(vulnerable(r) for r in g.rows)


def _ids(rows: list[dict]) -> list[str]:
    return sorted({i for r in rows for k in ("vulns", "unfixed") for i in r.get(k) or ()})


def clears_held(h: PkgHold) -> str:
    return f"at {h.until.astimezone(UTC):%Y-%m-%d %H:%M} UTC, or Release"


def _same(kind: str | None, a: str, b: str) -> bool:
    """`a` and `b` name the same package in a tree of `kind` (unknown: pip or npm rules)."""
    if kind is not None:
        return normalize(kind, a) == normalize(kind, b)
    return normalize("pip", a) == normalize("pip", b) or a.lower() == b.lower()


def _hold_of(r: dict, holds: Mapping[Key, PkgHold], kinds: Mapping) -> PkgHold | None:
    host, tree = r["host"], r["tree"]
    kind = "apt" if tree == APT_TREE else kinds.get((host, tree))
    names = [r["name"]]
    if (m := _PULL.search(r["why"])) is not None:
        names.append(m[1])
    for (h, t, p), hold in holds.items():
        if h == host and t == tree and any(_same(kind, n, p) for n in names):
            return hold
    return None


def _segment(text: str) -> str:
    return text.split("; ", 1)[0]


def _blocked(text: str) -> str | None:
    return next((s for s in text.split("; ") if s.startswith(_BLOCKED)), None)


def _other(r: dict) -> tuple[Kind, str, str]:
    """A held_upstream row no rule above names: grouped by its why up to the first "; "."""
    seg = _segment(r["why"])
    if r.get("unfixed"):
        return "vulnerable", seg, CLEARS_VULN
    return "blocked", seg, CLEARS_OTHER


def _since(rows: list[dict], seen: Mapping) -> str | None:
    found = [s for r in rows if (s := seen.get((r["host"], r["tree"], r["name"]))) is not None]
    if not found:
        return None
    first: datetime = min(found)
    return first.astimezone(UTC).isoformat(timespec="seconds")


def groups(
    rows: list[dict],
    holds: Mapping[Key, PkgHold],
    seen: Mapping,
    kinds: Mapping[tuple[str, str], str] | None = None,
) -> list[Group]:
    """The groups of `rows` (only their `held_upstream` ones) and `holds`. `seen` maps
    (host, tree, name) to first_seen; `kinds` maps (host, tree) to the tree's kind."""
    kinds = kinds or {}
    out: dict[tuple[str, str], Group] = {}
    by_hold: dict[tuple[str, str, str], Group] = {}
    for h in sorted(holds.values(), key=lambda x: (x.host, x.tree, x.package)):
        g = Group("held", why(h), h.package, holds=[h], clears=clears_held(h))
        by_hold[(h.host, h.tree, h.package)] = out[("held", f"{h.host}\0{h.tree}\0{h.package}")] = g
    for r in rows:
        if r.get("status") != HELD:
            continue
        if (h := _hold_of(r, holds, kinds)) is not None:
            by_hold[(h.host, h.tree, h.package)].rows.append(r)
            continue
        if (b := _blocked(r["why"])) is not None:
            kind, text, clears, pkg = "blocked", b, CLEARS_BLOCKED, ""
        elif r.get("unfixed"):
            text = f"no fixed release of {r['name']} yet"
            kind, clears, pkg = "vulnerable", CLEARS_VULN, r["name"]
        else:
            kind, text, clears = _other(r)
            pkg = ""
        g = out.setdefault((kind, text), Group(kind, text, pkg, clears=clears))
        g.rows.append(r)
    for g in out.values():
        if not g.package:
            g.package = ", ".join(sorted({r["name"] for r in g.rows}))
        g.since = _since(g.rows, seen)
        g.vulns = _ids(g.rows)
    return sorted(
        out.values(),
        key=lambda g: (not vulnerable_group(g), _ORDER[g.kind], -len(g.rows), g.blocker),
    )
