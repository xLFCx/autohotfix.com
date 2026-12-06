# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Which cleared keys must NOT be sent as RECOVERED this pass (decisions 0061, 0063, 0021).

A key missing from the open alerts is only cleared when the source that owns it was read.
When a source raises, `open_alerts` drops its keys and adds `source_failed/<source>`; that
absence means "could not tell" (0021), never "cleared", so every key the source owns is held
back until a pass reads it again. Ownership is by key: `OWNED` maps each source to its exact
keys and key prefixes (a pattern ending in `/` is a prefix). The hold source reads the
needs-human tags to fold a hold into its needs-human alert, so while needs_human is unreadable
`hold/*` is held back too. `covered` adds keys that are still open but reported under another
key this pass (a hold folded into an open needs-human alert, 0061): covered, not cleared.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping

FAILED_PREFIX = "source_failed/"
OWNED: dict[str, tuple[str, ...]] = {
    "needs_human": ("needs_human/",),
    "breaker": ("breaker",),
    "hold": ("hold/",),
    "did_not_run": ("did_not_run/",),
    "apt_security": ("apt_security/",),  # decision 0080 r5
    "apt_unoffered": ("apt_unoffered/",),  # decision 0064 r7 amended, 0080
    "vuln_unfixed": ("vuln_unfixed/",),  # decision 0081 r5
    "no_run": ("no_run",),
    "kill_switch": ("kill_switch",),
    "observe": ("observe/",),
    "vulnerability_lookup": ("vulnerability_lookup",),
    "appliance_address": ("appliance_address/",),  # launch review B3
}
_ALSO = {"needs_human": ("hold/",)}  # hold reads needs_human to fold; unreadable: hold back


def held_back(alerts: Mapping[str, object], covered: Iterable[str] = ()) -> frozenset[str]:
    """The keys and `/`-prefixes whose RECOVERED is held back this pass."""
    pats = set(covered)
    for key in alerts:
        if key.startswith(FAILED_PREFIX):
            name = key[len(FAILED_PREFIX) :]
            pats.update(OWNED.get(name, ()), _ALSO.get(name, ()))
    return frozenset(pats)


def is_held(key: str, pats: frozenset[str]) -> bool:
    return any(key == p or (p.endswith("/") and key.startswith(p)) for p in pats)
