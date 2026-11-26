# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""What an exact apt change would really change: its closure (decisions 0029, 0035, 0036).

`apt-get install --only-upgrade --no-remove pkg=ver` also upgrades the dependencies apt
needs (libc6-dev pulls libc6, nginx pulls nginx-common), so each change is simulated with
the same options the apply uses, read-only. `change_sets` joins the rows whose simulations
pull each other in; `outside` is what the apply re-checks right before its first write.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from autohotfix.apt.parse import AptParseError, SimResult, parse_simulate
from autohotfix.apt.probe import AptProbeFailed, _lock_check, _run, _spec, _text
from autohotfix.target.runner import Runner

SIM_INSTALL = [
    "apt-get", "--simulate", "-q", "-o", "APT::Get::Show-Versions=1",
    "install", "--only-upgrade", "--no-remove", "--no-install-recommends", "--",
]  # fmt: skip


def simulate_install(runner: Runner, specs: Sequence[str]) -> SimResult:
    """`apt-get --simulate install --only-upgrade --no-remove <name=ver …>` (read-only)."""
    for s in specs:
        name, sep, _ = s.partition("=")
        if not sep:
            raise ValueError(f"invalid package spec {s!r}")
        _spec(name)
    what = "apt-get --simulate install"
    res = _run(runner, [*SIM_INSTALL, *specs], what, timeout=300.0)
    _lock_check(res, what)
    if res.rc != 0:
        raise AptProbeFailed(f"{what}: rc {res.rc}")
    try:
        return parse_simulate(_text(res.stdout), upgrade=False)
    except AptParseError as e:
        raise AptProbeFailed(f"{what}: unreadable output: {e}") from e


def outside(sim: SimResult, planned: dict[str, str]) -> list[str]:
    """What the simulated change does beyond ``planned`` (token -> new version): extra
    upgrades, a planned package at another version or left out, new packages, removals."""
    got = {u.qualified: u.new for u in sim.upgrades}
    found = [f"{t} {v}" for t, v in got.items() if t not in planned]
    found += [f"{t} {got[t]} (planned {v})" for t, v in planned.items() if got.get(t, v) != v]
    found += [f"{t} not upgraded" for t in planned if t not in got]
    found += [f"{t} newly installed" for t in sim.new]
    found += [f"{t} removed" for t in sim.removed]
    return found


class _Sets:
    """Union-find over package tokens."""

    def __init__(self) -> None:
        self.parent: dict[str, str] = {}

    def find(self, t: str) -> str:
        self.parent.setdefault(t, t)
        while self.parent[t] != t:
            self.parent[t] = self.parent[self.parent[t]]
            t = self.parent[t]
        return t

    def join(self, a: str, b: str) -> None:
        self.parent[self.find(a)] = self.find(b)


def change_sets(
    sims: Iterable[tuple[str, SimResult]],
) -> tuple[dict[str, frozenset[str]], dict[str, tuple[str, ...]]]:
    """(token -> its closure-connected set, token -> what its own simulate changes beyond
    itself: pulled-in upgrades, `X newly installed`, `X removed`)."""
    sets = _Sets()
    pulled: dict[str, tuple[str, ...]] = {}
    for tok, sim in sims:
        sets.find(tok)
        extra = [u.qualified for u in sim.upgrades if u.qualified != tok]
        for other in extra:
            sets.join(tok, other)
        more = [f"{t} newly installed" for t in sim.new] + [f"{t} removed" for t in sim.removed]
        pulled[tok] = tuple(extra) + tuple(more)
    groups: dict[str, set[str]] = {}
    for t in list(sets.parent):
        groups.setdefault(sets.find(t), set()).add(t)
    return {t: frozenset(groups[sets.find(t)]) for t in sets.parent}, pulled
