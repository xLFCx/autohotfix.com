# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The apt plan for one host: refresh, simulate, classify, check rollback copies (0006, 0028, 0035, 0036).

Everything after the recorded index refresh is read-only, except that a missing rollback
copy may be downloaded into the 0700 save directory (decision 0028). Nothing is installed.
Each candidate's Origin/Label comes from `apt.policy`; each change's closure from
`apt.closure` (C1): rows apt upgrades together form one change set.
`AptBusy` / `AptProbeFailed` propagate unchanged: the caller reports did_not_run for apt.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Literal

from autohotfix.apt.classify import classify, is_risky_name
from autohotfix.apt.closure import change_sets, outside, simulate_install
from autohotfix.apt.parse import AptUpgrade
from autohotfix.apt.policy import candidate_origins
from autohotfix.apt.probe import pve_node, refresh_index, rollback_copy, ships_services, simulate
from autohotfix.config.model import Host
from autohotfix.lanes.result import Step
from autohotfix.target.runner import Runner

Status = Literal[
    "auto", "risky", "reboot_work", "excluded", "origin_off", "origin_unknown", "held_back",
    "deferred", "new", "pulls_in",
]  # fmt: skip
_CANDIDATE = ("auto", "risky")

_WHY = {
    "reboot_work": "kernel/bootloader/microcode: reboot work, not automatic",
    "excluded": "excluded by config",
    "origin_unknown": "origin unknown: apt-cache policy names no Origin or Label for it",
}


@dataclass(frozen=True)
class AptRow:
    up: AptUpgrade
    status: Status
    why: str
    rollback_deb: str | None = None
    # A risky change set of several packages (C1): every member's token, sorted; they are
    # applied together as ONE window change. () = the row is its own change.
    group: tuple[str, ...] = ()
    # The service units the package ships (`dpkg -L`): verified after a risky change (I1).
    units: tuple[str, ...] = ()


@dataclass(frozen=True)
class AptPlan:
    rows: tuple[AptRow, ...]
    refreshed: Step
    pve_node: bool


def _bare(token: str) -> AptUpgrade:
    """A name apt printed without a version pair (held back, deferred, new, removed)."""
    return AptUpgrade(token.partition(":")[0], "", "", "", "", token)


def _risky_why(name: str, units: tuple[str, ...]) -> str:
    if is_risky_name(name):
        return f"{name} is in the risky package class (restarts something on upgrade)"
    return f"{name} ships a service unit ({', '.join(units)})"


def apt_plan(runner: Runner, host: Host) -> AptPlan:
    refreshed = refresh_index(runner)
    node = pve_node(runner)
    sim = simulate(runner)

    if sim.new or sim.removed:
        names = [*sim.new, *sim.removed]
        why = f"upgrade would install/remove packages: {', '.join(names)}"
        rows = [AptRow(u, "new", why) for u in sim.upgrades]
        rows += [AptRow(_bare(n), "new", why) for n in names]
        rows += [AptRow(_bare(n), "held_back", "held back by apt") for n in sim.held_back]
        rows += [
            AptRow(_bare(n), "deferred", "phased update not offered yet") for n in sim.deferred
        ]
        return AptPlan(tuple(rows), refreshed, node)

    origins = candidate_origins(runner, {u.qualified: u.new for u in sim.upgrades})
    verdicts = [
        (u, classify(u, exclude=host.apt.exclude, origins_off=host.apt.origins_off,
                     pve_node=node, origins=origins[u.qualified]))
        for u in sim.upgrades
    ]  # fmt: skip
    auto = [u for u, v in verdicts if v == "auto"]
    ships = ships_services(runner, [u.qualified for u in auto]) if auto else {}

    rows: list[AptRow] = []
    for up, verdict in verdicts:
        if verdict == "origin_off":
            off = sorted((origins[up.qualified] or frozenset()) & set(host.apt.origins_off))
            rows.append(AptRow(up, verdict, f"origin {', '.join(off)} switched off"))
        elif verdict != "auto":
            rows.append(AptRow(up, verdict, _WHY[verdict]))
        else:
            deb = rollback_copy(runner, up.name, up.old, up.arch)
            units = ships[up.qualified]
            if is_risky_name(up.name) or units:
                rows.append(AptRow(up, "risky", _risky_why(up.name, units), deb, units=units))
            elif deb is None:
                rows.append(AptRow(up, "risky", f"no rollback copy of {up.name} {up.old}"))
            else:
                rows.append(AptRow(up, "auto", "", deb))
    rows += [AptRow(_bare(n), "held_back", "held back by apt") for n in sim.held_back]
    rows += [
        AptRow(_bare(n), "deferred", "phased update not offered to this host yet")
        for n in sim.deferred
    ]
    return AptPlan(tuple(_closures(runner, rows)), refreshed, node)


def _spec(r: AptRow) -> str:
    return f"{r.up.qualified}={r.up.new}"


def _problems(members: frozenset[str], pulled, by_tok) -> list[str]:
    """Why a change set cannot be automatic: it pulls in something that is not a candidate."""
    out = []
    for m in sorted(members):
        for p in pulled.get(m, ()):
            if p.endswith((" newly installed", " removed")):
                out.append(f"upgrading {m} also: {p}")
            elif p not in by_tok:
                out.append(f"upgrading {m} also upgrades {p} (not in the upgrade list)")
            elif by_tok[p].status not in _CANDIDATE:
                out.append(f"upgrading {m} also upgrades {p} ({by_tok[p].status})")
    return out


def _closures(runner: Runner, rows: list[AptRow]) -> list[AptRow]:
    """C1: simulate the auto batch and each risky row exactly as the apply will (read-only),
    join the rows that pull each other in, and re-mark each set: one that pulls in a
    non-candidate is `pulls_in` (a person decides); one with a risky member is ONE risky
    window change (`group`); an all-auto set stays in the any-hour batch."""
    autos = [r for r in rows if r.status == "auto"]
    sims = []
    if autos:
        batch = simulate_install(runner, [_spec(r) for r in autos])
        if outside(batch, {r.up.qualified: r.up.new for r in autos}):
            sims += [(r.up.qualified, simulate_install(runner, [_spec(r)])) for r in autos]
    sims += [(r.up.qualified, simulate_install(runner, [_spec(r)]))
             for r in rows if r.status == "risky"]  # fmt: skip
    sets, pulled = change_sets(sims)
    by_tok = {r.up.qualified: r for r in rows}
    out = []
    for r in rows:
        members = sets.get(r.up.qualified, frozenset())
        if r.status not in _CANDIDATE or (len(members) < 2 and not pulled.get(r.up.qualified)):
            out.append(r)
            continue
        cands = tuple(sorted(m for m in members if by_tok.get(m) and by_tok[m].status
                             in _CANDIDATE))  # fmt: skip
        risky = sorted(m for m in cands if by_tok[m].status == "risky")
        if bad := _problems(members, pulled, by_tok):
            more = f" (+{len(bad) - 3} more)" if len(bad) > 3 else ""
            out.append(replace(r, status="pulls_in", why="; ".join(bad[:3]) + more))
        elif risky:
            why = (
                r.why if r.status == "risky" else f"apt upgrades it with {', '.join(risky)} (risky)"
            )
            why = f"{why}; one change with {', '.join(c for c in cands if c != r.up.qualified)}"
            out.append(replace(r, status="risky", why=why, group=cands))
        else:
            out.append(r)
    return out
