# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The apt plan for one host: refresh, simulate, classify, check rollback copies (0006, 0028, 0035,
0036).

Everything after the recorded index refresh is read-only, except that a missing rollback
copy may be downloaded into the 0700 save directory (decision 0028). Nothing is installed.
`fetch_copies=False` (watch mode, decision 0080 r3) skips the rollback copies entirely, so
the index refresh is the plan's only write; an `auto` row then has no copy (`rollback_deb`
None) and such a plan must never be applied.
Each candidate's Origin/Label comes from `apt.policy`; each change's closure from
`apt.closure` (C1): rows apt upgrades together form one change set; the batch left after
regrouping is simulated again as a whole (R2).
`AptBusy` / `AptProbeFailed` propagate unchanged: the caller reports did_not_run for apt.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Literal

from autohotfix.apt.classify import classify, is_risky_name
from autohotfix.apt.closure import change_sets, outside, simulate_install
from autohotfix.apt.parse import AptUpgrade, SimResult
from autohotfix.apt.policy import UNREAD, candidate_files
from autohotfix.apt.probe import _spec as _spec_name
from autohotfix.apt.probe import pve_node, refresh_index, rollback_copy, ships_services, simulate
from autohotfix.apt.security import label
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
    # security / regular / unknown, from the archive and codename of every offering file.
    security: Literal["security", "regular", "unknown"] = "unknown"


@dataclass(frozen=True)
class AptPlan:
    rows: tuple[AptRow, ...]
    refreshed: Step
    pve_node: bool


def _valid(token: str) -> bool:
    try:
        _spec_name(token)
    except ValueError:
        return False
    return True


def _bare(token: str) -> AptUpgrade:
    """A name apt printed without a version pair (held back, deferred, new, removed)."""
    return AptUpgrade(token.partition(":")[0], "", "", "", "", token)


def _kept(token: str, sim: SimResult) -> AptUpgrade:
    """A kept-back or deferred name: with the (installed, candidate) apt printed for it
    (Show-Versions, ruling R23), else bare."""
    if token not in sim.versions:
        return _bare(token)
    old, new = sim.versions[token]
    return AptUpgrade(token.partition(":")[0], old, new, "", "", token)


def _risky_why(name: str, units: tuple[str, ...]) -> str:
    if is_risky_name(name):
        return f"{name} is in the risky package class (restarts something on upgrade)"
    return f"{name} ships a service unit ({', '.join(units)})"


def apt_plan(runner: Runner, host: Host, fetch_copies: bool = True) -> AptPlan:
    refreshed = refresh_index(runner)
    node = pve_node(runner)
    sim = simulate(runner)

    # One policy read for every upgrade (its new version) and every name apt printed without
    # a version (its Candidate), so each row can be labelled security or regular.
    wanted = {u.qualified: u.new for u in sim.upgrades}
    bare = [*sim.new, *sim.held_back, *sim.deferred]
    # a kept-back or deferred name with a printed candidate is labelled from THAT version, the
    # same one its row carries as target (R23); "" reads the `Candidate:` line
    kept = {n: sim.versions.get(n, ("", ""))[1] for n in bare}
    wanted.update({n: kept[n] for n in bare if n not in wanted and _valid(n)})
    seen = candidate_files(runner, wanted)

    def sec(token: str) -> Literal["security", "regular", "unknown"]:
        return label(seen.get(token, UNREAD).suites)

    if sim.new or sim.removed:
        names = [*sim.new, *sim.removed]
        why = f"upgrade would install/remove packages: {', '.join(names)}"
        rows = [AptRow(u, "new", why, security=sec(u.qualified)) for u in sim.upgrades]
        rows += [AptRow(_bare(n), "new", why, security=sec(n)) for n in names]
        rows += [
            AptRow(_kept(n, sim), "held_back", "held back by apt", security=sec(n))
            for n in sim.held_back
        ]
        rows += [
            AptRow(_kept(n, sim), "deferred", "phased update not offered yet", security=sec(n))
            for n in sim.deferred
        ]
        return AptPlan(tuple(rows), refreshed, node)

    verdicts = [
        (u, classify(u, exclude=host.apt.exclude, origins_off=host.apt.origins_off,
                     pve_node=node, origins=seen[u.qualified].origins))
        for u in sim.upgrades
    ]  # fmt: skip
    auto = [u for u, v in verdicts if v == "auto"]
    ships = ships_services(runner, [u.qualified for u in auto]) if auto else {}

    rows: list[AptRow] = []
    for up, verdict in verdicts:
        if verdict == "origin_off":
            off = sorted((seen[up.qualified].origins or frozenset()) & set(host.apt.origins_off))
            rows.append(AptRow(up, verdict, f"origin {', '.join(off)} switched off"))
        elif verdict != "auto":
            rows.append(AptRow(up, verdict, _WHY[verdict]))
        else:
            deb = rollback_copy(runner, up.name, up.old, up.arch) if fetch_copies else None
            units = ships[up.qualified]
            if is_risky_name(up.name) or units:
                rows.append(AptRow(up, "risky", _risky_why(up.name, units), deb, units=units))
            elif deb is None and fetch_copies:
                rows.append(AptRow(up, "risky", f"no rollback copy of {up.name} {up.old}"))
            else:
                rows.append(AptRow(up, "auto", "", deb))
    rows = [replace(r, security=label(seen[r.up.qualified].suites)) for r in rows]
    rows += [
        AptRow(_kept(n, sim), "held_back", "held back by apt", security=sec(n))
        for n in sim.held_back
    ]
    rows += [
        AptRow(
            _kept(n, sim), "deferred", "phased update not offered to this host yet", security=sec(n)
        )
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


class _Sim:
    """`simulate_install` once per exact spec list (read-only, so a repeat may be reused)."""

    def __init__(self, runner: Runner) -> None:
        self.runner = runner
        self.seen: dict[tuple[str, ...], SimResult] = {}

    def __call__(self, rows: list[AptRow]) -> SimResult:
        specs = tuple(_spec(r) for r in rows)
        if specs not in self.seen:
            self.seen[specs] = simulate_install(self.runner, list(specs))
        return self.seen[specs]


def _closures(runner: Runner, rows: list[AptRow]) -> list[AptRow]:
    """C1: simulate the auto batch and each risky row exactly as the apply will (read-only),
    join the rows that pull each other in, and re-mark each set: one that pulls in a
    non-candidate is `pulls_in` (a person decides); one with a risky member is ONE risky
    window change (`group`); an all-auto set stays in the any-hour batch. Then the batch
    that is left is checked as a whole (`_final_batch`, R2)."""
    sim = _Sim(runner)
    autos = [r for r in rows if r.status == "auto"]
    sims = []
    if autos:
        batch = sim(autos)
        if outside(batch, {r.up.qualified: r.up.new for r in autos}):
            sims += [(r.up.qualified, sim([r])) for r in autos]
    sims += [(r.up.qualified, sim([r])) for r in rows if r.status == "risky"]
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
    return _final_batch(sim, out)


def _final_batch(sim: _Sim, rows: list[AptRow]) -> list[AptRow]:
    """R2: simulate exactly the any-hour batch left after regrouping, as the apply's pre-send
    check will. Each row whose own closure needs a package the batch pulls in (one that left
    the batch for a risky change, or any other) becomes `pulls_in` naming it; the reduced
    batch is simulated again, at most once per batch row. A simulate that fails raises
    (did_not_run for apt). When no single row explains the gap, every row left is `pulls_in`:
    a batch the apply would refuse is never left in place."""
    for _ in range(sum(r.status == "auto" for r in rows) + 1):
        batch = [r for r in rows if r.status == "auto"]
        if not batch:
            return rows
        got = sim(batch)
        if not (gap := outside(got, {r.up.qualified: r.up.new for r in batch})):
            return rows
        why = _gap_why(sim, batch, got, gap)
        rows = [replace(r, status="pulls_in", why=why[r.up.qualified])
                if r.up.qualified in why and r.status == "auto" else r for r in rows]  # fmt: skip
    return rows  # not reached: each pass removes at least one row from the batch


def _gap_why(sim: _Sim, batch: list[AptRow], got: SimResult, gap: list[str]) -> dict[str, str]:
    """token -> why, for the batch rows whose own closure needs what the batch pulls in."""
    toks = {r.up.qualified for r in batch}
    extra = {u.qualified: u.qualified for u in got.upgrades if u.qualified not in toks}
    extra |= {t: f"{t} (newly installed)" for t in got.new}
    extra |= {t: f"{t} (removed)" for t in got.removed}
    out: dict[str, str] = {}
    for r in batch:
        own = sim([r])
        needs = {u.qualified for u in own.upgrades} | set(own.new) | set(own.removed)
        if hit := sorted(needs & extra.keys()):
            out[r.up.qualified] = (f"upgrading {r.up.qualified} also changes "
                                   f"{', '.join(extra[t] for t in hit)}, which is not in the "
                                   "any-hour batch")  # fmt: skip
    if out:
        return out
    more = "; ".join(gap[:3]) + (f" (+{len(gap) - 3} more)" if len(gap) > 3 else "")
    return dict.fromkeys(toks, f"the any-hour batch as a whole also changes: {more}")
