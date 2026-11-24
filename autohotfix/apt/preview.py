# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The apt plan for one host: refresh, simulate, classify, check rollback copies (0006, 0028, 0035, 0036).

Everything after the recorded index refresh is read-only, except that a missing rollback
copy may be downloaded into the 0700 save directory (decision 0028). Nothing is installed.
`AptBusy` / `AptProbeFailed` propagate unchanged: the caller reports did_not_run for apt.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from autohotfix.apt.classify import classify, is_risky_name
from autohotfix.apt.parse import AptUpgrade
from autohotfix.apt.policy import candidate_origins
from autohotfix.apt.probe import pve_node, refresh_index, rollback_copy, ships_services, simulate
from autohotfix.config.model import Host
from autohotfix.lanes.result import Step
from autohotfix.target.runner import Runner

Status = Literal[
    "auto", "risky", "reboot_work", "excluded", "origin_off", "origin_unknown", "held_back",
    "deferred", "new",
]  # fmt: skip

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


@dataclass(frozen=True)
class AptPlan:
    rows: tuple[AptRow, ...]
    refreshed: Step
    pve_node: bool


def _bare(token: str) -> AptUpgrade:
    """A name apt printed without a version pair (held back, deferred, new, removed)."""
    return AptUpgrade(token.partition(":")[0], "", "", "", "", token)


def _risky_why(name: str) -> str:
    if is_risky_name(name):
        return f"{name} is in the risky package class (restarts something on upgrade)"
    return f"{name} ships a systemd service unit"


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
            risky = is_risky_name(up.name) or ships[up.qualified]
            if risky:
                rows.append(AptRow(up, "risky", _risky_why(up.name), deb))
            elif deb is None:
                rows.append(AptRow(up, "risky", f"no rollback copy of {up.name} {up.old}"))
            else:
                rows.append(AptRow(up, "auto", "", deb))
    rows += [AptRow(_bare(n), "held_back", "held back by apt") for n in sim.held_back]
    rows += [
        AptRow(_bare(n), "deferred", "phased update not offered to this host yet")
        for n in sim.deferred
    ]
    return AptPlan(tuple(rows), refreshed, node)
