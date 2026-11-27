# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The `hosts[<id>].hypervisor` proposal of one inventoried host (decision 0055).

Read-only: the host's MACs (`ip -o link`, the same probe the safety net's identity proof
uses), every connection's `list_guests`, and for exactly one matching guest its `guest()`
facts, to decide `pre_risky`. The block is proposed only when a snapshot is possible (or the
operator's own block for the same guest is kept); otherwise nothing is proposed and a note
says the person chooses a backup storage or `none` by hand (0055 r2, amended 2026-11-27).
Every failure is a note and proposes nothing here; it never
blocks the rest of the inventory (0055 r4). A listing that is incomplete (a connection that
failed, a guest that could not be read) cannot prove "exactly one", so nothing is proposed.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any

from autohotfix.config import _hypervisors as _hv
from autohotfix.config import _validate as v
from autohotfix.config.model import Host, Hypervisor
from autohotfix.hypervisor.base import Backend, HvFailed
from autohotfix.hypervisor.identity import target_macs
from autohotfix.hypervisor.listing import clean_name, match
from autohotfix.hypervisor.plan import identity_problem
from autohotfix.target.runner import Runner


@dataclass
class HvOutcome:
    value: dict | None = None
    evidence: dict | None = None
    notes: list[str] = field(default_factory=list)
    section: dict[str, Any] = field(default_factory=dict)


def _pre_risky(backend: Backend, hv: Hypervisor, macs: frozenset[str], hid: str) -> str:
    """'' when a snapshot is possible, else why not."""
    try:
        facts = backend.guest(hv)
    except HvFailed as e:
        return f"the guest's disks could not be read ({e.why})"
    bad = identity_problem(facts, macs, hid)
    if bad:
        return bad
    if not facts.capacity:
        return "the guest reports no disks"
    return next((c.why or f"{c.where} cannot snapshot" for c in facts.capacity
                 if not c.snapshot_ok), "")  # fmt: skip


def _same_guest(cur: Hypervisor | None, new: Hypervisor) -> bool:
    if cur is None:
        return False
    return replace(cur, pre_risky="none", backup_storage=None) == replace(
        new, pre_risky="none", backup_storage=None
    )


def propose(
    host: Host, runner: Runner, backends: dict[str, Backend], errors: dict[str, str]
) -> HvOutcome:
    out = HvOutcome()
    if not backends and not errors:
        out.section = {"ok": True, "data": "no hypervisor connections configured"}
        return out
    notes = [f"hypervisor {cid}: {why}" for cid, why in sorted(errors.items())]
    try:
        macs = target_macs(runner)
    except HvFailed as e:
        out.notes = [*notes, f"hypervisor matching skipped: {e.why}"]
        out.section = {"ok": False, "why": e.why}
        return out
    guests = []
    for cid, b in sorted(backends.items()):
        try:
            got = b.list_guests()
        except HvFailed as e:
            notes.append(f"hypervisor {cid}: listing failed: {e.why}")
            continue
        guests += list(got)
        notes += [f"hypervisor {cid}: {clean_name(s, 120)}" for s in getattr(got, "skipped", ())]
    m = match(host.addr, macs, tuple(guests))
    seen = {"macs": sorted(macs), "guests": len(guests), "match": m.why}
    if notes:
        out.notes = [*notes, "hypervisor matching incomplete: nothing proposed"]
        out.section = {"ok": False, "why": "incomplete listing", "data": seen}
        return out
    out.section = {"ok": True, "data": seen}
    if m.guest is None:
        out.notes = [m.why]
        return out
    g = m.guest
    value: dict[str, Any] = {"kind": g.kind, "cluster": g.conn, **g.ref}
    try:
        model = _hv.guest({**value, "pre_risky": "none"}, "$.hypervisor")
    except v.Failure as e:
        out.notes = [f"hypervisor: matched guest {clean_name(g.name)} is not usable: {e}"]
        return out
    ev: dict[str, Any] = {"connection": g.conn, "guest": clean_name(g.name), "matched by": m.why}
    if _same_guest(host.hypervisor, model):  # keep the operator's net choice (fill-only)
        assert host.hypervisor is not None
        value |= {"pre_risky": host.hypervisor.pre_risky,
                  "backup_storage": host.hypervisor.backup_storage}  # fmt: skip
    else:
        why = _pre_risky(backends[g.conn], model, macs, host.id)
        if why:  # 0055 r2 as amended 2026-11-27: approving a match never turns the net off
            note = (f"hypervisor: guest {clean_name(g.name)} matched ({m.why}), but no "
                    f"snapshot is possible: {why}; nothing proposed: add the hypervisor block "
                    'by hand with a backup storage or pre_risky "none"')  # fmt: skip
            out.notes = [note]
            return out
        value |= {"pre_risky": "snapshot", "backup_storage": None}
    out.value, out.evidence = value, ev
    return out
