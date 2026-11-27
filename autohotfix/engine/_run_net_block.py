# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Ruling U (decision 0048): a backup storage whose notes do not come back.

Prune finds an incomplete Proxmox backup by its notes. When the storage does not return them,
prune finds nothing (`safety_net_pruned` with reason incomplete and found 0) and every later
backup it cannot find again would be one full backup leaked per run. So while the host's
LAST pruned backup net is such a row, and no `needs_human_ack` of its tag follows it (by
ledger id), the next backup net is refused: needs_you at the net plan (`_run_net.net_plan_for`)
and a WriteRefused at the take. The ack is the existing `autohotfix needs-human ack`.

The ledger kinds are spelled out here: `_run_net` imports this module.
"""

from __future__ import annotations

from autohotfix.engine.schedule import Status
from autohotfix.state.needs_human import ACK
from autohotfix.state.store import LedgerRow, Store

_NETS = ("safety_net", "safety_net_intent")
_PRUNED = "safety_net_pruned"


def backup_block(rows: list[LedgerRow]) -> tuple[str, str] | None:
    """(tag, storage) of the host's last pruned backup net when it was incomplete with found
    0 and no ack of its tag came after it; else None. `rows`: one host's ledger, in order."""
    where: dict[object, object] = {}
    last: LedgerRow | None = None
    for r in rows:
        p = r.payload if isinstance(r.payload, dict) else {}
        if r.kind in _NETS and p.get("kind") == "backup":
            where[p.get("tag")] = p.get("where")
        elif r.kind == _PRUNED and p.get("kind") == "backup":
            last = r
    if last is None or last.payload.get("reason") != "incomplete":
        return None
    found = last.payload.get("found")
    if isinstance(found, bool) or found != 0:
        return None
    tag = last.payload.get("tag")
    if any(r.kind == ACK and r.id > last.id and r.payload.get("tag") == tag for r in rows):
        return None
    return str(tag), str(where.get(tag) or "?")


def backup_refusal(store: Store, host_id: str) -> tuple[Status, str] | None:
    """(status, why) when the host must take no backup net now, else None. Never raises."""
    try:
        got = backup_block(store.ledger(host_id))
    except Exception as e:  # noqa: BLE001 - cannot prove the storage is fine: take nothing
        return "did_not_run", f"cannot read the ledger for an earlier backup net: {e}"[:300]
    if got is None:
        return None
    tag, storage = got
    return "needs_you", (
        f"backup notes did not come back on storage {storage}; check the storage or use "
        f"pre_risky: snapshot (the net may still be there, or an earlier prune removed it but "
        f"could not record it); then `autohotfix needs-human ack --host {host_id} --tag {tag}` "
        f"(decision 0048)"
    )
