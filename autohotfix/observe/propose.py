# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Window proposals from observation (decision 0057 r5, r6). Writes proposals and one ledger
row per host per run, never config.

Source `observe`; `approve` refuses one made against an older config version (0054 r7).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal

from autohotfix.config.model import Config, Host
from autohotfix.observe import windows
from autohotfix.state import observe
from autohotfix.state.store import Store

SOURCE = "observe"
LEDGER_KIND = "observe_propose"  # read by `observe status` (views.observation.PROPOSE_KIND)


@dataclass(frozen=True)
class ProposeResult:
    outcome: Literal["proposed", "equal", "refused"]
    proposal_id: int | None
    why: str


def _current(host: Host) -> dict:
    w = host.windows
    return {"deploy": [list(p) for p in w.deploy], "reboot": [list(p) for p in w.reboot],
            "tz": w.tz}  # fmt: skip


def _supersede_equal(store: Store, host_id: str, path: str) -> None:
    for p in store.open_proposals(host_id):
        if p.source == SOURCE and p.path == path:
            try:
                store.set_proposal_status([p.id], "superseded", SOURCE)
            except ValueError:
                pass  # decided meanwhile


def _decide(store: Store, version: int, host: Host, now: datetime) -> ProposeResult:
    st = observe.host_state(store, host.id)
    if st is None or st.period_start is None:
        return ProposeResult("refused", None, "no observation yet")
    end = st.period_start + timedelta(hours=st.period_hours)
    if now < end:
        return ProposeResult(
            "refused", None, f"observation period has not ended (ends {end.isoformat()})"
        )
    tz = host.windows.tz
    bks = windows.buckets(observe.hours(store, host.id, st.period_start), tz)
    sc = windows.scores(bks)
    ch = windows.choose(sc, windows.uncovered(bks))
    if isinstance(ch, windows.Refusal):
        return ProposeResult("refused", None, ch.why)
    value = {"deploy": [list(ch.deploy)], "reboot": [list(ch.reboot)], "tz": tz}
    path = f"hosts[{host.id}].windows"
    desc = f"deploy {'-'.join(ch.deploy)}, reboot {'-'.join(ch.reboot)}"
    if value == _current(host):
        _supersede_equal(store, host.id, path)
        return ProposeResult("equal", None, f"config already has {desc}")
    evidence = {
        "base_version": version,
        "scores": [None if s is None else round(s, 6) for s in sc],
        "samples": [0 if b is None else b["samples"] for b in bks],
        "period": {
            "start": st.period_start.isoformat(),
            "hours": st.period_hours,
            "end": end.isoformat(),
        },
        "block": {"start": ch.block_start, "hours": [(ch.block_start + i) % 24 for i in range(5)]},
    }
    pid = store.add_proposal(SOURCE, host.id, path, value, evidence)
    return ProposeResult("proposed", pid, desc)


def propose_host(
    store: Store, cfg: Config, version: int, host: Host, now: datetime
) -> ProposeResult:
    """One host: a proposal, an equal skip (superseding stale open ones) or a refusal. Always
    writes one `observe_propose` ledger row (the status command reads refusals from it)."""
    r = _decide(store, version, host, now)
    payload: dict = {"host": host.id, "outcome": r.outcome, "why": r.why}
    if r.proposal_id is not None:
        payload["proposal_id"] = r.proposal_id
    store.ledger_append(LEDGER_KIND, host.id, payload)
    return r
