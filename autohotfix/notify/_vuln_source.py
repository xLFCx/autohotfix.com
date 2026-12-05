# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The `vulnerability_lookup` alert: one for an OSV outage, not one per host (decision 0061
plan 12 amendment; decision 0064 r5).

It opens when either of the two newest `run_summary` rows has a row whose why starts
`vulnerability lookup failed`, and clears when the newest two have none. The body holds the
first such why (the newest summary's, else the older one's). `since` is the `at` of the older
of the two summaries that carries such a row. The body names the config KEY to check, never
a config value (0061 r4). A tree that could not be listed has another wording and still
counts for its host (`did_not_run/<host>`).
"""

from __future__ import annotations

from autohotfix.engine._run_cve import OSV_WHY
from autohotfix.engine.run import SUMMARY
from autohotfix.notify import Alert, build
from autohotfix.notify._run_sources import _rows
from autohotfix.state.store import LedgerRow, Store

KEY = "vulnerability_lookup"
_CLOSE = "check the route to the vulnerability database (global.cve.osv_url)"


def _osv_why(r: LedgerRow) -> str | None:
    for x in _rows(r):
        why = x.get("why")
        if isinstance(why, str) and why.startswith(OSV_WHY):
            return why
    return None


def vulnerability_lookup(store: Store) -> dict[str, Alert]:
    summaries = store.ledger_newest(SUMMARY, 2)[::-1]  # oldest first; never every summary (B6)
    hits = [(r, w) for r in summaries if (w := _osv_why(r)) is not None]
    if not hits:
        return {}
    return {
        KEY: build(
            KEY, "vulnerability lookup failed", "", hits[-1][1], hits[0][0].at, _CLOSE, "default"
        )
    }
