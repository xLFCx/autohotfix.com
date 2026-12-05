# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The data `autohotfix explain` prints and the board shows (decisions 0039, 0045, 0068).

One function builds it, from the SAME readers the run uses (`kill_switch`, `breaker`,
`pause_sources`, `open_holds`, `open_needs_human`) and the last `run_summary` ledger row, so
the CLI and the web board cannot disagree. Every failure raises (an unreadable control, a
summary row of the wrong shape, a state DB that is not ours): "cannot tell", never an empty
answer (decision 0045). Nothing here writes.
"""

from __future__ import annotations

import re
from dataclasses import asdict
from datetime import datetime

from autohotfix.config.model import Config
from autohotfix.state import controls as c
from autohotfix.state.controls import Flag, kill_switch
from autohotfix.state.holds import open_holds
from autohotfix.state.needs_human import breaker, open_needs_human
from autohotfix.state.store import Store
from autohotfix.versions.pep440 import normalize_name
from autohotfix.versions.semver import npm_normalize

SUMMARY = "run_summary"  # engine/run.py writes it
_NEED = ("host", "tree", "name", "status", "why")
_TAG_IN_WHY = re.compile(r"\bchange (\S+)(?: |$)")


def _norms(name: str) -> set[str]:
    out = {name}
    for fn in (normalize_name, npm_normalize):
        try:
            out.add(fn(name))
        except ValueError:
            pass
    return out


def _flag(f: Flag | None) -> dict | None:
    return None if f is None else asdict(f)


def pause_list(cfg: Config, store: Store, now: datetime, only: str | None) -> list[dict]:
    """Every live pause source per host, each named (decision 0045 rules 1-2)."""
    hosts = {h.id for h in cfg.hosts} | set(c.pauses(store, now))
    out = []
    for h in sorted(hosts if only is None else hosts & {only}):
        for s in c.pause_sources(cfg, store, h, now):
            out.append(
                {"host": h, "source": s.source, "until": s.until.isoformat(),
                 "by": s.by, "reason": s.reason}
            )  # fmt: skip
    return out


def summary_rows(payload: dict, host: str | None = None, name: str | None = None,
                 vulnerable: bool = False) -> list[dict]:  # fmt: skip
    """The rows of one `run_summary` payload, validated, then filtered by host / normalized
    name / vulnerability ids; a row a change ran for carries `change`."""
    rows = payload.get("rows")
    if not isinstance(rows, list):
        raise TypeError("last run_summary has no 'rows' list")
    for r in rows:
        if not isinstance(r, dict) or any(not isinstance(r.get(k), str) for k in _NEED):
            raise ValueError(f"last run_summary has a row without {', '.join(_NEED)}: {r!r}")
        if not r["why"].strip():
            raise ValueError(f"last run_summary row {r['host']} {r['status']} has no why")
    want = _norms(name) if name is not None else None
    changes = run_changes(payload)
    return [
        _with_change(r, changes)
        for r in rows
        if (host is None or r["host"] == host)
        and (want is None or _norms(r["name"]) & want)
        and (not vulnerable or r.get("vulns"))
    ]


def run_changes(payload: dict) -> dict[tuple[str, str], dict]:
    """(host, tag) -> {tag, outcome, all_checks_ran} of the run's changes."""
    out = {}
    for ch in payload.get("changes") or []:
        if isinstance(ch, dict) and isinstance(ch.get("tag"), str):
            keep = {k: ch.get(k) for k in ("tag", "outcome", "all_checks_ran")}
            out[(str(ch.get("host")), ch["tag"])] = keep
    return out


def _with_change(r: dict, changes: dict) -> dict:
    """A row a change ran for (its why names `change <tag>`, every tree alike) carries that
    change's outcome, so a finished row's status (the slot it ran in) is never read as the
    result."""
    for m in _TAG_IN_WHY.finditer(r["why"]):
        if (ch := changes.get((r["host"], m.group(1)))) is not None:
            return r | {"change": ch}
    return r


def last_run(store: Store) -> dict | None:
    """The newest `run_summary` payload plus `_at`, or None before the first run."""
    last = store.ledger_newest(SUMMARY, 1)  # never decode every summary (launch review B6)
    return last[0].payload | {"_at": last[0].at} if last else None


def explain_data(
    cfg: Config,
    store: Store,
    now: datetime,
    host: str | None = None,
    name: str | None = None,
    vulnerable: bool = False,
) -> dict:
    """{kill_switch, breaker, pauses, holds, needs_human, last_run, rows} (decision 0045)."""
    holds = open_holds(store)
    run = last_run(store)
    return {
        "kill_switch": _flag(kill_switch(store)),
        "breaker": _flag(breaker(store, cfg, now)),
        "pauses": pause_list(cfg, store, now, host),
        "holds": [asdict(h) for k, h in holds.items() if host in (None, k)],
        "needs_human": [asdict(n) for n in open_needs_human(store) if host in (None, n.host)],
        "last_run": None
        if run is None
        else {"at": run["_at"], "outcome": run.get("outcome"), "reason": run.get("reason")},
        "rows": [] if run is None else summary_rows(run, host, name, vulnerable),
    }
