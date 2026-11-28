# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix explain --config-dir C --state S [--host H] [--name N] [--vulnerable]`: why each
row is where it is, and when it is next eligible (decision 0039).

Prints one JSON object {kill_switch, breaker, pauses, holds, needs_human, last_run, rows}.
Every control comes from the SAME reader the run uses (decision 0045): `kill_switch`,
`breaker`, `pause_sources`, `open_holds`, `open_needs_human`. `rows` are the rows of the last
`run_summary` ledger row, filtered by --host / --name (normalized) and, with --vulnerable, to
the rows with vulnerability ids (`vulns`, decision 0065); a row a change ran for
also carries `change` {tag, outcome, all_checks_ran}; no run yet: `last_run` null and
`rows` []. A kill switch that is set stays visibly flagged (decision 0034).
Exit 0, or 2 when anything cannot be read (a state DB that is not ours, unreadable config,
an unreadable control or run row): "cannot tell", never an empty answer (decision 0045).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from autohotfix._cli_controls import host_id, pause_list
from autohotfix.config import load_live
from autohotfix.state.controls import Flag, kill_switch
from autohotfix.state.holds import open_holds
from autohotfix.state.needs_human import breaker, open_needs_human
from autohotfix.state.store import Store
from autohotfix.versions.pep440 import normalize_name
from autohotfix.versions.semver import npm_normalize

SUMMARY = "run_summary"  # engine/run.py writes it
_NEED = ("host", "tree", "name", "status", "why")
_TAG_IN_WHY = re.compile(r"\bchange (\S+)(?: |$)")


def add_explain_parser(sub, parser_class) -> None:
    p = sub.add_parser("explain", help="why each row is where it is, and when (decision 0039)")
    p.add_argument("--config-dir", required=True, type=Path)
    p.add_argument("--state", required=True, type=Path)
    p.add_argument("--host", type=host_id, default=None)
    p.add_argument("--name", default=None)
    p.add_argument("--vulnerable", action="store_true", help="only rows with vulnerability ids")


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


def _rows(payload: dict, host: str | None, name: str | None, vulnerable: bool) -> list[dict]:
    rows = payload.get("rows")
    if not isinstance(rows, list):
        raise TypeError("last run_summary has no 'rows' list")
    for r in rows:
        if not isinstance(r, dict) or any(not isinstance(r.get(k), str) for k in _NEED):
            raise ValueError(f"last run_summary has a row without {', '.join(_NEED)}: {r!r}")
        if not r["why"].strip():
            raise ValueError(f"last run_summary row {r['host']} {r['status']} has no why")
    want = _norms(name) if name is not None else None
    changes = _changes(payload)
    return [
        _with_change(r, changes)
        for r in rows
        if (host is None or r["host"] == host)
        and (want is None or _norms(r["name"]) & want)
        and (not vulnerable or r.get("vulns"))
    ]


def _changes(payload: dict) -> dict[tuple[str, str], dict]:
    """(host, tag) -> {tag, outcome, all_checks_ran} of the run's changes."""
    out = {}
    for c in payload.get("changes") or []:
        if isinstance(c, dict) and isinstance(c.get("tag"), str):
            keep = {k: c.get(k) for k in ("tag", "outcome", "all_checks_ran")}
            out[(str(c.get("host")), c["tag"])] = keep
    return out


def _with_change(r: dict, changes: dict) -> dict:
    """A row a change ran for (its why names `change <tag>`, every tree alike) carries that
    change's outcome, so a finished row's status (the slot it ran in) is never read as the
    result."""
    for m in _TAG_IN_WHY.finditer(r["why"]):
        if (c := changes.get((r["host"], m.group(1)))) is not None:
            return r | {"change": c}
    return r


def _last_run(store: Store) -> dict | None:
    last = [r for r in store.ledger() if r.kind == SUMMARY]
    return last[-1].payload | {"_at": last[-1].at} if last else None


def explain(a: argparse.Namespace, store: Store, now: datetime) -> dict:
    _, cfg = load_live(a.config_dir)
    host = a.host
    holds = open_holds(store)
    run = _last_run(store)
    return {
        "kill_switch": _flag(kill_switch(store)),
        "breaker": _flag(breaker(store, cfg, now)),
        "pauses": pause_list(cfg, store, now, host),
        "holds": [asdict(h) for k, h in holds.items() if host in (None, k)],
        "needs_human": [asdict(n) for n in open_needs_human(store) if host in (None, n.host)],
        "last_run": None
        if run is None
        else {"at": run["_at"], "outcome": run.get("outcome"), "reason": run.get("reason")},
        "rows": [] if run is None else _rows(run, host, a.name, getattr(a, "vulnerable", False)),
    }


def run_explain(a: argparse.Namespace, now: datetime, check_state) -> int:
    if bad := check_state(a.state, a.config_dir):
        sys.stderr.write(f"autohotfix: {bad}\n")
        return 2
    try:
        store = Store(a.state)
        try:
            out = explain(a, store, now)
        finally:
            store.close()
        text = json.dumps(out, sort_keys=True)
    except Exception as e:  # noqa: BLE001 - cannot tell: exit 2, never an empty answer
        sys.stderr.write(f"autohotfix: explain: cannot tell: {type(e).__name__}: {e}\n")
        return 2
    sys.stdout.write(text + "\n")
    return 0
