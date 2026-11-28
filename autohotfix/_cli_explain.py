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
import sys
from datetime import datetime
from pathlib import Path

from autohotfix._cli_controls import host_id
from autohotfix.config import load_live
from autohotfix.state.store import Store
from autohotfix.views.explain import explain_data


def add_explain_parser(sub, parser_class) -> None:
    p = sub.add_parser("explain", help="why each row is where it is, and when (decision 0039)")
    p.add_argument("--config-dir", required=True, type=Path)
    p.add_argument("--state", required=True, type=Path)
    p.add_argument("--host", type=host_id, default=None)
    p.add_argument("--name", default=None)
    p.add_argument("--vulnerable", action="store_true", help="only rows with vulnerability ids")


def explain(a: argparse.Namespace, store: Store, now: datetime) -> dict:
    """The CLI's wrapper: loads the live config, then the shared page data (decision 0045)."""
    _, cfg = load_live(a.config_dir)
    return explain_data(cfg, store, now, a.host, a.name, getattr(a, "vulnerable", False))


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
