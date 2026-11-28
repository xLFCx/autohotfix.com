# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix pair --state S --config-dir C --by WHO`: adopt a legacy pair (decision 0059 r3).

A state DB and config dir made before plan 9 carry no id; they still run (0059 r2), and this
command pairs them once: a new id goes into `C/state-id` and a `state_paired` row. It refuses
when either side already has an id. Exit 0 paired, 2 refused or could not run (one line on
stderr, never a traceback).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from autohotfix._cli_args import one_line
from autohotfix.state import pairing
from autohotfix.state.check import check_state
from autohotfix.state.store import Store


def add_parsers(sub, parser_class) -> None:
    p = sub.add_parser("pair", help="pair a legacy state DB with its config dir (0059)")
    p.add_argument("--state", required=True, type=Path)
    p.add_argument("--config-dir", required=True, type=Path)
    p.add_argument("--by", required=True, type=one_line)


def run(a: argparse.Namespace) -> int:
    if bad := check_state(a.state):  # ours at all; the pairing itself is checked by pair()
        sys.stderr.write(f"autohotfix: {bad}\n")
        return 2
    try:
        store = Store(a.state)
        try:
            sid = pairing.pair(store, a.state, a.config_dir, a.by)
        finally:
            store.close()
    except pairing.PairingError as e:
        sys.stderr.write(f"autohotfix: {e}\n")
        return 2
    except Exception as e:  # noqa: BLE001 - one line, never a traceback
        sys.stderr.write(f"autohotfix: cannot pair {a.state}: {type(e).__name__}: {e}\n")
        return 2
    sys.stdout.write(f"state DB {a.state} paired with {a.config_dir} ({sid})\n")
    return 0
