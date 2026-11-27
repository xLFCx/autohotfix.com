# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix init --state S [--by WHO]`: create a new appliance's state DB (state/init.py).

Exit 0 when the DB was created, 2 when something already exists at the path (or a side file
does) or the DB could not be created; the reason is one line on stderr, never a traceback.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from autohotfix._cli_args import one_line
from autohotfix.state.init import InitRefused, init_state


def add_parsers(sub, parser_class) -> None:
    p = sub.add_parser("init", help="create a new state DB (refuses anything that exists)")
    p.add_argument("--state", required=True, type=Path)
    p.add_argument("--by", type=one_line, default="init")


def run(a: argparse.Namespace) -> int:
    try:
        init_state(a.state, a.by)
    except InitRefused as e:
        sys.stderr.write(f"autohotfix: {e}\n")
        return 2
    except Exception as e:  # noqa: BLE001 - one line, never a traceback
        sys.stderr.write(f"autohotfix: cannot create state DB {a.state}: {type(e).__name__}: {e}\n")
        return 2
    sys.stdout.write(f"state DB {a.state} created\n")
    return 0
