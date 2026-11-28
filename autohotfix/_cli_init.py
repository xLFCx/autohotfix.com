# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix init --state S --config-dir C [--by WHO]`: create a new appliance's state DB,
paired with its config dir (state/init.py, decision 0059).

Exit 0 when the DB was created, 2 when something already exists at the path (or a side file
does), C belongs to another state DB, or the DB could not be created; the reason is one line
on stderr, never a traceback.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from autohotfix import _cli_pair
from autohotfix._cli_args import one_line
from autohotfix.state.init import InitRefused, init_state


def add_parsers(sub, parser_class) -> None:
    p = sub.add_parser("init", help="create a new state DB (refuses anything that exists)")
    p.add_argument("--state", required=True, type=Path)
    p.add_argument("--config-dir", required=True, type=Path)
    p.add_argument("--by", type=one_line, default="init")
    _cli_pair.add_parsers(sub, parser_class)  # its sibling: adopt a legacy pair (0059)


def run(a: argparse.Namespace) -> int:
    if a.cmd == "pair":
        return _cli_pair.run(a)
    try:
        init_state(a.state, a.by, a.config_dir)
    except InitRefused as e:
        sys.stderr.write(f"autohotfix: {e}\n")
        return 2
    except Exception as e:  # noqa: BLE001 - one line, never a traceback
        sys.stderr.write(f"autohotfix: cannot create state DB {a.state}: {type(e).__name__}: {e}\n")
        return 2
    sys.stdout.write(f"state DB {a.state} created, paired with {a.config_dir}\n")
    return 0
