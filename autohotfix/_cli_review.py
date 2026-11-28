# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`needs-human` and `breaker` subcommands (decisions 0023-0025, 0011).

Exit 0 ok, 2 refused or could not run (bad input, a state DB that is not ours, a control row
that cannot be read, nothing to ack or resume). A refusal writes no row. `breaker` needs
`--config-dir` (the thresholds): a window trip is not recorded until a run notices it.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from autohotfix._cli_args import one_line
from autohotfix._cli_controls import _flag_json, host_id
from autohotfix.config.write import load_live
from autohotfix.engine._run_net_block import backup_block
from autohotfix.lanes._common import TAG_RE
from autohotfix.state import needs_human as nh
from autohotfix.state.store import Store


def _tag(value: str) -> str:
    if not TAG_RE.fullmatch(value):
        raise argparse.ArgumentTypeError(f"bad --tag {value!r}")
    return value


def add_review_parsers(sub, parser_class) -> None:
    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--state", required=True, type=Path)
        p.add_argument("--by", type=one_line, default=None, help="who (0011)")
        p.add_argument("--reason", type=one_line, default=None, help="why (0011)")

    n = sub.add_parser("needs-human", help="open needs-human results (decision 0023)")
    nsub = n.add_subparsers(dest="action", required=True, parser_class=parser_class)
    for name in ("list", "ack"):
        p = nsub.add_parser(name)
        common(p)
        p.add_argument("--host", type=host_id, default=None)
        p.add_argument("--tag", type=_tag, default=None)
    b = sub.add_parser("breaker", help="the breaker (decision 0025)")
    bsub = b.add_subparsers(dest="action", required=True, parser_class=parser_class)
    for name in ("status", "resume"):
        p = bsub.add_parser(name)
        common(p)
        p.add_argument("--config-dir", required=True, type=Path, help="the breaker thresholds")


def _need(a: argparse.Namespace) -> str:
    keys = ["by", "reason"] + (["host", "tag"] if a.cmd == "needs-human" else [])
    missing = [f"--{k}" for k in keys if getattr(a, k) is None]
    return f"{a.cmd} {a.action} needs {', '.join(missing)}" if missing else ""


def _apply(a: argparse.Namespace, store: Store, now: datetime) -> tuple[int, object]:
    if a.cmd == "needs-human":
        open_ = nh.open_needs_human(store)
        if a.action == "list":
            return 0, [asdict(n) for n in open_]
        rows = store.ledger(a.host)
        lost = any(  # 0048 ruling J: an ack also closes a lost safety net's row
            r.kind == "safety_net_lost" and r.payload.get("tag") == a.tag for r in rows
        )
        parked = (b := backup_block(rows)) is not None and b[0] == a.tag  # 0048 ruling U
        if not (lost or parked) and not any(n.host == a.host and n.tag == a.tag for n in open_):
            return 2, f"no open needs-human result for host {a.host!r} tag {a.tag!r}"
        store.ledger_append(nh.ACK, a.host, {"tag": a.tag, "by": a.by, "reason": a.reason})
        out: dict = {"acked": a.tag, "host": a.host}
        notes = []
        if lost:
            notes.append(f"closes the safety_net_lost row of tag {a.tag} and also any open "
                         f"needs-human result of tag {a.tag}")  # fmt: skip
        if parked:
            notes.append(f"backup nets are taken again on {a.host} (the backup of tag {a.tag} "
                         f"was not found on storage {b[1]})")  # fmt: skip
        if notes:
            out["note"] = "; ".join(notes)
        return 0, out
    flag = nh.breaker(store, load_live(a.config_dir)[1], now)
    if a.action == "status":
        return 0, _flag_json(flag)
    if flag is None:
        return 2, "breaker is not tripped"
    store.ledger_append(nh.RESUME, None, {"by": a.by, "reason": a.reason})
    return 0, {"resumed": True, "was": _flag_json(flag)}


def run_review(a: argparse.Namespace, now: datetime, check_state) -> int:
    """`check_state` is cli._check_state: the same bootstrapped-DB gate `lane` uses."""
    if a.action in ("ack", "resume") and (bad := _need(a)):
        sys.stderr.write(f"autohotfix: {bad} (decision 0011)\n")
        return 2
    if bad := check_state(a.state, getattr(a, "config_dir", None)):
        sys.stderr.write(f"autohotfix: {bad}\n")
        return 2
    try:
        store = Store(a.state)
        try:
            code, out = _apply(a, store, now)
        finally:
            store.close()
    except Exception as e:  # noqa: BLE001 - unreadable row, config or DB: no row, no traceback
        sys.stderr.write(f"autohotfix: {type(e).__name__}: {e}\n")
        return 2
    if code:
        sys.stderr.write(f"autohotfix: {out}\n")
        return code
    sys.stdout.write(json.dumps(out, sort_keys=True) + "\n")
    return 0
