# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`notify send | test | status` subcommands (decision 0063 r4-r8).

`send`: exit 0 passed (every due send accepted, or nothing due), 1 failed (any send), 2
did_not_run (state pairing 0059, config, the notify lock); stdout is always one JSON object
`{outcome, reason, sent, failed, deferred}`, and a did_not_run reason also goes to stderr.
`test`: 0 accepted, 1 not, 2 could not run (unknown channel, state, config); stdout
`{channel, accepted, why}`. `status`: read-only, 0, or 2 when it could not run.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from autohotfix._ids import HOST_ID_RE
from autohotfix.notify import run as nr

_CODES = {"passed": 0, "failed": 1, "did_not_run": 2}


def _channel(value: str) -> str:
    if not HOST_ID_RE.fullmatch(value):
        raise argparse.ArgumentTypeError(f"bad --channel {value!r}")
    return value


def add_notify_parser(sub, parser_class) -> None:
    n = sub.add_parser("notify", help="send, test and show alerts (decision 0063)")
    nsub = n.add_subparsers(dest="action", required=True, parser_class=parser_class)
    for name in ("send", "test", "status"):
        p = nsub.add_parser(name)
        p.add_argument("--config-dir", required=True, type=Path)
        p.add_argument("--state", required=True, type=Path)
        if name != "status":
            p.add_argument("--secrets-dir", type=Path, default=None, help="notify-<name>.secret")
        if name == "test":
            p.add_argument("--channel", required=True, type=_channel)


def _print(doc: object) -> None:
    sys.stdout.write(json.dumps(doc, sort_keys=True) + "\n")


def run_notify(a: argparse.Namespace, now, check_state) -> int:
    """`now` is a callable (one reading per pass); `check_state` is cli._check_state."""
    ctx = nr.NotifyCtx(a.config_dir, a.state, getattr(a, "secrets_dir", None), now,
                       check=None if a.action == "status" else check_state)  # fmt: skip
    if a.action == "send":
        rep = nr.send_once(ctx)
        if rep.outcome == "did_not_run":
            sys.stderr.write(f"autohotfix: {rep.reason}\n")
        _print(asdict(rep))
        return _CODES[rep.outcome]
    code, out = nr.notify_test(ctx, a.channel) if a.action == "test" else nr.status(ctx)
    if isinstance(out, str):
        sys.stderr.write(f"autohotfix: {out}\n")
        return code
    _print(out)
    return code
