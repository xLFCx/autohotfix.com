# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`board passwd`: set the board admin password (decisions 0067 r1, 0044).

The password is read from the terminal twice, or once from stdin with `--stdin`; there is no
option that takes it on argv. Exit 0 written, 2 refused (the message never holds the password).
"""

from __future__ import annotations

import getpass
import sys
from pathlib import Path

from autohotfix._secret import SecretProblem
from autohotfix.board import auth


def add_parsers(sub, parser_class) -> None:
    b = sub.add_parser("board", help="the web board (decision 0067)")
    bsub = b.add_subparsers(dest="board", required=True, parser_class=parser_class)
    p = bsub.add_parser("passwd", help="set the board admin password")
    p.add_argument("--secrets-dir", required=True, type=Path)
    p.add_argument("--stdin", action="store_true", help="read one line from stdin, not a terminal")
    _no_echo(p)


def _no_echo(p) -> None:
    """argparse echoes unknown arguments; a password typed after a wrong flag must not be shown."""
    real = p.parse_known_args

    def parse_known_args(args=None, namespace=None):
        ns, extras = real(args, namespace)
        if extras:
            p.error("unrecognized arguments (not shown); a password is never taken from argv")
        return ns, extras

    p.parse_known_args = parse_known_args


def _refuse(why: str) -> int:
    sys.stderr.write(f"autohotfix: {why}\n")
    return 2


def _read(use_stdin: bool) -> str | None:
    if use_stdin:
        line = sys.stdin.readline()
        return line.removesuffix("\n")
    if not sys.stdin.isatty():
        return None
    first = getpass.getpass("New board password: ")
    return first if first == getpass.getpass("Repeat it: ") else ""


def run(a) -> int:
    pw = _read(a.stdin)
    if pw is None:
        return _refuse("no terminal: use --stdin to read the password from stdin")
    if not pw:
        return _refuse("the two entries did not match, or nothing was entered")
    try:
        auth.write_password(a.secrets_dir, pw)
    except ValueError as e:
        return _refuse(str(e))
    except (OSError, SecretProblem) as e:
        return _refuse(f"cannot write the password file: {type(e).__name__}")
    sys.stdout.write("board password set\n")
    return 0
