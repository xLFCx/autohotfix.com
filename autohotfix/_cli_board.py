# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`board passwd`: set the board admin password (decisions 0067 r1, 0044).

The password is read from the terminal twice, or once from stdin with `--stdin`; there is no
option that takes it on argv. Exit 0 written, 2 refused (the message never holds the password).
"""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from autohotfix._secret import SecretProblem
from autohotfix.board import auth

_BAD_ARGS = "bad arguments to `board` (values not shown); a password is never taken from argv"


def _fixed_error(self, message: str) -> None:
    """argparse echoes the offending value; a password typed in the wrong place must not show."""
    sys.stderr.write(f"autohotfix: {_BAD_ARGS}\n")
    raise SystemExit(2)


def add_parsers(sub, parser_class) -> None:
    quiet = type("_QuietParser", (parser_class,), {"error": _fixed_error})
    board = type(
        "_BoardParser",
        (quiet,),
        {"parse_known_args": _board_parse},
    )
    saved, sub._parser_class = sub._parser_class, board
    try:
        b = sub.add_parser("board", help="the web board (decision 0067)")
    finally:
        sub._parser_class = saved
    bsub = b.add_subparsers(dest="board", required=True, parser_class=quiet)
    p = bsub.add_parser("passwd", help="set the board admin password")
    p.add_argument("--secrets-dir", required=True, type=Path)
    p.add_argument("--stdin", action="store_true", help="read one line from stdin, not a terminal")


def _board_parse(self, args=None, namespace=None):
    """Unknown arguments under `board` are reported here, not by the top-level parser."""
    ns, extras = argparse.ArgumentParser.parse_known_args(self, args, namespace)
    if extras:
        self.error("")
    return ns, extras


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
    try:
        pw = _read(a.stdin)
        if pw:
            pw.encode("utf-8")  # surrogateescape bytes from a C locale fail here
    except UnicodeError:
        return _refuse("the password must be valid UTF-8")
    if pw is None:
        return _refuse("no terminal: use --stdin to read the password from stdin")
    if not pw:
        return _refuse("the two entries did not match, or nothing was entered")
    try:
        auth.write_password(a.secrets_dir, pw)
    except auth.PasswordTooShort as e:
        return _refuse(str(e))
    except (OSError, SecretProblem) as e:
        return _refuse(f"cannot write the password file: {type(e).__name__}")
    sys.stdout.write("board password set\n")
    return 0
