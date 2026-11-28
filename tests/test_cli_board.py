# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix board passwd` (decisions 0067 r1, 0044)."""

from __future__ import annotations

import getpass
import io
import sys

import pytest

from autohotfix import cli
from autohotfix.board import auth

PW = "correct-horse-battery-example"


def run(argv, capsys):
    try:
        code = cli.main(argv)
    except SystemExit as e:
        code = e.code
    out = capsys.readouterr()
    return code, out.out, out.err


@pytest.fixture
def sdir(tmp_path):
    d = tmp_path / "secrets"
    d.mkdir(mode=0o700)
    return d


def test_cli_passwd_stdin_writes(sdir, capsys, monkeypatch):
    """decision 0067 r1: --stdin reads one line; only the trailing newline is stripped."""
    monkeypatch.setattr(sys, "stdin", io.StringIO(PW + "\n"))
    code, out, err = run(["board", "passwd", "--secrets-dir", str(sdir), "--stdin"], capsys)
    assert (code, out.strip()) == (0, "board password set")
    assert PW not in out + err
    assert auth.check_password(PW, auth.read_password(sdir))
    assert oct((sdir / auth.PASSWORD_FILE).stat().st_mode & 0o777) == "0o600"


def test_cli_passwd_stdin_keeps_inner_and_trailing_space(sdir, capsys, monkeypatch):
    """decision 0067 r1: spaces are part of a password."""
    monkeypatch.setattr(sys, "stdin", io.StringIO("  " + PW + " \n"))
    assert run(["board", "passwd", "--secrets-dir", str(sdir), "--stdin"], capsys)[0] == 0
    assert auth.check_password("  " + PW + " ", auth.read_password(sdir))


def test_cli_passwd_short_refused(sdir, capsys, monkeypatch):
    """decision 0067 r1."""
    monkeypatch.setattr(sys, "stdin", io.StringIO("short\n"))
    code, _, err = run(["board", "passwd", "--secrets-dir", str(sdir), "--stdin"], capsys)
    assert code == 2 and "12" in err and "short" not in err.replace("too short", "")
    assert not (sdir / auth.PASSWORD_FILE).exists()


def test_cli_passwd_empty_stdin_refused(sdir, capsys, monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    code, _, _ = run(["board", "passwd", "--secrets-dir", str(sdir), "--stdin"], capsys)
    assert code == 2 and not (sdir / auth.PASSWORD_FILE).exists()


def test_cli_passwd_tty_twice(sdir, capsys, monkeypatch):
    """decision 0067 r1: the terminal path asks twice."""
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    answers = iter([PW, PW])
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": next(answers))
    code, out, err = run(["board", "passwd", "--secrets-dir", str(sdir)], capsys)
    assert code == 0 and PW not in out + err
    assert auth.check_password(PW, auth.read_password(sdir))


def test_cli_passwd_tty_mismatch(sdir, capsys, monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    answers = iter([PW, PW + "x"])
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": next(answers))
    code, out, err = run(["board", "passwd", "--secrets-dir", str(sdir)], capsys)
    assert code == 2 and "match" in err and PW not in out + err
    assert not (sdir / auth.PASSWORD_FILE).exists()


def test_cli_passwd_no_tty_without_stdin_refused(sdir, capsys, monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    code, _, err = run(["board", "passwd", "--secrets-dir", str(sdir)], capsys)
    assert code == 2 and "--stdin" in err


def test_cli_passwd_never_reads_argv(sdir, capsys):
    """decision 0067 r1: no option takes the password on the command line."""
    for flag in ("--password", "--pw", "--passwd"):
        code, _, err = run(["board", "passwd", "--secrets-dir", str(sdir), flag, PW], capsys)
        assert code == 2 and PW not in err
    assert not (sdir / auth.PASSWORD_FILE).exists()


def test_cli_passwd_bad_dir_refused(tmp_path, capsys, monkeypatch):
    """decision 0044: a missing directory is a refusal, not a traceback."""
    monkeypatch.setattr(sys, "stdin", io.StringIO(PW + "\n"))
    code, out, err = run(
        ["board", "passwd", "--secrets-dir", str(tmp_path / "nope"), "--stdin"], capsys
    )
    assert code == 2 and PW not in out + err and "Traceback" not in err
