# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix board passwd` (decisions 0067 r1, 0044)."""

from __future__ import annotations

import getpass
import io
import os
import sys
import threading
import time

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


@pytest.mark.parametrize(
    "extra",
    [
        ["passwd", "--secrets-dir", "{d}", "--password", PW],
        ["passwd", "--secrets-dir", "{d}", "--pw", PW],
        [PW],
        ["passwd", "--stdin=" + PW, "--secrets-dir", "{d}"],
        ["--x=" + PW, "passwd", "--secrets-dir", "{d}"],
        ["passwd", "--secrets-dir", "{d}", PW],
        ["passwd", "--secrets-dir", "{d}", "--stdin", "extra-" + PW],
    ],
)
def test_cli_passwd_never_reads_argv(sdir, capsys, extra):
    """decision 0067 r1 and r8: no option takes the password; argparse never echoes it."""
    argv = ["board", *[x.replace("{d}", str(sdir)) for x in extra]]
    code, out, err = run(argv, capsys)
    assert code == 2 and PW not in out + err
    assert not (sdir / auth.PASSWORD_FILE).exists()


class _BadStdin:
    def __init__(self, text=None, exc=None):
        self.text, self.exc = text, exc

    def readline(self):
        if self.exc:
            raise self.exc
        return self.text

    def isatty(self):
        return False


@pytest.mark.parametrize(
    "stdin",
    [
        _BadStdin(text="abcdefghij\udcffklm\n"),  # C locale: surrogateescape
        _BadStdin(exc=UnicodeDecodeError("utf-8", b"abcdefghij\xffklm", 10, 11, "invalid")),
    ],
)
def test_cli_passwd_stdin_undecodable_refused(sdir, capsys, monkeypatch, stdin):
    """decision 0067 r8 and decision 0044: no byte, position or traceback; exit 2."""
    monkeypatch.setattr(sys, "stdin", stdin)
    code, out, err = run(["board", "passwd", "--secrets-dir", str(sdir), "--stdin"], capsys)
    assert code == 2 and err == "autohotfix: the password must be valid UTF-8\n" and not out
    assert not (sdir / auth.PASSWORD_FILE).exists()


def test_cli_passwd_bad_dir_refused(tmp_path, capsys, monkeypatch):
    """decision 0044: a missing directory is a refusal, not a traceback."""
    monkeypatch.setattr(sys, "stdin", io.StringIO(PW + "\n"))
    code, out, err = run(
        ["board", "passwd", "--secrets-dir", str(tmp_path / "nope"), "--stdin"], capsys
    )
    assert code == 2 and PW not in out + err and "Traceback" not in err


def test_stdin_crlf_stripped_once(sdir, capsys, monkeypatch):
    """decision 0067 r1, 0044: --stdin strips exactly one trailing CRLF; the password is the rest."""
    monkeypatch.setattr(sys, "stdin", io.StringIO(PW + "\r\n"))
    code, out, err = run(["board", "passwd", "--secrets-dir", str(sdir), "--stdin"], capsys)
    assert code == 0 and PW not in out + err
    stored = (sdir / auth.PASSWORD_FILE).read_text().strip()
    assert auth.check_password(PW, stored) and not auth.check_password(PW + "\r", stored)


def test_inner_cr_refused(sdir, capsys, monkeypatch):
    """decision 0067 r1, 0044: any other CR is refused, no file, and the message holds no password."""
    for text in (PW + "\r\r\n", PW + "\rx\n", PW + "\r", PW + "\nsecond\n", PW + "\n\n"):
        monkeypatch.setattr(sys, "stdin", io.StringIO(text))
        code, out, err = run(["board", "passwd", "--secrets-dir", str(sdir), "--stdin"], capsys)
        assert code == 2 and "the password must be one line" in err
        assert PW not in out + err and not (sdir / auth.PASSWORD_FILE).exists()


def test_passwd_dir_fsync_failure_still_exit_0(sdir, capsys, monkeypatch):
    """decision 0021, 0067 r1, 0044: a failed directory fsync after the rename is a warning, exit 0."""
    import errno
    import os

    real = os.fsync

    def flaky(fd):
        if os.path.isdir(f"/proc/self/fd/{fd}"):
            raise OSError(errno.EIO, "io")
        return real(fd)

    monkeypatch.setattr(os, "fsync", flaky)
    monkeypatch.setattr(sys, "stdin", io.StringIO(PW + "\n"))
    code, out, err = run(["board", "passwd", "--secrets-dir", str(sdir), "--stdin"], capsys)
    f = sdir / auth.PASSWORD_FILE
    assert code == 0 and "board password set" in out and PW not in out + err
    assert err == (
        "autohotfix: the password was written; the directory sync failed, "
        "so it may not survive a power cut\n"
    )
    assert f.stat().st_mode & 0o777 == 0o600
    assert auth.check_password(PW, f.read_text().strip())


# --- `board serve` import flags (decision 0073 r1, r5) ---


class _FakeServer:
    server_port = 1

    def serve_forever(self):
        raise KeyboardInterrupt

    def server_close(self):
        pass


def _serve(tmp_path, monkeypatch, capsys, extra):
    from autohotfix.board import app as board_app
    from autohotfix.board import serve

    made = []

    def fake(host, port, wsgi):
        made.append(wsgi)
        return _FakeServer()

    seen = []
    real = board_app.BoardCtx
    monkeypatch.setattr(
        board_app, "BoardCtx", lambda *a, **k: seen.append(real(*a, **k)) or seen[-1]
    )
    monkeypatch.setattr(serve, "make_server", fake)
    d = str(tmp_path)
    argv = ["board", "serve", "--config-dir", d, "--state", d, "--secrets-dir", d, *extra]
    code, _out, err = run(argv, capsys)
    return code, err, (seen[-1] if seen else None), made


_FLAGS = ("--keys-dir", "--known-hosts", "--import-without-tls")


@pytest.mark.parametrize(
    "given", [(0,), (1,), (2,), (0, 1), (0, 2), (1, 2)], ids=lambda g: "+".join(map(str, g))
)
def test_serve_import_flags_all_or_none(tmp_path, monkeypatch, capsys, given):
    """decision 0073 r1: one or two of the three import flags is refused before listening."""
    extra = []
    for i in given:
        extra += [_FLAGS[i]] if i == 2 else [_FLAGS[i], str(tmp_path / f"f{i}")]
    code, err, _ctx, made = _serve(tmp_path, monkeypatch, capsys, extra)
    assert code == 2 and not made
    assert err == (
        "autohotfix: the import needs --keys-dir, --known-hosts and --import-without-tls together\n"
    )


def test_serve_import_flags_none_leaves_import_off(tmp_path, monkeypatch, capsys):
    code, _err, ctx, made = _serve(tmp_path, monkeypatch, capsys, [])
    assert code == 0 and made and ctx.importer is None


def test_serve_import_flags_all_sets_importer(tmp_path, monkeypatch, capsys):
    k, kh = tmp_path / "keys", tmp_path / "kh"
    extra = ["--keys-dir", str(k), "--known-hosts", str(kh), "--import-without-tls"]
    code, _err, ctx, made = _serve(tmp_path, monkeypatch, capsys, extra)
    assert code == 0 and made
    assert ctx.importer.keys_dir == k and ctx.importer.known_hosts == kh


def test_serve_removes_leftover_key_dirs(tmp_path, monkeypatch, capsys):
    """decision 0073 r5: leftover autohotfix-board-key-* dirs in the temp dir go at start."""
    import tempfile

    from autohotfix.board import _import_body

    tmp = tmp_path / "tmp"
    tmp.mkdir()
    left = tmp / f"{_import_body.KEY_DIR_PREFIX}abc123"
    left.mkdir(mode=0o700)
    (left / "key").write_bytes(b"sentinel-key-body")
    other = tmp / "unrelated"
    other.mkdir()
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmp))
    code, err, _ctx, _made = _serve(tmp_path, monkeypatch, capsys, [])
    assert code == 0 and not left.exists() and other.is_dir()
    assert "sentinel" not in err


def test_serve_removes_leftover_token_temp_files(tmp_path, monkeypatch, capsys):
    """decision 0074 r5: a token temp file left by a killed board goes at start."""
    left = tmp_path / f".proxmox-lab.token.{'0' * 16}.tmp"
    left.write_bytes(b"SECRET-SENTINEL-7f3a")
    kept = tmp_path / "proxmox-lab.token"
    kept.write_bytes(b"live")
    code, err, _ctx, _made = _serve(tmp_path, monkeypatch, capsys, [])
    assert code == 0 and not left.exists() and kept.read_bytes() == b"live"
    assert "board: removed 1 leftover token temp file(s)\n" in err
    assert "SECRET-SENTINEL" not in err


def test_serve_without_token_leftovers_says_nothing(tmp_path, monkeypatch, capsys):
    code, err, _ctx, _made = _serve(tmp_path, monkeypatch, capsys, [])
    assert code == 0 and "leftover token" not in err


# --- `board serve` shutdown: SIGTERM like Ctrl-C, a running import stops (decision 0073 r10) ---


def _serve_during(tmp_path, monkeypatch, capsys, during):
    """`board serve` whose server runs `during(ctx)` and then raises KeyboardInterrupt."""
    from autohotfix.board import app as board_app
    from autohotfix.board import serve

    seen = []
    real = board_app.BoardCtx
    monkeypatch.setattr(
        board_app, "BoardCtx", lambda *a, **k: seen.append(real(*a, **k)) or seen[-1]
    )

    class Server(_FakeServer):
        def serve_forever(self):
            during(seen[-1])
            raise KeyboardInterrupt

    monkeypatch.setattr(serve, "make_server", lambda host, port, wsgi: Server())
    d = str(tmp_path)
    argv = ["board", "serve", "--config-dir", d, "--state", d, "--secrets-dir", d]
    code, _out, err = run(argv, capsys)
    return code, err, seen[-1]


@pytest.fixture
def keep_sigterm():
    import signal

    before = signal.getsignal(signal.SIGTERM)
    yield before
    signal.signal(signal.SIGTERM, before)


def _hold_import(ctx, release_after):
    """A helper thread holds the import lock, as a running import does; returns when held."""
    held, done = threading.Event(), {}

    def hold():
        with ctx.import_busy:
            held.set()
            if release_after is None:
                ctx.never.wait(10)
            else:
                time.sleep(release_after)
            done["at"] = time.monotonic()

    ctx.never = threading.Event()
    t = threading.Thread(target=hold, daemon=True)
    t.start()
    assert held.wait(10)
    return t, done


def test_sigterm_sets_stop_and_waits_for_import(tmp_path, monkeypatch, capsys, keep_sigterm):
    """decision 0073 r10: on shutdown the import is told to stop and `board serve` waits for it
    (up to STOP_WAIT_S); past that it exits 0 with one stderr line."""
    from autohotfix import _cli_board

    assert _cli_board.STOP_WAIT_S == 120
    box = {}

    def during(ctx):
        box["t"], box["done"] = _hold_import(ctx, 0.2)

    code, err, ctx = _serve_during(tmp_path, monkeypatch, capsys, during)
    returned = time.monotonic()
    assert code == 0 and ctx.import_stop.is_set()
    assert "at" in box["done"] and returned >= box["done"]["at"]
    assert "stopped while an import was running" not in err
    box["t"].join(5)

    monkeypatch.setattr(_cli_board, "STOP_WAIT_S", 0.1)

    def stuck(ctx):
        box["ctx"] = ctx
        box["t"], box["done"] = _hold_import(ctx, None)

    try:
        code, err, ctx = _serve_during(tmp_path, monkeypatch, capsys, stuck)
        assert code == 0 and ctx.import_stop.is_set() and box["done"] == {}
        assert err.endswith("board: stopped while an import was running\n")
    finally:
        box["ctx"].never.set()
        box["t"].join(5)


def test_sigterm_handler_installed(tmp_path, monkeypatch, capsys, keep_sigterm):
    """decision 0073 r10: while serving, SIGTERM raises KeyboardInterrupt (the Ctrl-C path);
    the previous handler is back once `board serve` returns."""
    import signal

    box = {}

    def during(ctx):
        h = signal.getsignal(signal.SIGTERM)
        box["callable"] = callable(h)
        with pytest.raises(KeyboardInterrupt):
            h(signal.SIGTERM, None)
        box["raised"] = True

    code, _err, _ctx = _serve_during(tmp_path, monkeypatch, capsys, during)
    assert code == 0 and box == {"callable": True, "raised": True}
    assert signal.getsignal(signal.SIGTERM) is keep_sigterm


# --- a second Ctrl-C during the stop wait (decision 0074 r11) ---


def test_second_sigint_during_stop_wait_exits_without_traceback(tmp_path):
    """`_stop_import` waits on a held import lock; a SIGINT during the wait ends the process at
    once: exit 130, one stderr line, no traceback."""
    import signal
    import subprocess
    import sys

    code = (
        "import signal, sys, threading\n"
        "from autohotfix import _cli_board\n"
        "class Ctx:\n"
        "    import_stop = threading.Event()\n"
        "    import_busy = threading.Lock()\n"
        "ctx = Ctx()\n"
        "ctx.import_busy.acquire()\n"
        "_cli_board.STOP_WAIT_S = 30\n"
        "class Busy:\n"  # 'ready' only once the second-SIGINT handler is in place
        "    def acquire(self, timeout):\n"
        "        assert signal.getsignal(signal.SIGINT) is _cli_board._stop_at_once\n"
        "        sys.stderr.write('ready\\n'); sys.stderr.flush()\n"
        "        return lock.acquire(timeout=timeout)\n"
        "lock = ctx.import_busy\n"
        "ctx.import_busy = Busy()\n"
        "_cli_board._stop_import(ctx)\n"
        "sys.stderr.write('returned\\n')\n"
    )
    p = subprocess.Popen(
        [sys.executable, "-c", code], stderr=subprocess.PIPE, text=True, cwd=os.getcwd()
    )
    assert p.stderr.readline() == "ready\n"
    p.send_signal(signal.SIGINT)
    err = p.stderr.read()
    assert p.wait(10) == 130
    assert "board: stopped at once\n" in err
    assert "Traceback" not in err and "returned" not in err


def test_sigint_handler_is_restored_after_the_wait(monkeypatch):
    import signal

    from autohotfix import _cli_board

    ctx = type("C", (), {})()
    ctx.import_stop = threading.Event()
    ctx.import_busy = threading.Lock()
    before = signal.getsignal(signal.SIGINT)
    _cli_board._stop_import(ctx)
    assert signal.getsignal(signal.SIGINT) is before
