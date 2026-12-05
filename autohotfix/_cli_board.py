# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`board passwd`, `board claim-reset`, `board serve`, `board tls-init` and `board tls-show`
(decisions 0067 r1, 0044, 0077 r1, 0078 r1).

`board serve` runs the board (pages, and the seven actions of 0069) on a loopback address
(see `board/serve.py`), and with `--front-socket` also on a unix socket for the nginx TLS front
(0077 r3).

`board tls-init` makes the self-signed key and certificate the nginx front presents and prints
its SHA-256 fingerprint; `board tls-show` prints it again (see `board/tls.py`).

`board passwd` sets the board admin password. The password is read from the terminal twice, or
read from stdin until end of input with `--stdin`; there is no option that takes it on argv.
Exit 0 written, 2 refused (the message never holds the password).
"""

from __future__ import annotations

import argparse
import getpass
import os
import signal
import sys
import threading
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
    p.add_argument(
        "--stdin",
        action="store_true",
        help="read the password from stdin until end of input, not a terminal",
    )
    cr = bsub.add_parser(
        "claim-reset",
        help="remove the admin password and make a new claim code (decision 0078); prints it",
    )
    cr.add_argument("--secrets-dir", required=True, type=Path)
    sv = bsub.add_parser("serve", help="serve the board on loopback (pages and actions)")
    sv.add_argument("--config-dir", required=True, type=Path)
    sv.add_argument("--state", required=True, type=Path)
    sv.add_argument("--secrets-dir", required=True, type=Path)
    sv.add_argument("--listen", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8080)
    sv.add_argument("--keys-dir", type=Path, help="enables the import, with the next two")
    sv.add_argument("--known-hosts", type=Path, help="enables the import, with the other two")
    sv.add_argument(
        "--import-without-tls",
        action="store_true",
        help="enable the import; only when the path to the board is already encrypted "
        "(an SSH tunnel to the loopback port) (decision 0073)",
    )
    sv.add_argument(
        "--front-socket",
        type=Path,
        help="also serve on this unix socket for the nginx TLS front; needs board-tls.crt in "
        "--tls-dir (decision 0077)",
    )
    sv.add_argument(
        "--tls-dir",
        type=Path,
        help="where board-tls.crt is (default: --secrets-dir); the appliance keeps its TLS pair "
        "in a root-owned directory (decision 0078 r4)",
    )

    sv.add_argument(
        "--appliance-status",
        type=Path,
        help="the appliance image's patch status file; the board shows a notice strip from it "
        "(decision 0078); not given on every other install",
    )

    ti = bsub.add_parser("tls-init", help="make the board's self-signed TLS key and certificate")
    ti.add_argument("--secrets-dir", required=True, type=Path)
    ti.add_argument("--name", action="append", default=[], help="a DNS name (repeatable)")
    ti.add_argument("--ip", action="append", default=[], help="an address (repeatable)")
    ti.add_argument("--days", type=int, default=3650)
    ti.add_argument(
        "--replace", action="store_true", help="rename the old pair to *.bak.<stamp> first"
    )
    ts = bsub.add_parser("tls-show", help="print the board certificate's fingerprint")
    ts.add_argument("--secrets-dir", required=True, type=Path)
    nc = bsub.add_parser("nginx-conf", help="print the nginx config for the board's TLS front")
    nc.add_argument("--secrets-dir", required=True, type=Path)
    nc.add_argument("--socket", required=True, type=Path)
    nc.add_argument("--https-port", type=int, default=443)
    nc.add_argument("--http-port", type=int, default=80)
    nc.add_argument("--out", type=Path, help="write the config here (atomic, 0644), not stdout")


def _board_parse(self, args=None, namespace=None):
    """Unknown arguments under `board` are reported here, not by the top-level parser."""
    ns, extras = argparse.ArgumentParser.parse_known_args(self, args, namespace)
    if extras:
        self.error("")
    return ns, extras


def _refuse(why: str) -> int:
    sys.stderr.write(f"autohotfix: {why}\n")
    return 2


class _OneLine(Exception):
    """The stdin password held a stray CR or LF (0067); carries no text."""


def _read(use_stdin: bool) -> str | None:
    if use_stdin:
        line = sys.stdin.readline()
        line.encode("utf-8")  # a bad byte is a UTF-8 refusal before anything else is read
        rest = sys.stdin.read()  # all of stdin: a second line is refused, not ignored
        line = line.removesuffix("\r\n") if line.endswith("\r\n") else line.removesuffix("\n")
        if rest or "\r" in line or "\n" in line:
            raise _OneLine
        return line
    if not sys.stdin.isatty():
        return None
    first = getpass.getpass("New board password: ")
    return first if first == getpass.getpass("Repeat it: ") else ""


def _warn_address_named(config_dir) -> None:
    """One stderr line per host or hypervisor id that contains an address (decision 0072 r7).
    An unloadable config is not this check's business: the pages say "cannot tell"."""
    from autohotfix.config import ConfigError, load_live
    from autohotfix.views.names import address_named

    try:
        names = address_named(load_live(config_dir)[1])
    except (ConfigError, OSError, ValueError):
        return
    for n in names:
        sys.stderr.write(
            f"board: host or hypervisor id {n} contains an address; the /setup mask cannot "
            "hide it on other pages; rename it in the config\n"
        )


_IMPORT_FLAGS = "the import needs --keys-dir, --known-hosts and --import-without-tls together"


def _importer(a):
    """The import config, None when no import flag is given, else ValueError (0073 r1). It is
    set by `--keys-dir` and `--known-hosts` with `--import-without-tls` (the tunnel too) or
    `--front-socket` (the front only) (0077 r5)."""
    from autohotfix.board import app

    given = (a.keys_dir is not None, a.known_hosts is not None, a.import_without_tls)
    if not any(given):
        return None
    front = getattr(a, "front_socket", None) is not None
    if not (given[0] and given[1] and (a.import_without_tls or front)):
        raise ValueError(_IMPORT_FLAGS)
    return app.ImportCfg(a.keys_dir, a.known_hosts, tunnel_ok=a.import_without_tls)


def _remove_key_leftovers() -> None:
    """A pasted key's temp dir left by a killed board goes at start (decision 0073 r5)."""
    import tempfile

    from autohotfix.board import _import_body

    n = _import_body.remove_leftovers(Path(tempfile.gettempdir()))
    if n:
        sys.stderr.write(f"board: removed {n} leftover import key dir(s)\n")


def _remove_token_leftovers(secrets_dir) -> None:
    """A token temp file left by a board killed mid-write goes at start (decision 0074 r5)."""
    from autohotfix.board import _hv_secret

    n = _hv_secret.remove_token_leftovers(Path(secrets_dir))
    if n:
        sys.stderr.write(f"board: removed {n} leftover token temp file(s)\n")


STOP_WAIT_S = 120  # seconds `board serve` waits for a running import to stop (0073 r10)


def _interrupt(signum, frame):
    raise KeyboardInterrupt


def _sigterm_as_interrupt():
    """SIGTERM takes the Ctrl-C path (decision 0073 r10). Returns the previous handler to
    restore, or None off the main thread, where a handler cannot be installed."""
    if threading.current_thread() is not threading.main_thread():
        return None
    return signal.signal(signal.SIGTERM, _interrupt)


def _restore(previous) -> None:
    if previous is not None:
        signal.signal(signal.SIGTERM, previous)


def _stop_at_once(signum, frame):
    """A second Ctrl-C during the stop wait: leave now, without a traceback (0074 r11)."""
    sys.stderr.write("board: stopped at once\n")
    sys.stderr.flush()
    os._exit(130)


def _stop_import(ctx) -> None:
    """Tell a running import to stop before its next host, and wait for it (0073 r10): the
    request threads are daemons, so returning early would cut it mid-host. A second SIGINT
    during the wait ends the process at once; the previous handler is back afterwards."""
    ctx.import_stop.set()
    on_main = threading.current_thread() is threading.main_thread()
    previous = signal.signal(signal.SIGINT, _stop_at_once) if on_main else None
    try:
        if ctx.import_busy.acquire(timeout=STOP_WAIT_S):
            ctx.import_busy.release()
        else:
            sys.stderr.write("board: stopped while an import was running\n")
    finally:
        if on_main:
            signal.signal(signal.SIGINT, previous)


def _front_checks(a):
    """The certificate and the socket path, before anything binds (0077 r3): the names, or
    a refusal text."""
    from autohotfix.board import serve, tls

    watch = tls.CertWatch(a.tls_dir if a.tls_dir is not None else a.secrets_dir)
    try:
        watch.names()
    except tls.CertProblem as e:
        return None, e.reason
    try:
        serve.check_front_path(a.front_socket)
    except ValueError as e:
        return None, str(e)
    return watch.names, None


class _Front:
    """The front socket server, served in a daemon thread; stopped and removed once."""

    def __init__(self, server, path) -> None:
        self.server, self.path, self.done = server, path, False
        self.thread = threading.Thread(target=server.serve_forever, name="board-front", daemon=True)

    def stop(self) -> None:
        """Stop accepting, close, and remove the socket file (best effort)."""
        from autohotfix.board import serve

        if self.done:
            return
        self.done = True
        if self.thread.is_alive():
            self.server.shutdown()
            self.thread.join(5)
        serve.close_front(self.server, self.path)


def _serve(a) -> int:
    from datetime import UTC, datetime

    from autohotfix.board import app, serve

    try:
        serve.check_listen(a.listen)
        importer = _importer(a)
    except ValueError as e:
        return _refuse(str(e))
    if not 0 <= a.port <= 65535:
        return _refuse("the port must be 0-65535")
    names = ()
    if a.front_socket is not None:
        names, why = _front_checks(a)
        if why is not None:
            return _refuse(why)
    _remove_key_leftovers()
    _remove_token_leftovers(a.secrets_dir)
    _warn_address_named(a.config_dir)
    clock = lambda: datetime.now(UTC)
    ctx = app.BoardCtx(
        a.config_dir,
        a.state,
        a.secrets_dir,
        clock,
        auth.Sessions(clock),
        importer=importer,
        front_names=names,
        appliance_status=a.appliance_status,
    )
    wsgi = app.make_app(ctx)
    try:
        server = serve.make_server(a.listen, a.port, wsgi)
    except OSError as e:
        return _refuse(f"cannot listen: {e.strerror or type(e).__name__}")
    front = None
    if a.front_socket is not None:
        try:
            front = _Front(serve.make_front_server(a.front_socket, wsgi), a.front_socket)
        except (OSError, ValueError) as e:
            server.server_close()
            if isinstance(e, ValueError):
                return _refuse(str(e))
            return _refuse(f"cannot listen on the front socket: {e.strerror or type(e).__name__}")
    sys.stderr.write(f"board: serving on {a.listen}:{server.server_port}\n")
    if front is not None:
        front.thread.start()
        sys.stderr.write(f"board: front socket ready ({len(names())} names)\n")
    previous = _sigterm_as_interrupt()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        _restore(previous)  # a second SIGTERM during the wait ends the process at once
        if front is not None:
            front.stop()  # nothing new starts on either listener while an import stops
        _stop_import(ctx)
    finally:
        if front is not None:
            front.stop()
        server.server_close()
        _restore(previous)
    return 0


def _make_localrunner():
    from autohotfix.localrun import SubprocessRunner

    return SubprocessRunner()


def _hostname() -> str:
    import socket

    return socket.gethostname()


def _now():
    from datetime import UTC, datetime

    return datetime.now(UTC)


def _print_cert(info, expires: bool) -> None:
    sys.stdout.write(f"fingerprint {info.fingerprint}\n")
    sys.stdout.write(f"names: {', '.join(info.dns) or '(none)'}\n")
    sys.stdout.write(f"addresses: {', '.join(info.ips) or '(none)'}\n")
    if expires:
        sys.stdout.write(f"expires {info.not_after}\n")


def _tls(a) -> int:
    """`board tls-init` / `board tls-show` (0077 r1): exit 0, or 2 with one fixed line."""
    from autohotfix.board import tls

    try:
        if a.board == "tls-show":
            info = tls.read_cert(a.secrets_dir)
        else:
            lr = _make_localrunner()
            names = a.name or tls.default_names(_hostname())
            ips = a.ip or tls.default_ips(lr)
            info = tls.init(a.secrets_dir, names, ips, a.days, a.replace, lr, _now())
    except tls.CertProblem as e:
        return _refuse(e.reason)
    _print_cert(info, expires=a.board == "tls-show")
    return 0


def _nginx_conf(a) -> int:
    """`board nginx-conf` (0077 r2): print or write the config; exit 2 with one fixed line."""
    from autohotfix.board import nginx_conf
    from autohotfix.board.tls import CertProblem

    try:
        text = nginx_conf.render(a.secrets_dir, a.socket, a.https_port, a.http_port)
        if a.out is None:
            sys.stdout.write(text)
        else:
            nginx_conf.write_atomic(a.out, text)
    except CertProblem as e:
        return _refuse(e.reason)
    return 0


_getuid = os.getuid  # a seam for tests


def _claim_reset(a) -> int:
    """`board claim-reset` (0078 r1): the password file goes, a new claim code is stored hashed,
    and the code is printed once, as `claim XXXX-XXXX`, on stdout only. Exit 2, one fixed line.
    Refuses root (R9): board-claim must belong to the board user; the console runs it via su-exec."""
    from autohotfix.board import claim

    if _getuid() == 0:
        return _refuse("claim-reset must run as the board user, not root")
    try:
        try:
            os.unlink(Path(a.secrets_dir) / auth.PASSWORD_FILE)
        except FileNotFoundError:
            pass
        code = claim.new_code()
        claim.write_claim(a.secrets_dir, code)
    except (OSError, SecretProblem) as e:
        return _refuse(f"cannot reset the board claim: {type(e).__name__}")
    sys.stdout.write(f"claim {code}\n")
    return 0


def run(a) -> int:
    if a.board == "claim-reset":
        return _claim_reset(a)
    if a.board == "nginx-conf":
        return _nginx_conf(a)
    if a.board == "serve":
        return _serve(a)
    if a.board in ("tls-init", "tls-show"):
        return _tls(a)
    try:
        pw = _read(a.stdin)
        if pw:
            pw.encode("utf-8")  # surrogateescape bytes from a C locale fail here
    except UnicodeError:
        return _refuse("the password must be valid UTF-8")
    except _OneLine:
        return _refuse("the password must be one line")
    if pw is None:
        return _refuse("no terminal: use --stdin to read the password from stdin")
    if not pw:
        return _refuse("the two entries did not match, or nothing was entered")
    try:
        synced = auth.write_password(a.secrets_dir, pw)
    except auth.PasswordTooShort as e:
        return _refuse(str(e))
    except (OSError, SecretProblem) as e:
        return _refuse(f"cannot write the password file: {type(e).__name__}")
    if not synced:
        sys.stderr.write(
            "autohotfix: the password was written; the directory sync failed, "
            "so it may not survive a power cut\n"
        )
    sys.stdout.write("board password set\n")
    return 0
