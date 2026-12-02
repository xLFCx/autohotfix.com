# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`board serve`: a threaded WSGI server on loopback only (decisions 0067 r7 r8, 0044), and the
front unix socket nginx reaches the board through (decision 0077 r3).

A request is a front request if and only if the unix-socket handler set `environ[FRONT_KEY]`;
the loopback handler removes that key. No header, query or body can set it (WSGI header keys
start with `HTTP_`).

The request log is one line on stderr: method, path without its query string, and status. No
client address, cookie, header or body is ever written, and a server error logs a fixed line,
never a traceback (a traceback could carry a request value).
"""

from __future__ import annotations

import os
import re
import socket
import socketserver
import stat
import sys
from collections.abc import Callable
from pathlib import Path
from socketserver import ThreadingMixIn
from wsgiref.simple_server import ServerHandler, WSGIRequestHandler, WSGIServer
from wsgiref.simple_server import make_server as _make

LOOPBACK = ("127.0.0.1", "::1")
SOCKET_TIMEOUT = 10.0  # seconds: a body shorter than its Content-Length cannot pin a thread
FRONT_KEY = "autohotfix.front"  # set only by the front socket's handler (0077 r3)
FRONT_MODE = 0o660
_SUN_PATH_MAX = 107  # bytes in sockaddr_un.sun_path, less the NUL
# nginx's `proxy_pass http://unix:<path>:` ends the path at the first ':', so a ':' (and '?' or
# '%', which a URL reads) would silently proxy elsewhere; the rest would break or inject into the
# generated config. One set, used by both `check_front_path` and `nginx_conf.render`.
_SOCKET_UNSAFE = re.compile(r"[\s;{}\"'`\\$#:?%]")
SOCKET_PATH_CHARS_TEXT = (
    "must not contain whitespace, quotes, ':', '?', '%', ';', '{', '}' or other special characters"
)


def socket_path_ok(path: str | os.PathLike) -> bool:
    """True when nginx can name `path` in `proxy_pass http://unix:<path>:` unchanged (0077 r3)."""
    s = os.fspath(path)
    return isinstance(s, str) and s.isprintable() and not _SOCKET_UNSAFE.search(s)


def check_listen(host: str) -> None:
    """Refuse anything but a loopback literal, before any socket is made (0067 r7)."""
    if host not in LOOPBACK:
        raise ValueError("the board listens on 127.0.0.1 or ::1 only")


def _clean(path: str) -> str:
    """The path alone (no query), printable ASCII only, bounded."""
    path = path.partition("?")[0].partition("#")[0][:200]
    return "".join(c if " " < c <= "~" else "?" for c in path)


class _SoftwareHandler(ServerHandler):
    server_software = "autohotfix"  # no server or Python version in the Server header


class _Handler(WSGIRequestHandler):
    timeout = SOCKET_TIMEOUT
    server_version = "autohotfix"
    sys_version = ""

    def get_environ(self):
        """wsgiref's environ, never carrying the front marker (0077 r3, defence in depth)."""
        env = super().get_environ()
        env.pop(FRONT_KEY, None)
        return env

    def handle(self):
        """wsgiref's own handle(), with the Server header carrying no version."""
        self.raw_requestline = self.rfile.readline(65537)
        if len(self.raw_requestline) > 65536:
            self.requestline = self.request_version = self.command = ""
            self.send_error(414)
            return
        if not self.parse_request():  # an error response has been sent
            return
        handler = _SoftwareHandler(
            self.rfile, self.wfile, self.get_stderr(), self.get_environ(), multithread=False
        )
        handler.request_handler = self
        handler.run(self.server.get_app())

    def send_error(self, code, message=None, explain=None):
        """0067 r6: even a request the parser refuses gets the board headers and a fixed body
        that echoes nothing the client sent (not the version token, not the line)."""
        from autohotfix.board.app import HEADERS

        body = f"{code} {self.responses.get(code, ('error',))[0]}\n".encode("ascii", "replace")
        if self.request_version == "HTTP/0.9":
            self.request_version = "HTTP/1.0"  # a version-less line still gets the headers
        self.send_response_only(code)  # standard phrase, never the client's text
        for k, v in [("Content-Type", "text/plain; charset=utf-8"), *HEADERS]:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        self.log_request(code)
        if self.command != "HEAD":
            self.wfile.write(body)

    def log_request(self, code="-", size="-"):
        method = "".join(c for c in getattr(self, "command", None) or "-" if " " < c <= "~")[:16]
        path = _clean(getattr(self, "path", None) or "-")
        sys.stderr.write(f"board: {method or '-'} {path} {code}\n")

    def log_message(self, format, *args):  # parse errors etc.: fixed text only
        sys.stderr.write("board: bad request\n")


class _Server(ThreadingMixIn, WSGIServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        sys.stderr.write(f"board: connection error {sys.exc_info()[0].__name__}\n")


class _Server6(_Server):
    address_family = socket.AF_INET6


def make_server(host: str, port: int, app: Callable, timeout: float = SOCKET_TIMEOUT) -> WSGIServer:
    check_listen(host)
    handler = type("_BoardHandler", (_Handler,), {"timeout": timeout})
    return _make(host, port, app, _Server6 if ":" in host else _Server, handler)


# ---- the front socket (0077 r3) --------------------------------------------------------------


class _FrontHandler(_Handler):
    """The loopback handler, marking its requests as front requests. A unix peer has no
    address: REMOTE_ADDR and REMOTE_HOST are empty, and the log line is unchanged."""

    def setup(self):
        self.client_address = ("", 0)  # accept() gives '' for AF_UNIX; wsgiref indexes [0]
        super().setup()

    def get_environ(self):
        env = super().get_environ()
        env["REMOTE_ADDR"] = env["REMOTE_HOST"] = ""
        env[FRONT_KEY] = True
        return env


class _FrontServer(_Server):
    address_family = socket.AF_UNIX
    allow_reuse_address = False
    allow_reuse_port = False

    def server_bind(self):
        """Bind with no access for anyone else until the mode is set (umask 0177), then a fixed
        SERVER_NAME/SERVER_PORT: a socket path is not a host name."""
        old = os.umask(0o177)
        try:
            socketserver.TCPServer.server_bind(self)
        finally:
            os.umask(old)
        self.server_name, self.server_port = "localhost", 0
        self.setup_environ()


def check_front_path(path: Path) -> None:
    """Refuse a front socket path before anything binds (0077 r3). Fixed texts only."""
    path = Path(path)
    if not path.is_absolute():
        raise ValueError("the front socket path must be absolute")
    if not socket_path_ok(path):
        raise ValueError(f"the front socket path {SOCKET_PATH_CHARS_TEXT}")
    if len(os.fsencode(path)) > _SUN_PATH_MAX:
        raise ValueError("the front socket path is too long")
    try:
        parent = os.stat(path.parent)
    except OSError:
        parent = None
    if parent is None or not stat.S_ISDIR(parent.st_mode):
        raise ValueError("the front socket's directory does not exist")
    if parent.st_mode & stat.S_IWOTH:
        raise ValueError("the front socket's directory must not be world-writable")
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError:
        raise ValueError("cannot read the front socket path") from None
    if not stat.S_ISSOCK(st.st_mode):
        raise ValueError("the front socket path exists and is not a socket")


def _remove_stale(path: Path) -> None:
    """A socket nobody listens on (left by a crash) is removed; a live one is refused."""
    if not os.path.lexists(path):
        return
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        probe.settimeout(1.0)
        probe.connect(os.fspath(path))
    except ConnectionRefusedError:
        pass  # stale
    except FileNotFoundError:
        return
    except OSError:
        raise ValueError("cannot tell whether the front socket is in use") from None
    else:
        raise ValueError("another process is serving on the front socket")
    finally:
        probe.close()
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    except OSError:
        raise ValueError("cannot remove the stale front socket") from None


def _unlink_ours(path: Path, ino: int | None) -> None:
    """Best effort: remove the socket file, only when it is still the one this board made."""
    try:
        if ino is not None and os.lstat(path).st_ino == ino:
            os.unlink(path)
    except OSError:
        pass


def make_front_server(path: Path, app: Callable, timeout: float = SOCKET_TIMEOUT) -> WSGIServer:
    """The front socket server (0077 r3): mode 0660, the directory's group. Raises ValueError
    with a fixed text for a refused path, OSError when the bind fails."""
    path = Path(path)
    check_front_path(path)
    _remove_stale(path)
    handler = type("_BoardFrontHandler", (_FrontHandler,), {"timeout": timeout})
    server = _FrontServer(os.fspath(path), handler)
    server.set_app(app)
    try:
        st = os.lstat(path)
        server.front_ino = st.st_ino
    except OSError:
        server.server_close()
        raise ValueError("cannot read the front socket after binding") from None
    # The group first, then the mode: the socket is never 0660 while it still has the wrong group.
    try:
        gid = os.stat(path.parent).st_gid
        if st.st_gid != gid:
            os.chown(path, -1, gid)
    except OSError:
        server.server_close()
        _unlink_ours(path, st.st_ino)
        raise ValueError("cannot give the front socket to its directory's group") from None
    try:
        os.chmod(path, FRONT_MODE)
    except OSError:
        server.server_close()
        _unlink_ours(path, st.st_ino)
        raise ValueError("cannot set the front socket's mode") from None
    return server


def close_front(server: WSGIServer, path: Path) -> None:
    """Close the front server and remove its socket file (best effort, 0077 r3)."""
    try:
        server.server_close()
    finally:
        _unlink_ours(Path(path), getattr(server, "front_ino", None))
