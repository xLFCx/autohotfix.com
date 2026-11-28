# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`board serve`: a threaded WSGI server on loopback only (decisions 0067 r7 r8, 0044).

The request log is one line on stderr: method, path without its query string, and status. No
client address, cookie, header or body is ever written, and a server error logs a fixed line,
never a traceback (a traceback could carry a request value).
"""

from __future__ import annotations

import socket
import sys
from collections.abc import Callable
from socketserver import ThreadingMixIn
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer
from wsgiref.simple_server import make_server as _make

LOOPBACK = ("127.0.0.1", "::1")
SOCKET_TIMEOUT = 10.0  # seconds: a body shorter than its Content-Length cannot pin a thread


def check_listen(host: str) -> None:
    """Refuse anything but a loopback literal, before any socket is made (0067 r7)."""
    if host not in LOOPBACK:
        raise ValueError("the board listens on 127.0.0.1 or ::1 only")


def _clean(path: str) -> str:
    """The path alone (no query), printable ASCII only, bounded."""
    path = path.partition("?")[0].partition("#")[0][:200]
    return "".join(c if " " < c <= "~" else "?" for c in path)


class _Handler(WSGIRequestHandler):
    timeout = SOCKET_TIMEOUT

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
