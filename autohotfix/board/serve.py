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
from wsgiref.simple_server import ServerHandler, WSGIRequestHandler, WSGIServer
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


class _SoftwareHandler(ServerHandler):
    server_software = "autohotfix"  # no server or Python version in the Server header


class _Handler(WSGIRequestHandler):
    timeout = SOCKET_TIMEOUT
    server_version = "autohotfix"
    sys_version = ""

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
