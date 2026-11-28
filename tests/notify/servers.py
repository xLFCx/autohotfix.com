# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Loopback HTTP(S) and SMTP test servers for the transport tests (decision 0041).

Both bind 127.0.0.1 port 0 and serve on one thread; `close()` stops and joins it. Nothing sleeps:
a client call returns only after the server answered, and `close()` waits for the handler.
"""

from __future__ import annotations

import base64
import http.server
import socket
import ssl
import subprocess
import threading
from dataclasses import dataclass, field
from pathlib import Path


def make_cert(d: Path) -> tuple[Path, Path]:
    """A self-signed EC certificate for CN=localhost with an IP:127.0.0.1 SAN (needs openssl)."""
    key, crt = d / "k.pem", d / "c.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"]
        + ["-nodes", "-days", "1", "-subj", "/CN=localhost"]
        + ["-addext", "subjectAltName=IP:127.0.0.1", "-keyout", str(key), "-out", str(crt)],
        check=True,
        capture_output=True,
    )
    return key, crt


def server_ctx(key: Path, crt: Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(crt), str(key))
    return ctx


@dataclass
class Http:
    status: int = 200
    location: str | None = None
    reply: bytes = b"ok"
    requests: list = field(default_factory=list)  # (method, path, headers dict, body)
    peeked: list = field(default_factory=list)  # bytes waiting after each accept (TLS only)
    _srv: http.server.HTTPServer | None = None
    _t: threading.Thread | None = None

    @property
    def port(self) -> int:
        return self._srv.server_address[1]  # type: ignore[union-attr]

    def start(self, tls: ssl.SSLContext | None = None) -> Http:
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                outer.requests.append(
                    ("POST", self.path, {k.lower(): v for k, v in self.headers.items()},
                     self.rfile.read(n))
                )  # fmt: skip
                self.send_response(outer.status)
                if outer.location:
                    self.send_header("Location", outer.location)
                self.send_header("Content-Length", str(len(outer.reply)))
                self.end_headers()
                self.wfile.write(outer.reply)

            def handle(self):
                if tls is not None:
                    try:
                        outer.peeked.append(len(self.rfile.peek(1)))
                    except OSError:
                        outer.peeked.append(0)
                super().handle()

            def log_message(self, *a):
                pass

        class S(http.server.HTTPServer):
            def handle_error(self, request, client_address):
                pass

        self._srv = S(("127.0.0.1", 0), H)
        if tls is not None:
            self._srv.socket = tls.wrap_socket(self._srv.socket, server_side=True)
        self._t = threading.Thread(
            target=self._srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        )
        self._t.start()
        return self

    def close(self) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()
            self._t.join(5)  # type: ignore[union-attr]
            assert not self._t.is_alive()  # type: ignore[union-attr]
            self._srv = None


@dataclass
class Smtp:
    """One-connection-at-a-time SMTP fake: EHLO, optional STARTTLS / AUTH PLAIN, MAIL, RCPT, DATA."""

    refuse: frozenset = frozenset()  # recipients answered 550
    auth_ok: bool = True
    tls: ssl.SSLContext | None = None  # STARTTLS offered when set
    messages: list = field(default_factory=list)  # (mail_from, [rcpt], data bytes)
    auths: list = field(default_factory=list)  # the decoded AUTH PLAIN password
    _sock: socket.socket | None = None
    _t: threading.Thread | None = None
    _conn: socket.socket | None = None  # the session in progress, shut down by close()
    _stop: bool = False

    @property
    def port(self) -> int:
        return self._sock.getsockname()[1]  # type: ignore[union-attr]

    def start(self) -> Smtp:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(4)
        self._t = threading.Thread(target=self._serve, daemon=True)
        self._t.start()
        return self

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self._sock.accept()  # type: ignore[union-attr]
            except OSError:
                return
            if self._stop:
                conn.close()
                return
            self._conn = conn
            try:
                self._session(conn)
            except (OSError, ValueError):
                pass
            finally:
                conn.close()

    def _session(self, conn: socket.socket) -> None:
        f = conn.makefile("rb")

        def say(line: str) -> None:
            conn.sendall(line.encode() + b"\r\n")

        say("220 mail.example ESMTP")
        frm, rcpts = "", []
        while line := f.readline():
            cmd = line.decode().rstrip("\r\n")
            verb = cmd.split(" ", 1)[0].upper()
            if verb in ("EHLO", "HELO"):
                ext = ["STARTTLS"] if self.tls and not isinstance(conn, ssl.SSLSocket) else []
                ext += ["AUTH PLAIN"] if isinstance(conn, ssl.SSLSocket) else []
                for line_ in ["mail.example", *ext][:-1]:
                    say(f"250-{line_}")
                say(f"250 {(['mail.example', *ext])[-1]}")
            elif verb == "STARTTLS":
                say("220 go ahead")
                conn = self.tls.wrap_socket(conn, server_side=True)  # type: ignore[union-attr]
                f = conn.makefile("rb")
            elif verb == "AUTH":
                self.auths.append(base64.b64decode(cmd.split()[2]).split(b"\0")[2].decode())
                say("235 ok" if self.auth_ok else "535 authentication failed")
            elif verb == "MAIL":
                frm, rcpts = cmd[10:].strip("<>"), []
                say("250 ok")
            elif verb == "RCPT":
                addr = cmd[8:].strip("<>")
                if addr in self.refuse:
                    say("550 no such user")
                else:
                    rcpts.append(addr)
                    say("250 ok")
            elif verb == "DATA":
                say("354 end with .")
                data = b""
                while (chunk := f.readline()) not in (b".\r\n", b""):
                    data += chunk
                self.messages.append((frm, rcpts, data))
                say("250 queued")
            elif verb == "QUIT":
                say("221 bye")
                return
            else:
                say("250 ok")

    def close(self) -> None:
        if self._sock is not None:
            self._stop = True
            if self._conn is not None:  # a client that never sent QUIT
                try:
                    self._conn.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            try:  # wake accept()
                socket.create_connection(("127.0.0.1", self.port), timeout=2).close()
            except OSError:
                pass
            self._t.join(5)  # type: ignore[union-attr]
            assert not self._t.is_alive()  # type: ignore[union-attr]
            self._sock.close()
            self._sock = None
