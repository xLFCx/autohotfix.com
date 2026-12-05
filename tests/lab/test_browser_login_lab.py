# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""A real browser logs in to the board (decision 0067 r5, r6), on this machine only.

Runs only when ``AUTOHOTFIX_LAB_BROWSER=1`` and ``AUTOHOTFIX_LAB_CHROME`` names a Chrome or
Chromium binary. Everything lives in ``tmp_path`` and on 127.0.0.1.

Why: http.client sends no ``Origin``, so the other tests could not see that a browser serializes
its own same-origin form POST's Origin as ``null`` under ``Referrer-Policy: no-referrer`` (0067
r6, amended 2026-12-04), which r5 refuses. Here headless Chrome loads a page that carries the
board's own headers (minus the CSP, so the page may submit itself) and posts the real login form
to the real ``make_app``; the POST must carry the page's real origin and succeed (303).
"""

from __future__ import annotations

import os
import re
import subprocess
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from socketserver import ThreadingMixIn
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

import pytest

from autohotfix.board import app as board_app
from autohotfix.board import auth

CHROME = os.environ.get("AUTOHOTFIX_LAB_CHROME", "")
pytestmark = pytest.mark.skipif(
    os.environ.get("AUTOHOTFIX_LAB_BROWSER") != "1" or not CHROME or not Path(CHROME).is_file(),
    reason="AUTOHOTFIX_LAB_BROWSER=1 not set or AUTOHOTFIX_LAB_CHROME is not a file",
)
PW = "correct horse battery staple"


class _Server(ThreadingMixIn, WSGIServer):
    daemon_threads = True  # Chrome keeps idle connections open; one thread each


class _Quiet(WSGIRequestHandler):
    def log_message(self, *a):  # keep pytest output clean
        pass


def test_chrome_login_post_carries_real_origin_and_succeeds(tmp_path):
    secrets = tmp_path / "secrets"
    secrets.mkdir(mode=0o700)
    auth.write_password(secrets, PW)

    def clock():
        return datetime.now(UTC)

    ctx = board_app.BoardCtx(
        tmp_path / "cfg", tmp_path / "state.db", secrets, clock, auth.Sessions(clock)
    )
    board = board_app.make_app(ctx)
    seen: list[tuple[str | None, str]] = []

    def call(env):
        out: dict = {}

        def sr(status, headers, exc_info=None):
            out["status"], out["headers"] = status, headers

        body = b"".join(board(env, sr))
        return out["status"], out["headers"], body

    def wrap(env, start_response):
        if env["PATH_INFO"] == "/lab-submit":
            e = dict(env, PATH_INFO="/login", REQUEST_METHOD="GET")
            _, headers, body = call(e)
            token = re.search(rb'name="csrf" value="([^"]+)"', body).group(1).decode()
            # the cookie is Secure; this lab page is plain http on loopback, so drop the flag
            cookie = next(v for k, v in headers if k == "Set-Cookie").replace("; Secure", "")
            page = (
                '<form id="f" method="post" action="/login">'
                f'<input name="csrf" value="{token}"><input name="password" value="{PW}">'
                "</form><script>document.getElementById('f').submit()</script>"
            ).encode()
            own = [(k, v) for k, v in board_app.HEADERS if k != "Content-Security-Policy"]
            start_response("200 OK", [("Content-Type", "text/html"), ("Set-Cookie", cookie), *own])
            return [page]
        status, headers, body = call(env)
        if env["PATH_INFO"] == "/login" and env["REQUEST_METHOD"] == "POST":
            seen.append((env.get("HTTP_ORIGIN"), status))
        start_response(status, headers)
        return [body]

    server = make_server("127.0.0.1", 0, wrap, server_class=_Server, handler_class=_Quiet)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        chrome = subprocess.Popen(
            [
                CHROME, "--headless=new", "--no-sandbox", "--disable-gpu",
                f"--user-data-dir={tmp_path / 'chrome'}", "--no-first-run",
                f"http://127.0.0.1:{port}/lab-submit",
            ],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )  # fmt: skip
        try:
            deadline = time.monotonic() + 60
            while not seen and time.monotonic() < deadline and chrome.poll() is None:
                time.sleep(0.2)
        finally:
            chrome.kill()
            chrome.wait(timeout=30)
    finally:
        server.shutdown()
        thread.join(timeout=10)
    assert seen, "Chrome never posted the login form (the lab did not run)"
    origin, status = seen[0]
    assert origin == f"http://127.0.0.1:{port}", origin
    assert status.startswith("303"), status
