# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The board WSGI app: routing, login, CSRF, headers, cannot-tell pages (decisions 0067, 0068 r6).

Route handlers (Tasks 7-8) register in ``ROUTES`` as ``handler(ctx, store, cfg, params) ->
(status, full_html)``. ``params`` holds the validated path parameters plus ``"csrf"``, the
session's token for ``html.page``. A handler that cannot read its source raises ``CannotTell``.
"""

from __future__ import annotations

import hmac
import importlib
import re
import sqlite3
import sys
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from importlib import resources
from pathlib import Path
from urllib.parse import parse_qs

from autohotfix._ids import HOST_ID_RE
from autohotfix._secret import SecretProblem
from autohotfix.board import _redact, html
from autohotfix.board.auth import Sessions, check_password, read_password, valid_hash
from autohotfix.config.load import ConfigError
from autohotfix.config.write import load_live
from autohotfix.state.check import check_state
from autohotfix.state.readonly import StateTooOld, open_read_only

SESSION_COOKIE = "ahf_session"
LOGIN_COOKIE = "ahf_login"
COOKIE_FLAGS = "HttpOnly; Secure; SameSite=Strict; Path=/"
MAX_BODY = 4096
# Bounds the scrypt work (about 16 MiB each) that parallel POST /login requests can start.
_HASH_SLOTS = threading.BoundedSemaphore(2)
CSP = (
    "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; "
    "frame-ancestors 'none'; base-uri 'none'"
)
HEADERS = [
    ("Content-Security-Policy", CSP),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
]
_PARAMS = {"id": HOST_ID_RE, "n": re.compile(r"\A[0-9]{1,12}\Z")}
_REASONS = {
    200: "OK",
    303: "See Other",
    400: "Bad Request",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
}
_REASONS |= {413: "Payload Too Large", 429: "Too Many Requests", 500: "Internal Server Error"}
_REASONS |= {421: "Misdirected Request", 503: "Service Unavailable"}
_SEG = re.compile(r"\A[a-z_][a-z0-9_]{0,40}(\[[0-9]{1,6}\])*\Z")
READ_ERRORS = (ConfigError, StateTooOld, sqlite3.Error, OSError, SecretProblem)


def _lazy(module: str, fn: str) -> Callable:
    """A route that imports its page module on first use (the pages import CannotTell from here)."""

    def route(ctx, store, cfg, params):
        mod = importlib.import_module(f"autohotfix.board.{module}")
        return getattr(mod, fn)(ctx, store, cfg, params)

    return route


ROUTES: dict[str, Callable] = {
    "/": _lazy("page_home", "render"),
    "/hosts": _lazy("page_hosts", "render_list"),
    "/hosts/<id>": _lazy("page_hosts", "render_one"),
    "/runs": _lazy("page_runs", "render_list"),
    "/runs/<n>": _lazy("page_runs", "render_one"),
    "/about": _lazy("page_about", "render"),
}


def _shown_path(e: ConfigError) -> str:
    """The validator's own shown path (an unknown key shows its parent, structurally); a segment
    that is not a plain schema-style name or index still becomes <key>."""
    segs = e.shown_path.split(".")
    return ".".join(g if g == "$" or _SEG.match(g) else "<key>" for g in segs)[:200]


def _state_reason(bad: str) -> str:
    """check_state words name the state path: the board shows only a coarse class (0068 r7)."""
    if " not found" in bad:
        return "the state database was not found"
    if bad.startswith("cannot read"):
        return "the state database cannot be read"
    return "the state database is not usable (an autohotfix command on this host says why)"


def _reason(e: Exception) -> str:
    """A value-free cannot-tell reason (0068 r5 r7): never an address, a topic or a path."""
    name = type(e).__name__
    if isinstance(e, ConfigError):
        return f"{name}: {Path(e.file).name}: config invalid at {_shown_path(e)}"
    if isinstance(e, SecretProblem):
        return f"{name}: {e.name or 'secret file'}: {e.why or 'rejected'}"
    if isinstance(e, StateTooOld):  # fixed text: migration versions only
        return f"{name}: {e}"
    if isinstance(e, OSError):
        return f"{name}: {e.strerror or 'cannot read'}"  # strerror carries no filename
    return f"{name}: cannot read the state database"


class CannotTell(Exception):
    """A source a page needs cannot be read: HTTP 503 'cannot tell', never an empty page."""


@dataclass
class BoardCtx:
    config_dir: Path
    state: Path
    secrets_dir: Path
    clock: Callable[[], datetime]
    sessions: Sessions


def _match(path: str) -> dict[str, str] | None:
    """The validated path parameters of the first ROUTES key matching ``path``, else None."""
    segs = path.split("/")
    for pattern in ROUTES:
        want = pattern.split("/")
        if len(want) != len(segs):
            continue
        params: dict[str, str] = {}
        for w, s in zip(want, segs, strict=True):
            if w.startswith("<") and w.endswith(">"):
                rx = _PARAMS.get(w[1:-1])
                if rx is None or not rx.match(s):
                    break
                params[w[1:-1]] = s
            elif w != s:
                break
        else:
            params["_pattern"] = pattern
            return params
    return None


def _cookies(environ: dict) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in environ.get("HTTP_COOKIE", "").split(";"):
        k, sep, v = part.strip().partition("=")
        if sep:
            out.setdefault(k, v)
    return out


def _length(environ: dict) -> int | None:
    """The Content-Length, or None when it is not a non-negative integer."""
    raw = (environ.get("CONTENT_LENGTH") or "0").strip()
    return int(raw) if raw.isascii() and raw.isdigit() else None


def _bad_form(environ: dict) -> tuple[int, str]:
    """Why a form body was refused: a malformed length is a 400, an oversize one a 413."""
    if _length(environ) is None:
        return 400, html.page("Bad request", "<p>bad request</p>", None)
    return 413, html.page("Request too large", "<p>The request body is too large.</p>", None)


def _form(environ: dict) -> dict[str, str] | None:
    n = _length(environ)
    if n is None or n > MAX_BODY:
        return None
    raw = environ["wsgi.input"].read(n).decode("utf-8", "replace")
    return {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}


_HOST_RE = re.compile(r"\A(127\.0\.0\.1|localhost|\[::1\])(:[0-9]{1,5})?\Z")


def _host_ok(environ: dict) -> bool:
    """0067 r7: only loopback Host names, or a DNS-rebinding page passes the Origin check."""
    return bool(_HOST_RE.match(environ.get("HTTP_HOST", "")))


def _origin_ok(environ: dict) -> bool:
    origin = environ.get("HTTP_ORIGIN")
    if origin is None:
        return True
    own = f"{environ.get('wsgi.url_scheme', 'http')}://{environ['HTTP_HOST']}"
    return hmac.compare_digest(origin.encode("utf-8", "replace"), own.encode())


def _same(a: str | None, b: str | None) -> bool:
    return bool(a) and bool(b) and hmac.compare_digest(a.encode(), b.encode())


class _Resp:
    def __init__(self, status: int, body: str | bytes, ctype: str = "text/html; charset=utf-8"):
        self.status, self.ctype = status, ctype
        self.body = body.encode("utf-8") if isinstance(body, str) else body
        self.extra: list[tuple[str, str]] = []


def _redirect(to: str, *cookies: str) -> _Resp:
    r = _Resp(303, b"")
    r.extra = [("Location", to), *[("Set-Cookie", c) for c in cookies]]
    return r


def _static() -> _Resp:
    css = resources.files("autohotfix.board").joinpath("static/board.css").read_bytes()
    return _Resp(200, css, "text/css; charset=utf-8")


def _login_page(ctx: BoardCtx, error: str = "", status: int = 200) -> _Resp:
    token = ctx.sessions.login_token()
    r = _Resp(status, html.login_form(token, error))
    r.extra = [("Set-Cookie", f"{LOGIN_COOKIE}={token}; {COOKIE_FLAGS}")]
    return r


def _post_login(ctx: BoardCtx, environ: dict, stored: str) -> _Resp:
    form = _form(environ)  # the body is read BEFORE a hash slot is taken: a slow body holds none
    if form is None:
        return _Resp(*_bad_form(environ))
    if ctx.sessions.locked():  # 0067 r3: before scrypt, and before the one-use token is spent
        return _Resp(429, html.page("Too many attempts", "<p>Try again in a minute.</p>", None))
    if not _HASH_SLOTS.acquire(blocking=False):  # before the token is spent and before scrypt
        return _Resp(429, html.page("Busy", "<p>Try again shortly.</p>", None))
    try:
        return _check_login(ctx, environ, stored, form)
    finally:
        _HASH_SLOTS.release()


def _check_login(ctx: BoardCtx, environ: dict, stored: str, form: dict) -> _Resp:
    token = form.get("csrf")
    if not _same(token, _cookies(environ).get(LOGIN_COOKIE)) or not ctx.sessions.check_login_token(
        token
    ):
        return _Resp(403, html.page("Forbidden", "<p>Bad or missing login token.</p>", None))
    session = ctx.sessions.login(check_password(form.get("password", ""), stored))
    if session is None:
        if ctx.sessions.locked():
            return _Resp(429, html.page("Too many attempts", "<p>Try again in a minute.</p>", None))
        return _login_page(ctx, "wrong password")
    return _redirect("/", f"{SESSION_COOKIE}={session}; {COOKIE_FLAGS}")


def _read_and_route(ctx: BoardCtx, params: dict, csrf: str) -> _Resp:
    if bad := check_state(ctx.state, ctx.config_dir, read_only=True):
        raise CannotTell(_state_reason(bad))
    pattern = params.pop("_pattern")
    _, cfg = load_live(ctx.config_dir)
    store = open_read_only(ctx.state)
    try:
        with html.redacting(_redact.build(cfg, ctx)):
            status, body = ROUTES[pattern](ctx, store, cfg, {**params, "csrf": csrf})
    finally:
        store.close()
    return _Resp(status, body)


def _handle(ctx: BoardCtx, environ: dict) -> _Resp:
    if not _host_ok(environ):
        return _Resp(421, html.page("Misdirected request", "<p>Unknown host name.</p>", None))
    try:
        stored = read_password(ctx.secrets_dir)
    except SecretProblem as e:  # 0044 rejected file: cannot tell, never the set-password page
        return _Resp(503, html.cannot_tell(_reason(e)))
    if stored is None:
        return _Resp(503, html.set_password_page())
    if not valid_hash(stored):  # 0021: a corrupt hash is cannot-tell, not a login form
        return _Resp(503, html.cannot_tell("the board password file is malformed"))
    method, path = environ.get("REQUEST_METHOD", "GET"), environ.get("PATH_INFO", "")
    if method == "POST" and not _origin_ok(environ):
        return _Resp(403, html.page("Forbidden", "<p>Foreign origin.</p>", None))
    if path == "/static/board.css" and method == "GET":
        return _static()
    if path == "/login" and method == "GET":
        return _login_page(ctx)
    if path == "/login" and method == "POST":
        return _post_login(ctx, environ, stored)
    session = ctx.sessions.get(_cookies(environ).get(SESSION_COOKIE))
    if session is None:
        return _redirect("/login")
    if method == "POST":
        form = _form(environ)
        if form is None:
            return _Resp(*_bad_form(environ))
        if not _same(form.get("csrf"), session.csrf):
            return _Resp(403, html.page("Forbidden", "<p>Bad or missing CSRF token.</p>", None))
        if path == "/logout":
            ctx.sessions.logout(session.token)
            return _redirect("/login", f"{SESSION_COOKIE}=; Max-Age=0; {COOKIE_FLAGS}")
        return _Resp(405, html.page("Method not allowed", "<p>The board is read-only.</p>", None))
    params = _match(path) if method == "GET" else None
    if params is None:
        return _Resp(404, html.page("Not found", "<p>No such page.</p>", session.csrf))
    return _read_and_route(ctx, params, session.csrf)


def _respond(ctx: BoardCtx, environ: dict) -> _Resp:
    try:
        return _handle(ctx, environ)
    except CannotTell as e:
        return _Resp(503, html.cannot_tell(str(e)))
    except READ_ERRORS as e:
        return _Resp(503, html.cannot_tell(_reason(e)))
    except Exception as e:  # noqa: BLE001  # no traceback, no message: the type only (0044)
        sys.stderr.write(f"board: internal error {type(e).__name__}\n")
        return _Resp(500, html.page("Internal error", "<p>internal error</p>", None))


def make_app(ctx: BoardCtx) -> Callable:
    def app(environ, start_response):
        with html.redacting(_redact.paths_only(ctx)):  # also the cannot-tell and 500 pages
            resp = _respond(ctx, environ)
        headers = [("Content-Type", resp.ctype), ("Content-Length", str(len(resp.body)))]
        start_response(
            f"{resp.status} {_REASONS.get(resp.status, 'Error')}", headers + HEADERS + resp.extra
        )
        return [resp.body]

    return app
