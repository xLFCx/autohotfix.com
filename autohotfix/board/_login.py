# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The board login: GET form, POST check, the scrypt slot bound (decisions 0067 r2 r3, 0069 r4).

Moved out of ``app.py`` unchanged. It reaches the shared request helpers (and the names tests
patch on ``autohotfix.board.app``) through the app module at call time, so the two modules do not
import each other while loading.
"""

from __future__ import annotations

import threading

from autohotfix.board import html
from autohotfix.board._client import client_of
from autohotfix.board.auth import EXPIRED_TEXT
from autohotfix.board.serve import FRONT_KEY

# Bounds the scrypt work (about 16 MiB each) that parallel POST /login and /claim requests can
# start, whoever sends them: the per-client throttle never widens it (launch review r1 / r9 I2).
_HASH_SLOTS = threading.BoundedSemaphore(2)


def _app():
    from autohotfix.board import app

    return app


def _bad_form(environ: dict) -> tuple[int, str]:
    """Why a form body was refused: a malformed length is a 400, an oversize one a 413."""
    if _app()._length(environ) is None:
        return 400, html.page("Bad request", "<p>bad request</p>", None)
    return 413, html.page("Request too large", "<p>The request body is too large.</p>", None)


def _login_page(ctx, error: str = "", status: int = 200):
    app = _app()
    token = ctx.sessions.login_token()
    r = app._Resp(status, html.login_form(token, error))
    r.extra = [("Set-Cookie", f"{app.LOGIN_COOKIE}={token}; {app.COOKIE_FLAGS}")]
    return r


def _channel(environ: dict) -> str:
    """The login throttle window: `front` only for a request the board's own socket handler
    marked (strict `is True`, 0077 r3 r6), else `tunnel`."""
    return "front" if environ.get(FRONT_KEY) is True else "tunnel"


def _post_login(ctx, environ: dict, stored: str):
    app = _app()
    form = app._form(
        environ
    )  # the body is read BEFORE a hash slot is taken: a slow body holds none
    if form is None:
        return app._Resp(*_bad_form(environ))
    channel, client = _channel(environ), client_of(environ)
    # 0067 r3: before scrypt, and before the one-use token is spent; this client's lock only
    if ctx.sessions.locked(channel, client):
        return app._Resp(429, html.page("Too many attempts", "<p>Try again in a minute.</p>", None))
    if not _HASH_SLOTS.acquire(blocking=False):  # before the token is spent and before scrypt
        return app._Resp(429, html.page("Busy", "<p>Try again shortly.</p>", None))
    try:
        return _check_login(ctx, environ, stored, form, channel, client)
    finally:
        _HASH_SLOTS.release()


def _check_login(ctx, environ: dict, stored: str, form: dict, channel: str, client: str | None):
    app = _app()
    token = form.get("csrf")
    if not app._same(token, app._cookies(environ).get(app.LOGIN_COOKIE)):
        return app._Resp(403, html.page("Forbidden", "<p>Bad or missing login token.</p>", None))
    state = ctx.sessions.token_state(token)
    if state == "expired":  # this process's own token, with its own cookie: a fresh form
        return _login_page(ctx, EXPIRED_TEXT)
    if state != "ok" or not ctx.sessions.spend_login_token(token):
        return app._Resp(403, html.page("Forbidden", "<p>Bad or missing login token.</p>", None))
    session = ctx.sessions.login(
        app.check_password(form.get("password", ""), stored),
        channel,
        app.password_stamp(stored),
        client,
    )
    if session is None:
        if ctx.sessions.locked(channel, client):
            return app._Resp(
                429, html.page("Too many attempts", "<p>Try again in a minute.</p>", None)
            )
        return _login_page(ctx, "wrong password")
    return app._redirect(
        "/",
        f"{app.SESSION_COOKIE}={session}; {app.COOKIE_FLAGS}",
        f"{app.LOGIN_COOKIE}=; Max-Age=0; {app.COOKIE_FLAGS}",
    )
