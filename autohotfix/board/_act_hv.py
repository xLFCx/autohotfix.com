# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`POST /act/hv_cert` (decision 0074 r2, r8): read a hypervisor's certificate for confirmation.

The app has already checked the Host, the Origin, the session, the serve flags, the config
version, the CSRF token and the certificate lock (taken without blocking, 0074 r8). Here:

- an empty `url` clears the session's pending certificate (303, no message);
- a `url` that is not a literal `https://<host>[:port]` is HTTP 400 naming `url`, no connection,
  the pending certificate unchanged;
- otherwise the certificate is read (no request is sent, 0074 r2) and its SHA-256 is kept for
  this session only. Any read failure is one fixed address-free message, pending unchanged.
"""

from __future__ import annotations

import sys

from autohotfix.board import _redact, html
from autohotfix.board.app import _redirect, _Resp
from autohotfix.config import _validate
from autohotfix.config._hypervisors import _https_origin
from autohotfix.hypervisor import cert
from autohotfix.hypervisor.base import HvFailed

BACK = "/setup"
CERT_FAILED = "could not read a certificate from that URL"
CERT_BUSY = "a certificate read is already running"


def _log(text: str) -> None:
    sys.stderr.write(f"board: {text}\n")


def free(ctx, msg: str) -> str:
    """A message through the free-text redactor (0068 r7)."""
    return _redact.paths_only(ctx).free(msg)


def handle_cert(ctx, session, form: dict[str, str]) -> _Resp:
    """One `POST /act/hv_cert` after the app's gates (0074 r2, r8)."""
    url = form.get("url")
    if url == "":
        ctx.sessions.clear_pending_cert(session.token)
        return _redirect(BACK)
    try:
        if url is None:
            raise _validate.Failure("url", "missing")
        _https_origin(url, "url")
    except _validate.Failure:
        _log("hv_cert bad request")
        return _Resp(400, html.page("Bad request", "<p>bad request: url</p>", session.csrf))
    try:
        fp = cert.read_fingerprint(url, ctx.hv_connect)
    except HvFailed:
        _log("hv_cert failed")
        ctx.sessions.say(session.token, free(ctx, CERT_FAILED))
        return _redirect(BACK)
    ctx.sessions.set_pending_cert(session.token, url, fp)
    _log("hv_cert read")
    return _redirect(BACK)
