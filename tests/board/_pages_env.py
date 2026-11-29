# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Shared setup of the board page tests: a real config, a real state DB, the app around them."""

from __future__ import annotations

from datetime import UTC, datetime

from autohotfix.board import _redact, auth, html
from autohotfix.board import app as board_app
from autohotfix.config import load_live
from tests.board.test_app import PW, Client
from tests.engine.test_run import APP, Env, _doc, _host

NOW = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)
__all__ = ["APP", "NOW", "PW", "Client", "Env", "app_client", "make", "render"]


def make(tmp_path, doc=None):
    d = tmp_path / "e"
    d.mkdir()
    return Env(
        d, doc or _doc([_host("web1", "192.0.2.10", [APP]), _host("web2", "192.0.2.11", [APP])])
    )


def app_client(env, tmp_path):
    sdir = tmp_path / "secrets"
    sdir.mkdir(mode=0o700)
    auth.write_password(sdir, PW)
    ctx = board_app.BoardCtx(env.cfg, env.state, sdir, lambda: NOW, auth.Sessions(lambda: NOW))
    c = Client(ctx)
    assert c.login()["status"] == 303
    return c


def render(env, fn, params=None):
    """Call a page handler the way the app does: live config, the store, and the request's
    redacting context with the open proposals (decisions 0068 r7, 0070 r2)."""
    from autohotfix.board.app import BoardCtx

    store = env.store()
    try:
        ctx = BoardCtx(env.cfg, env.state, env.tmp, lambda: NOW, None)  # type: ignore[arg-type]
        cfg = load_live(env.cfg)[1]
        props = store.open_proposals()  # read once, as app._read_and_route does
        with html.redacting(_redact.build(cfg, ctx, props)):
            return fn(ctx, store, cfg, {"csrf": "tok", "proposals": props, **(params or {})})
    finally:
        store.close()
