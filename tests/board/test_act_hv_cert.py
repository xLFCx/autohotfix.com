# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`POST /act/hv_cert` and its gates (decision 0074 r2, r8)."""

from __future__ import annotations

import hashlib
import ssl

import pytest

from autohotfix.board import _act_hv, _act_import, auth
from autohotfix.board import app as board_app
from autohotfix.config.load import ConfigError
from tests.board.test_app import PW, Client, Clock, reads  # noqa: F401  # reads: autouse

URL = "https://192.0.2.10:8006"
DER = b"der-bytes-of-a-certificate"
FP = hashlib.sha256(DER).digest()


class FakeConn:
    def __init__(self, der=DER):
        self.der = der

    def peer_der(self):
        return self.der

    def close(self):
        pass


class Connect:
    def __init__(self, der=DER, exc=None):
        self.calls, self.der, self.exc = [], der, exc

    def __call__(self, host, port, timeout):
        self.calls.append((host, port, timeout))
        if self.exc:
            raise self.exc
        return FakeConn(self.der)


@pytest.fixture
def clock():
    return Clock()


def _mk(tmp_path, clock, connect, flags=True):
    sdir = tmp_path / "secrets"
    sdir.mkdir(mode=0o700)
    auth.write_password(sdir, PW)
    ctx = board_app.BoardCtx(
        tmp_path / "cfg", tmp_path / "s.db", sdir, clock, auth.Sessions(clock),
        importer=board_app.ImportCfg(tmp_path / "k", tmp_path / "kh") if flags else None,
        hv_connect=connect,
    )  # fmt: skip
    c = Client(ctx)
    assert c.login()["status"] == 303
    return ctx, c


@pytest.fixture
def conn():
    return Connect()


@pytest.fixture
def w(tmp_path, clock, conn):
    ctx, c = _mk(tmp_path, clock, conn)
    tok = c.cookies["ahf_session"]
    return ctx, c, tok, ctx.sessions.get(tok).csrf


def post(c, csrf, path="/act/hv_cert", **kw):
    return c.call("POST", path, {"csrf": csrf, **kw})


def loc(r):
    return dict(r["headers"]).get("Location")


def test_hv_cert_404_without_flags_and_setup_unchanged(tmp_path, clock, conn, monkeypatch):
    monkeypatch.setitem(board_app.ROUTES, "/setup", lambda *a: (200, "<p>setup</p>"))
    ctx, c = _mk(tmp_path, clock, conn, flags=False)
    csrf = ctx.sessions.get(c.cookies["ahf_session"]).csrf
    before = c.call("GET", "/setup")
    real_form = board_app._form
    monkeypatch.setattr(board_app, "_form", lambda e: pytest.fail("body read"))
    for p in ("/act/hv_cert", "/act/hv_add"):
        assert post(c, csrf, p, url=URL)["status"] == 404
    monkeypatch.setattr(board_app, "_form", real_form)
    assert c.call("GET", "/setup")["body"] == before["body"]
    assert conn.calls == []


@pytest.mark.parametrize("path", ["/act/hv_cert", "/act/hv_add"])
def test_hv_cert_refused_without_config_version(w, monkeypatch, path):
    ctx, c, tok, csrf = w

    def none(d):
        raise ConfigError("f", "$", "no config")

    monkeypatch.setattr(board_app, "load_live", none)
    monkeypatch.setattr(board_app, "has_version", lambda d: False)
    monkeypatch.setattr(board_app, "_form", lambda e: pytest.fail("body read"))
    r = post(c, csrf, path, url=URL)
    assert r["status"] == 303 and loc(r) == "/setup"
    assert ctx.sessions.take(tok) == board_app.NOT_SET_UP_ACTION
    assert ctx.sessions.pending_cert(tok) is None


def test_cannot_tell_when_config_unreadable(w, monkeypatch):
    ctx, c, tok, csrf = w

    def bad(d):
        raise ConfigError("f", "$", "corrupt")

    monkeypatch.setattr(board_app, "load_live", bad)
    monkeypatch.setattr(board_app, "has_version", lambda d: True)
    r = post(c, csrf, url=URL)
    assert r["status"] == 303 and loc(r) == "/setup"
    assert (ctx.sessions.take(tok) or "").startswith("cannot tell: ")


@pytest.mark.parametrize(
    "url", ["http://192.0.2.10", "https://192.0.2.10/x", "https://u@192.0.2.10", "nonsense"]
)
def test_hv_cert_bad_url_is_400_named_url(w, conn, url):
    ctx, c, tok, csrf = w
    ctx.sessions.set_pending_cert(tok, "https://198.51.100.1", FP)
    r = post(c, csrf, url=url)
    assert r["status"] == 400 and "bad request: url" in r["body"] and "192.0.2" not in r["body"]
    assert conn.calls == []
    assert ctx.sessions.pending_cert(tok) == ("https://198.51.100.1", FP)


def test_hv_cert_stores_pending_and_redirects(w, conn):
    ctx, c, tok, csrf = w
    r = post(c, csrf, url=URL)
    assert r["status"] == 303 and loc(r) == "/setup"
    assert ctx.sessions.pending_cert(tok) == (URL, FP)
    assert ctx.sessions.pending_cert(tok) == (URL, FP)  # a read does not consume it
    assert ctx.sessions.take(tok) is None
    assert conn.calls == [("192.0.2.10", 8006, 10)]


@pytest.mark.parametrize(
    "exc", [ConnectionRefusedError(), TimeoutError(), ssl.SSLError("handshake 192.0.2.10")]
)
def test_hv_cert_failure_message_fixed(w, conn, exc, capfd):
    ctx, c, tok, csrf = w
    conn.exc = exc
    ctx.sessions.set_pending_cert(tok, "https://198.51.100.1", FP)
    r = post(c, csrf, url=URL)
    assert r["status"] == 303 and loc(r) == "/setup"
    msg = ctx.sessions.take(tok)
    assert msg == _act_hv.CERT_FAILED == "could not read a certificate from that URL"
    assert ctx.sessions.pending_cert(tok) == ("https://198.51.100.1", FP)
    assert "192.0.2" not in capfd.readouterr().err


def test_hv_cert_empty_url_clears_pending(w, conn):
    ctx, c, tok, csrf = w
    ctx.sessions.set_pending_cert(tok, URL, FP)
    r = post(c, csrf, url="")
    assert r["status"] == 303 and loc(r) == "/setup"
    assert ctx.sessions.pending_cert(tok) is None and ctx.sessions.take(tok) is None
    assert conn.calls == []


def test_second_read_replaces_pending(w, conn):
    ctx, c, tok, csrf = w
    post(c, csrf, url=URL)
    conn.der = b"other"
    post(c, csrf, url="https://198.51.100.4")
    assert ctx.sessions.pending_cert(tok) == (
        "https://198.51.100.4",
        hashlib.sha256(b"other").digest(),
    )


def test_pending_cert_gone_after_logout(w):
    ctx, c, tok, csrf = w
    post(c, csrf, url=URL)
    ctx.sessions.logout(tok)
    assert ctx.sessions.pending_cert(tok) is None
    ctx.sessions.set_pending_cert(tok, URL, FP)  # never creates a session
    assert ctx.sessions.pending_cert(tok) is None


def test_hv_cert_csrf_required(w, conn):
    ctx, c, tok, _csrf = w
    assert post(c, "wrong", url=URL)["status"] == 403
    assert conn.calls == [] and ctx.sessions.pending_cert(tok) is None


def test_hv_cert_busy(w, conn):
    ctx, c, tok, csrf = w
    with ctx.cert_busy:
        r = post(c, csrf, url=URL)
    assert r["status"] == 303 and loc(r) == "/setup"
    assert ctx.sessions.take(tok) == _act_hv.CERT_BUSY
    assert conn.calls == [] and ctx.cert_busy.acquire(blocking=False)


def test_cert_lock_released_after_read(w):
    ctx, c, _tok, csrf = w
    post(c, csrf, url=URL)
    assert not ctx.cert_busy.locked()


def test_import_busy_is_separate_from_cert_busy(w, conn):
    ctx, c, tok, csrf = w
    with ctx.import_busy:
        assert post(c, csrf, url=URL)["status"] == 303
    assert ctx.sessions.pending_cert(tok) == (URL, FP)
    assert "connection check" in _act_import.BUSY


def test_hv_add_404_until_task5(w):
    _ctx, c, _tok, csrf = w
    assert post(c, csrf, "/act/hv_add", url=URL)["status"] == 404
