# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The board WSGI app: login, CSRF, headers, cannot-tell (decisions 0067 r2 r5 r6, 0068 r6)."""

from __future__ import annotations

import io
import re
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from urllib.parse import urlencode

import pytest

from autohotfix.board import app as board_app
from autohotfix.board import auth
from autohotfix.state.check import check_state
from autohotfix.state.readonly import StateTooOld, open_read_only

PW = "correct-horse-battery-example"
T0 = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)
HOST = "127.0.0.1:8080"
CSP = (
    "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; "
    "frame-ancestors 'none'; base-uri 'none'"
)


class Clock:
    def __init__(self):
        self.t = T0

    def __call__(self):
        return self.t


class Store:
    closed = False

    def open_proposals(self, host_id=None):  # the request's redactor reads them (0070 r2)
        return []

    def close(self):
        self.closed = True


class Client:
    def __init__(self, ctx):
        self.ctx = ctx
        self.app = board_app.make_app(ctx)
        self.cookies: dict[str, str] = {}

    def call(self, method, path, form=None, headers=None, cookies=None):
        body = urlencode(form or {}).encode()
        jar = self.cookies if cookies is None else cookies
        environ = {
            "REQUEST_METHOD": method,
            "PATH_INFO": path,
            "HTTP_HOST": HOST,
            "wsgi.url_scheme": "http",
            "CONTENT_LENGTH": str(len(body)),
            "wsgi.input": io.BytesIO(body),
            "HTTP_COOKIE": "; ".join(f"{k}={v}" for k, v in jar.items()),
            **(headers or {}),
        }
        out = {}

        def start(status, hdrs):
            out["status"], out["headers"] = int(status.split()[0]), hdrs

        out["body"] = b"".join(self.app(environ, start)).decode()
        for k, v in out["headers"]:
            if k == "Set-Cookie":
                name, _, rest = v.partition("=")
                val = rest.split(";")[0]
                if val:
                    self.cookies[name] = val
                else:
                    self.cookies.pop(name, None)
        return out

    def login(self):
        page = self.call("GET", "/login")
        token = self.cookies["ahf_login"]
        assert token in page["body"]
        return self.call("POST", "/login", {"csrf": token, "password": PW})


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def ctx(tmp_path, clock):
    sdir = tmp_path / "secrets"
    sdir.mkdir(mode=0o700)
    auth.write_password(sdir, PW)
    return board_app.BoardCtx(
        tmp_path / "cfg", tmp_path / "s.db", sdir, clock, auth.Sessions(clock)
    )


@pytest.fixture(autouse=True)
def reads(monkeypatch):
    """State, config and store reads replaced: these tests are about the app, not the data."""
    monkeypatch.setattr(board_app, "check_state", lambda *a, **k: "")
    monkeypatch.setattr(
        board_app, "load_live", lambda d: (1, SimpleNamespace(hosts=(), hypervisors=()))
    )
    monkeypatch.setattr(board_app, "open_read_only", lambda p: Store())
    monkeypatch.setattr(
        board_app,
        "ROUTES",
        {
            "/": lambda ctx, store, cfg, p: (200, "<p>home</p>"),
            "/hosts/<id>": lambda ctx, store, cfg, p: (200, "host " + p["id"]),
            "/runs/<n>": lambda ctx, store, cfg, p: (200, "run " + p["n"]),
        },
    )


@pytest.fixture
def client(ctx):
    return Client(ctx)


@pytest.fixture
def authed(client):
    assert client.login()["status"] == 303
    return client


def hdr(resp, name):
    return [v for k, v in resp["headers"] if k == name]


def test_no_password_file_every_path_set_password_page(tmp_path, clock):
    """decision 0067 r1: no password file, every path answers 503 with the set-password page."""
    sdir = tmp_path / "empty"
    sdir.mkdir(mode=0o700)
    c = Client(board_app.BoardCtx(tmp_path, tmp_path / "s.db", sdir, clock, auth.Sessions(clock)))
    for method, path in [("GET", "/"), ("GET", "/login"), ("POST", "/login"), ("GET", "/x")]:
        r = c.call(method, path)
        assert r["status"] == 503 and "board passwd" in r["body"]


def test_rejected_password_file_is_cannot_tell_not_set_password(ctx):
    """decision 0067 r1, 0044: a password file the 0044 rules reject is 503 cannot tell."""
    path = ctx.secrets_dir / auth.PASSWORD_FILE
    path.chmod(0o644)
    r = Client(ctx).call("GET", "/")
    assert r["status"] == 503 and "cannot tell" in r["body"] and "board passwd" not in r["body"]
    assert PW not in r["body"]


def test_unauthenticated_redirects_to_login(client):
    """decision 0067 r4: no session gets a redirect to /login."""
    r = client.call("GET", "/")
    assert r["status"] == 303 and hdr(r, "Location") == ["/login"]


def test_login_success_sets_cookie_flags(client):
    """decision 0067 r2: HttpOnly; Secure; SameSite=Strict; Path=/, then redirect to /."""
    r = client.login()
    assert r["status"] == 303 and hdr(r, "Location") == ["/"]
    (cookie,) = [v for v in hdr(r, "Set-Cookie") if v.startswith("ahf_session=")]  # T8: +1 expiry
    assert all(f in cookie for f in ("HttpOnly", "Secure", "SameSite=Strict", "Path=/"))
    assert client.call("GET", "/")["status"] == 200


def test_login_wrong_password_rerenders(client):
    """decision 0067 r2: failure re-shows the form with 'wrong password' and nothing else."""
    client.call("GET", "/login")
    r = client.call("POST", "/login", {"csrf": client.cookies["ahf_login"], "password": "nope"})
    assert r["status"] == 200 and "wrong password" in r["body"] and "<form" in r["body"]
    assert "ahf_session" not in client.cookies


def test_login_locked_429(client):
    """decision 0067 r3: the sixth attempt is a 429 even with the right password."""
    for _ in range(5):
        client.call("GET", "/login")
        client.call("POST", "/login", {"csrf": client.cookies["ahf_login"], "password": "nope"})
    client.call("GET", "/login")
    r = client.call("POST", "/login", {"csrf": client.cookies["ahf_login"], "password": PW})
    assert r["status"] == 429 and "ahf_session" not in client.cookies


def test_locked_login_does_not_run_scrypt(client, monkeypatch):
    """decision 0067 r3: a locked login is refused before any password hashing."""
    for _ in range(5):
        client.call("GET", "/login")
        client.call("POST", "/login", {"csrf": client.cookies["ahf_login"], "password": "nope"})
    calls = []
    monkeypatch.setattr(board_app, "check_password", lambda *a: calls.append(a) or True)
    client.call("GET", "/login")
    r = client.call("POST", "/login", {"csrf": client.cookies["ahf_login"], "password": PW})
    assert r["status"] == 429 and calls == []


def test_locked_login_keeps_the_login_token(client, clock):
    """decision 0067 r3: a 429 does not burn the one-use login token; it works after the lock."""
    for _ in range(5):
        client.call("GET", "/login")
        client.call("POST", "/login", {"csrf": client.cookies["ahf_login"], "password": "nope"})
    client.call("GET", "/login")
    token = client.cookies["ahf_login"]
    assert client.call("POST", "/login", {"csrf": token, "password": PW})["status"] == 429
    clock.t += timedelta(seconds=61)
    r = client.call("POST", "/login", {"csrf": token, "password": PW})
    assert r["status"] == 303 and "ahf_session" in client.cookies


def test_post_without_token_403(authed):
    """decision 0067 r5: a POST without the session's CSRF token is a 403 and changes nothing."""
    assert authed.call("POST", "/logout")["status"] == 403
    assert authed.call("POST", "/logout", {"csrf": "wrong"})["status"] == 403
    assert authed.call("GET", "/")["status"] == 200
    login = Client(authed.ctx)
    login.call("GET", "/login")
    assert login.call("POST", "/login", {"password": PW})["status"] == 403


def test_post_foreign_origin_403(authed):
    """decision 0067 r5: an Origin that is not the request's own is a 403."""
    csrf = authed.ctx.sessions.get(authed.cookies["ahf_session"]).csrf
    for origin in ("http://evil.example", "null"):
        r = authed.call("POST", "/logout", {"csrf": csrf}, {"HTTP_ORIGIN": origin})
        assert r["status"] == 403
    assert authed.call("GET", "/")["status"] == 200
    ok = authed.call("POST", "/logout", {"csrf": csrf}, {"HTTP_ORIGIN": f"http://{HOST}"})
    assert ok["status"] == 303


def test_logout_then_cookie_rejected(authed):
    """decision 0067 r4: after POST /logout the old cookie is an ended session."""
    old = dict(authed.cookies)
    csrf = authed.ctx.sessions.get(old["ahf_session"]).csrf
    assert authed.call("POST", "/logout", {"csrf": csrf})["status"] == 303
    r = authed.call("GET", "/", cookies=old)
    assert r["status"] == 303 and hdr(r, "Location") == ["/login"]


def test_every_response_has_security_headers(authed):
    """decision 0067 r6: the four headers, exact values, on every kind of response."""
    responses = [
        authed.call("GET", "/"),
        authed.call("GET", "/login"),
        authed.call("GET", "/static/board.css"),
        authed.call("GET", "/nope"),
        authed.call("POST", "/logout"),
        Client(authed.ctx).call("GET", "/"),
    ]
    for r in responses:
        assert hdr(r, "Content-Security-Policy") == [CSP]
        assert hdr(r, "X-Content-Type-Options") == ["nosniff"]
        assert hdr(r, "Referrer-Policy") == ["same-origin"]
        assert hdr(r, "Cache-Control") == ["no-store"]


def test_static_css_served_with_headers(client):
    """decision 0067 r6: the stylesheet is served same-origin, without a session."""
    r = client.call("GET", "/static/board.css")
    assert r["status"] == 200 and hdr(r, "Content-Type") == ["text/css; charset=utf-8"]
    assert "SPDX-License-Identifier" in r["body"]
    assert hdr(r, "Cache-Control") == ["no-store"]


def test_mark_and_tab_icon_served_without_a_session(client):
    """The brand mark is the tab icon: /static/mark.svg and /favicon.ico, before the password
    check like the stylesheet, with the board's headers; every page links it."""
    for path in ("/static/mark.svg", "/favicon.ico"):
        r = client.call("GET", path)
        assert r["status"] == 200, path
        assert hdr(r, "Content-Type") == ["image/svg+xml"], path
        assert r["body"].startswith("<svg") and "<script" not in r["body"], path
        assert hdr(r, "X-Content-Type-Options") == ["nosniff"], path
    assert client.call("POST", "/favicon.ico")["status"] != 200  # GET only, like the stylesheet
    assert (
        '<link rel="icon" type="image/svg+xml" href="/static/mark.svg">'
        in (client.call("GET", "/login")["body"])
    )


def test_cannot_tell_503_no_traceback(authed, monkeypatch):
    """decision 0068 r6: an unreadable source is 503 'cannot tell: <type>: <msg>', escaped."""

    def boom(p):
        raise StateTooOld("0001", "0002")

    monkeypatch.setattr(board_app, "open_read_only", boom)
    r = authed.call("GET", "/")
    assert r["status"] == 503 and "cannot tell: StateTooOld:" in r["body"]
    assert "Traceback" not in r["body"]
    monkeypatch.setattr(board_app, "check_state", lambda *a, **k: "state <b>unpaired</b>")
    r = authed.call("GET", "/")
    assert (
        r["status"] == 503
        and "state database is not usable" in r["body"]
        and "unpaired" not in r["body"]
    )


def test_cannot_tell_raised_by_a_route(authed, monkeypatch):
    """decision 0068 r6: a route raising CannotTell gives 503 with its reason."""

    def route(ctx, store, cfg, p):
        raise board_app.CannotTell("control row 7 is malformed")

    monkeypatch.setitem(board_app.ROUTES, "/", route)
    r = authed.call("GET", "/")
    assert r["status"] == 503 and "cannot tell: control row 7 is malformed" in r["body"]


def test_500_has_no_traceback(authed, monkeypatch, capsys):
    """decision 0068 r6, 0044: any other error is a bare 500 and one stderr line with the type."""

    def route(ctx, store, cfg, p):
        raise ValueError("secret-detail " + PW)

    monkeypatch.setitem(board_app.ROUTES, "/", route)
    r = authed.call("GET", "/")
    err = capsys.readouterr().err
    assert r["status"] == 500 and "internal error" in r["body"]
    assert "Traceback" not in r["body"] + err and "secret-detail" not in r["body"] + err
    assert PW not in r["body"] + err and "ValueError" in err


def test_store_closed_after_route(authed, monkeypatch):
    """decision 0068 r1: the read-only store is closed after every route, even on error."""
    stores = []
    monkeypatch.setattr(board_app, "open_read_only", lambda p: stores.append(Store()) or stores[-1])
    authed.call("GET", "/")
    assert stores and all(s.closed for s in stores)


def test_unknown_route_404(authed):
    """decision 0068 r6: an unknown path is a 404."""
    assert authed.call("GET", "/nope")["status"] == 404


def test_path_param_validated(authed, monkeypatch):
    """decision 0068 r6, 0043: a bad path parameter is a 404 and never reaches a route."""
    seen = []
    monkeypatch.setitem(
        board_app.ROUTES, "/hosts/<id>", lambda c, s, g, p: seen.append(p) or (200, "ok")
    )
    for bad in (
        "/hosts/../x",
        "/hosts/a b",
        "/hosts/-x",
        "/hosts/",
        "/runs/12a",
        "/runs/1" + "0" * 12,
    ):
        assert authed.call("GET", bad)["status"] == 404, bad
    assert seen == []
    assert authed.call("GET", "/hosts/web1")["status"] == 200 and len(seen) == 1
    assert "run 42" in authed.call("GET", "/runs/42")["body"]


def test_page_has_no_script_tag(authed):
    """decision 0067 r6: the CSP allows no script, and no page carries one or an inline handler."""
    for r in (authed.call("GET", "/"), Client(authed.ctx).call("GET", "/login")):
        low = r["body"].lower()
        assert "<script" not in low
        assert "onclick" not in low and "style=" not in low


def _raise(exc):
    def f(*a, **k):
        raise exc

    return f


def test_config_error_page_has_no_address_path_or_topic(authed, monkeypatch):
    """decision 0068 r5 r6 r7: a ConfigError page names the file base name and json path only."""
    from autohotfix.config.load import ConfigError

    for problem in (
        "duplicate host addr '192.0.2.10'",
        "got 'https://ntfy.example/topic-secret-xyz'",
    ):
        err = ConfigError("/etc/autohotfix/v7.json", "$.hosts[1].addr", problem)
        monkeypatch.setattr(board_app, "load_live", _raise(err))
        r = authed.call("GET", "/")
        assert r["status"] == 503 and "cannot tell: ConfigError: v7.json" in r["body"]
        assert "$.hosts[1].addr" in r["body"]
        for bad in ("192.0.2.", "topic-secret", "/etc/", "ntfy.example"):
            assert bad not in r["body"]


def test_other_read_errors_have_no_path(authed, monkeypatch):
    """decision 0068 r6 r7: OSError and sqlite errors show no file name."""
    import sqlite3

    for exc in (
        FileNotFoundError(2, "No such file or directory", "/var/lib/ahf/192.0.2.9.db"),
        sqlite3.OperationalError("unable to open /var/lib/ahf/192.0.2.9.db"),
    ):
        monkeypatch.setattr(board_app, "open_read_only", _raise(exc))
        r = authed.call("GET", "/")
        assert r["status"] == 503 and "cannot tell:" in r["body"]
        assert "/var/lib" not in r["body"] and "192.0.2." not in r["body"]


@pytest.mark.parametrize("host", ["evil.example:8080", "127.0.0.1.evil.example", "", "127.0.0.1:x"])
def test_rebinding_host_421_everywhere(client, host):
    """decision 0067 r5 r7: a non-loopback Host is 421 on every path, with the headers."""
    for method, path in [("GET", "/login"), ("POST", "/login"), ("GET", "/static/board.css")]:
        r = client.call(method, path, headers={"HTTP_HOST": host})
        assert r["status"] == 421 and hdr(r, "Content-Security-Policy") == [CSP]
    assert "ahf_login" not in client.cookies


@pytest.mark.parametrize(
    "host", ["127.0.0.1", "127.0.0.1:8080", "localhost", "localhost:1", "[::1]", "[::1]:9"]
)
def test_loopback_hosts_accepted(client, host):
    """decision 0067 r7: the three loopback names, with or without a port."""
    assert client.call("GET", "/login", headers={"HTTP_HOST": host})["status"] == 200
    origin = {"HTTP_HOST": host, "HTTP_ORIGIN": f"http://{host}"}
    page = client.call("GET", "/login", headers=origin)
    r = client.call("POST", "/login", {"csrf": client.cookies["ahf_login"], "password": PW}, origin)
    assert page["status"] == 200 and r["status"] == 303


def test_non_ascii_origin_403_and_host_421_never_500(authed):
    """decision 0067 r5: non-ASCII headers are refused, never an internal error."""
    csrf = authed.ctx.sessions.get(authed.cookies["ahf_session"]).csrf
    r = authed.call("POST", "/logout", {"csrf": csrf}, {"HTTP_ORIGIN": "http://hé.example"})
    assert r["status"] == 403
    r = authed.call("GET", "/", headers={"HTTP_HOST": "hé.example"})
    assert r["status"] == 421


def test_malformed_hash_file_is_cannot_tell(ctx):
    """decision 0067 r1, 0021, 0068 r6: a corrupt hash is 503 on every path; no failure counted."""
    (ctx.secrets_dir / auth.PASSWORD_FILE).write_text("scrypt$garbage\n")
    c = Client(ctx)
    r = c.call("GET", "/login")
    assert r["status"] == 503 and "cannot tell" in r["body"] and "<form" not in r["body"]
    r = c.call("POST", "/login", {"csrf": "x", "password": PW})
    assert r["status"] == 503
    assert ctx.sessions._fails == [] and not ctx.sessions.locked()


def test_secret_problem_page_has_no_path(ctx):
    """decision 0044, 0068 r7: a rejected password file shows its base name and why, no path."""
    path = ctx.secrets_dir / auth.PASSWORD_FILE
    for setup in (lambda: path.chmod(0o644), lambda: (path.chmod(0o600), path.write_text(""))):
        setup()
        r = Client(ctx).call("GET", "/login")
        text = re.sub(r"<[^>]*>", "", r["body"])
        assert r["status"] == 503 and "board-admin.scrypt" in text
        assert str(ctx.secrets_dir) not in r["body"] and "/" not in text


@pytest.mark.parametrize(
    ("doc", "shown"),
    [
        ({"hosts": [{"zzdb7.zzweb1.zzlan": 1}]}, "$.hosts[0]"),
        ({"hosts": [{"zzmailrelay.zzcorp": 1}]}, "$.hosts[0]"),
        ({"hypervisors": [{"zzpve.zzlan.zzweb1": 1}]}, "$.hypervisors[0]"),
        ({"zzweb1.zzprod.zzsecretco": 1}, "$"),
        ({"global": {"zzchannel.zzweb1-topic-secret": 1}}, "$.global"),
        ({"hosts": [{"a.b[1].c": 1}]}, "$.hosts[0]"),
    ],
)
def test_unknown_key_paths_show_only_the_parent(authed, monkeypatch, doc, shown):
    """decision 0068 r5 r7: the validator carries the parent path; no key label is ever shown."""
    from autohotfix.config._validate import Failure
    from autohotfix.config.load import ConfigError

    key = None

    def raiser(d):
        nonlocal key
        _walk(doc, "$")
        raise AssertionError

    def _walk(node, path):
        nonlocal key
        for k, v in node.items():
            if isinstance(v, list):
                _walk(v[0], f"{path}.{k}[0]")
            elif isinstance(v, dict):
                _walk(v, f"{path}.{k}")
            else:
                key = k
                f = Failure(f"{path}.{k}", f"unknown key '{k}'", shown_path=path)
                raise ConfigError("/etc/autohotfix/v1.json", f.json_path, f.problem, f.shown_path)

    monkeypatch.setattr(board_app, "load_live", raiser)
    body = authed.call("GET", "/")["body"]
    assert f"config invalid at {shown}</p>" in body
    for label in re.split(r"[.\[\]]", key):
        if label.startswith("zz"):
            assert label not in body


def test_state_check_reasons_have_no_state_path(authed, monkeypatch, tmp_path):
    """decision 0068 r7: a real check_state refusal (no DB, unreadable DB) shows no path."""
    from autohotfix.state.check import check_state

    monkeypatch.setattr(board_app, "check_state", check_state)
    missing = tmp_path / "nodir-192.0.2.5" / "s.db"
    authed.ctx.state = missing
    r = authed.call("GET", "/")
    assert r["status"] == 503 and "state database" in r["body"]
    assert "nodir" not in r["body"] and "192.0.2." not in r["body"]
    bad = tmp_path / "junk-192.0.2.6.db"
    bad.write_bytes(b"not a database" * 100)
    authed.ctx.state = bad
    r = authed.call("GET", "/")
    assert r["status"] == 503 and "junk" not in r["body"] and "192.0.2." not in r["body"]


def test_login_busy_429_without_hashing_or_spending_token(client, monkeypatch):
    """decision 0067 r3: while both hash slots are taken a login POST gets 429, runs no scrypt
    and does not consume the one-use login token; it works once a slot is free."""
    hashed = []
    monkeypatch.setattr(board_app, "check_password", lambda *a: hashed.append(1) or True)
    client.call("GET", "/login")
    token = client.cookies["ahf_login"]
    slots = board_app._HASH_SLOTS
    assert slots.acquire(blocking=False) and slots.acquire(blocking=False)
    try:
        r = client.call("POST", "/login", {"csrf": token, "password": PW})
    finally:
        slots.release()
        slots.release()
    assert r["status"] == 429 and "shortly" in r["body"] and not hashed
    assert client.call("POST", "/login", {"csrf": token, "password": PW})["status"] == 303
    assert hashed == [1]


def test_login_slot_not_held_while_body_is_read(client, monkeypatch):
    """decision 0067 r3: the body is read before a hash slot is taken: a read that blocks
    holds no slot, and a login that arrives meanwhile is not told 429."""
    slots = board_app._HASH_SLOTS
    seen = []
    real = board_app._form

    def spying(environ):
        # while this (slow) body read is "in progress" both slots are still free
        got = [slots.acquire(blocking=False), slots.acquire(blocking=False)]
        seen.append(got)
        for g in got:
            if g:
                slots.release()
        return real(environ)

    monkeypatch.setattr(board_app, "_form", spying)
    assert client.login()["status"] == 303
    assert seen == [[True, True]]


@pytest.mark.parametrize("length", ["abc", "-5", "1e3", "٣"])
def test_malformed_content_length_is_400_not_413(client, length):
    """plan 12 M9: a Content-Length that is not a non-negative integer is a bad request."""
    client.call("GET", "/login")
    r = client.call("POST", "/login", {"csrf": "x"}, {"CONTENT_LENGTH": length})
    assert r["status"] == 400 and "bad request" in r["body"]
    assert "413" not in r["body"] and "Cannot tell" not in r["body"]


def test_oversize_body_is_413_and_not_cannot_tell(client):
    """plan 12 T6 leftover: too large is its own page; "cannot tell" means an unreadable source."""
    client.call("GET", "/login")
    r = client.call(
        "POST", "/login", {"csrf": "x"}, {"CONTENT_LENGTH": str(board_app.MAX_BODY + 1)}
    )
    assert r["status"] == 413 and "Request too large" in r["body"]
    assert "Cannot tell" not in r["body"] and "cannot tell" not in r["body"]


def test_css_styles_the_did_not_run_class(client):
    """plan 12 M7: Home's last-run line uses class did-not-run; the stylesheet has a rule for it."""
    client.call("GET", "/login")
    assert ".did-not-run" in client.call("GET", "/static/board.css")["body"]


def test_login_behaviour_unchanged_after_move(client, monkeypatch, capsys):
    """decisions 0067 r2 r3 and 0069 r4: the login code lives in board._login; the login page
    answers 200, a wrong password is refused with no session cookie and a `board: login failed
    (n in window)` line on stderr, and the right one is a 303 that opens a session.
    `_login` reads app.check_password at call time: a patch of the app's name is called and
    decides the login."""
    from autohotfix.board import _login

    assert board_app._HASH_SLOTS is _login._HASH_SLOTS
    assert client.call("GET", "/login")["status"] == 200
    capsys.readouterr()
    bad = client.call("POST", "/login", {"csrf": client.cookies["ahf_login"], "password": "no"})
    assert bad["status"] != 303 and "ahf_session" not in client.cookies
    assert "board: login failed (1 in window)\n" in capsys.readouterr().err
    assert client.login()["status"] == 303 and "ahf_session" in client.cookies
    calls = []
    monkeypatch.setattr(board_app, "check_password", lambda pw, st: calls.append(pw) or True)
    client.cookies.pop("ahf_session")
    client.call("GET", "/login")
    page = client.call("POST", "/login", {"csrf": client.cookies["ahf_login"], "password": "x"})
    assert page["status"] == 303 and calls == ["x"] and "ahf_session" in client.cookies


def test_message_kept_when_the_page_cannot_tell(authed, monkeypatch):
    """0069 r4 (review M3), 0068 r6: the one-shot action message is taken for a GET page; when
    that page ends as cannot-tell it is put back, so the next good page still shows it once."""

    def broken(ctx, store, cfg, p):
        raise board_app.CannotTell("a source is missing")

    def home(ctx, store, cfg, p):
        return 200, board_app.html.page("Home", "<p>home</p>", p["csrf"], p["message"])

    monkeypatch.setattr(board_app, "ROUTES", {"/": home, "/hosts/<id>": broken})
    token = authed.cookies["ahf_session"]
    authed.ctx.sessions.say(token, "done: kill switch set")
    assert authed.call("GET", "/hosts/web1")["status"] == 503
    first = authed.call("GET", "/")["body"]
    assert '<p class="message" role="status">done: kill switch set</p>' in first
    assert 'class="message"' not in authed.call("GET", "/")["body"]


def test_login_clears_login_cookie(client):
    """decision 0067 r2, 0044: a successful login expires ahf_login with the same flags."""
    r = client.login()
    assert r["status"] == 303
    assert len(hdr(r, "Set-Cookie")) == 2
    cleared = [v for v in hdr(r, "Set-Cookie") if v.startswith("ahf_login=")]
    assert cleared == [f"ahf_login=; Max-Age=0; {board_app.COOKIE_FLAGS}"]
    assert "ahf_login" not in client.cookies


def test_css_served_without_password_file(tmp_path, clock):
    """decision 0067 r1, 0044: board.css is served before the password check; pages still 503."""
    sdir = tmp_path / "empty"
    sdir.mkdir(mode=0o700)
    c = Client(board_app.BoardCtx(tmp_path, tmp_path / "s.db", sdir, clock, auth.Sessions(clock)))
    assert c.call("GET", "/static/board.css")["status"] == 200
    assert c.call("GET", "/")["status"] == 503
    bad = c.call("GET", "/static/board.css", headers={"HTTP_HOST": "evil.example"})
    assert bad["status"] == 421


@pytest.mark.parametrize("port", ["0", "65536", "080", "99999", "100000", ""])
def test_host_port_out_of_range_421(client, port):
    """decision 0067 r7, 0044: ports outside 1-65535 and zero-padded forms get 421."""
    r = client.call("GET", "/login", headers={"HTTP_HOST": f"localhost:{port}"})
    assert r["status"] == 421
    for host in ("127.0.0.1", "[::1]"):
        bad = client.call("GET", "/login", headers={"HTTP_HOST": f"{host}:{port}"})
        assert bad["status"] == 421
    assert client.call("GET", "/login", headers={"HTTP_HOST": "localhost:65535"})["status"] == 200


def test_board_symlink_loop_state_is_cannot_tell(clock, ctx, tmp_path, monkeypatch):
    """plan 16: a state path that loops on itself is 503 'cannot tell', not a 500."""
    loop = tmp_path / "loop.db"
    loop.symlink_to(loop)
    monkeypatch.setattr(board_app, "check_state", check_state)
    monkeypatch.setattr(board_app, "open_read_only", open_read_only)
    c = Client(board_app.BoardCtx(ctx.config_dir, loop, ctx.secrets_dir, clock, ctx.sessions))
    c.login()
    r = c.call("GET", "/")
    assert r["status"] == 503 and "cannot tell" in r["body"]
