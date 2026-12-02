# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Front requests (decision 0077 r3 r4 r5): Host and Origin follow the certificate's names and
`https`; the credential forms follow which listener a request came on. Tunnel requests behave
exactly as before."""

from __future__ import annotations

import dataclasses
import io

import pytest

from autohotfix.board import _origin, auth
from autohotfix.board import app as board_app
from autohotfix.board.serve import FRONT_KEY
from tests.board._pages_env import NOW, PW, Client, make
from tests.board.test_page_setup_import import _seed

NAMES = ("appliance.lan", "192.0.2.5", "2001:db8::5")
FRONT_HOST = "appliance.lan"
CRED_ACTIONS = ('action="/act/import"', 'action="/act/discover"', 'action="/act/inventory"')


class FrontClient(Client):
    """The board's own unix-socket handler marks the request; the scheme stays as wsgiref sets
    it (`http`): the app, not the environ, decides that a front request is `https`."""

    def __init__(self, ctx, host=FRONT_HOST, origin=None):
        super().__init__(ctx)
        self.host, self.origin = host, origin

    def call(self, method, path, form=None, headers=None, cookies=None):
        env = {FRONT_KEY: True, "HTTP_HOST": self.host}
        if method == "POST" and self.origin is not None:
            env["HTTP_ORIGIN"] = self.origin
        return super().call(method, path, form, {**env, **(headers or {})}, cookies)


def _ctx(tmp_path, cfg=None, state=None, importer=None):
    sdir = tmp_path / "secrets"
    sdir.mkdir(mode=0o700)
    auth.write_password(sdir, PW)
    return board_app.BoardCtx(
        cfg or tmp_path / "cfg",
        state or tmp_path / "s.db",
        sdir,
        lambda: NOW,
        auth.Sessions(lambda: NOW),
        importer=importer,
        front_names=NAMES,
    )


def _csrf(c):
    return c.ctx.sessions.get(c.cookies["ahf_session"]).csrf


def _raw(ctx, **env):
    """One request with exactly the environ given (no Host unless given)."""
    environ = {"REQUEST_METHOD": "GET", "PATH_INFO": "/login", "wsgi.url_scheme": "http",
               "wsgi.input": io.BytesIO(b""), "CONTENT_LENGTH": "0", **env}  # fmt: skip
    out = {}

    def start(status, hdrs):
        out["status"] = int(status.split()[0])

    out["body"] = b"".join(board_app.make_app(ctx)(environ, start)).decode()
    return out


# ---- Host and Origin on the front (0077 r4, 0067 r5 amended) ---------------------------------


def test_front_login_and_post_with_https_origin(tmp_path):
    c = FrontClient(_ctx(tmp_path), origin=f"https://{FRONT_HOST}")
    assert c.login()["status"] == 303
    assert c.call("GET", "/login")["status"] == 200
    r = c.call("POST", "/logout", {"csrf": _csrf(c)})
    assert r["status"] == 303 and "ahf_session" not in c.cookies
    no_origin = FrontClient(c.ctx)  # an Origin is checked when present, as on the tunnel
    assert no_origin.login()["status"] == 303


@pytest.mark.parametrize("origin", ["https://evil.example", "null", "https://192.0.2.5"])
def test_front_foreign_origin_403(tmp_path, origin):
    c = FrontClient(_ctx(tmp_path))
    assert c.login()["status"] == 303
    r = c.call("POST", "/logout", {"csrf": _csrf(c)}, {"HTTP_ORIGIN": origin})
    assert r["status"] == 403 and "Foreign origin" in r["body"]
    assert c.call("GET", "/login")["status"] == 200 and "ahf_session" in c.cookies


def test_front_http_origin_403(tmp_path):
    c = FrontClient(_ctx(tmp_path), origin=f"http://{FRONT_HOST}")
    c.call("GET", "/login")
    r = c.call("POST", "/login", {"csrf": c.cookies["ahf_login"], "password": PW})
    assert r["status"] == 403 and "ahf_session" not in c.cookies
    # the environ's own scheme does not decide it either
    r = c.call("POST", "/login", {"csrf": c.cookies["ahf_login"], "password": PW},
               {"wsgi.url_scheme": "http", "HTTP_ORIGIN": f"http://{FRONT_HOST}"})  # fmt: skip
    assert r["status"] == 403


@pytest.mark.parametrize(
    "host",
    ["other.lan", "appliance.lan.", "x.appliance.lan", "192.0.2.6", "192.0.2.05",
     "127.0.0.1:8080", "localhost", "[::1]", "appliance.lan:0", "appliance.lan:65536",
     "appliance.lan:", "appliance.lan:080", "appliance.lan:+80", "appliance.lan:80:80",
     "appliance.lan@evil", "appliance.lan/x", "ApplianceK.lan".replace("K", "K"),
     "appliance.lan ", "é.lan", "192.0.2.5:99999", "appliance.lan.evil", "xappliance.lan"],
)  # fmt: skip
def test_front_unlisted_host_421(tmp_path, host):
    ctx = _ctx(tmp_path)
    for method, path in (("GET", "/login"), ("GET", "/static/board.css"), ("POST", "/login")):
        r = FrontClient(ctx, host=host).call(method, path)
        assert r["status"] == 421 and "Unknown host name" in r["body"], (host, path)


def test_front_host_case_and_port(tmp_path):
    """Review Focus 2: DNS names compare case-insensitively with any port; Origin must still
    equal `https://` + the Host exactly as sent."""
    ctx = _ctx(tmp_path)
    for host in ("Appliance.LAN:8443", "APPLIANCE.LAN", "appliance.lan:1", "appliance.lan:65535",
                 "192.0.2.5", "192.0.2.5:443"):  # fmt: skip
        c = FrontClient(ctx, host=host, origin=f"https://{host}")
        assert c.login()["status"] == 303, host
    c = FrontClient(ctx, host="Appliance.LAN:8443", origin="https://appliance.lan:8443")
    c.call("GET", "/login")
    r = c.call("POST", "/login", {"csrf": c.cookies["ahf_login"], "password": PW})
    assert r["status"] == 403
    c.origin = "https://Appliance.LAN"  # the port is part of the Host as sent
    assert (
        c.call("POST", "/login", {"csrf": c.cookies["ahf_login"], "password": PW})["status"] == 403
    )


def test_front_ipv6_host(tmp_path):
    """Review Focus 3: IPv6 only in brackets, compared as an address."""
    ctx = _ctx(tmp_path)
    for host in ("[2001:db8::5]", "[2001:DB8::5]:443", "[2001:db8:0:0::5]"):
        c = FrontClient(ctx, host=host, origin=f"https://{host}")
        assert c.login()["status"] == 303, host
    for host in ("2001:db8::5", "[2001:db8::6]", "[2001:db8::5", "[2001:db8::5]:0",
                 "[2001:db8::5%eth0]", "[192.0.2.5]", "[appliance.lan]", "[::ffff:192.0.2.5]",
                 "[2001:db8::5]x", "[]"):  # fmt: skip
        assert FrontClient(ctx, host=host).call("GET", "/login")["status"] == 421, host


def test_front_missing_host_421(tmp_path):
    """Review Focus 4: no Host header on a front request is 421, never a 500."""
    ctx = _ctx(tmp_path)
    for method in ("GET", "POST"):
        r = _raw(ctx, **{FRONT_KEY: True, "REQUEST_METHOD": method, "HTTP_ORIGIN": "https://x"})
        assert r["status"] == 421 and "Unknown host name" in r["body"]
    assert _raw(ctx, **{FRONT_KEY: True, "HTTP_HOST": ""})["status"] == 421


def test_front_host_ok_unit():
    assert _origin.front_host_ok("Appliance.LAN:8443", NAMES)
    assert _origin.front_host_ok("[2001:DB8::5]:443", NAMES)
    assert not _origin.front_host_ok(None, NAMES)
    assert not _origin.front_host_ok("appliance.lan", ())
    assert not _origin.front_host_ok("2001:db8::5", NAMES)


def test_forged_headers_on_tunnel_change_nothing(tmp_path):
    """The tunnel never reads X-Forwarded-* and a marker that is not exactly True is no marker:
    a LAN Host on the loopback app is 421, and an https Origin there is foreign, as on main."""
    ctx = _ctx(tmp_path)
    forged = {"HTTP_X_FORWARDED_PROTO": "https", "HTTP_X_FORWARDED_HOST": FRONT_HOST,
              "HTTP_X_FORWARDED_FOR": "192.0.2.9", "HTTP_FORWARDED": "proto=https"}  # fmt: skip
    for marker in ({}, {FRONT_KEY: "1"}, {FRONT_KEY: "True"}, {FRONT_KEY: 1}):
        for host in (FRONT_HOST, "192.0.2.5", "[2001:db8::5]"):
            r = Client(ctx).call("GET", "/login", headers={**forged, **marker, "HTTP_HOST": host})
            assert r["status"] == 421, (marker, host)
    c = Client(ctx)  # loopback Host: the tunnel's own scheme decides the Origin, as on main
    assert c.login()["status"] == 303
    for marker in ({}, {FRONT_KEY: "1"}):
        r = c.call("POST", "/logout", {"csrf": _csrf(c)},
                   {**forged, **marker, "HTTP_ORIGIN": "https://127.0.0.1:8080"})  # fmt: skip
        assert r["status"] == 403
    r = c.call("POST", "/logout", {"csrf": _csrf(c)},
               {**forged, "HTTP_ORIGIN": "http://127.0.0.1:8080"})  # fmt: skip
    assert r["status"] == 303


# ---- credential forms per listener (0077 r5) -------------------------------------------------


def _setup_env(tmp_path, tunnel_ok):
    env = make(tmp_path)
    _seed(env)
    imp = board_app.ImportCfg(tmp_path / "k", tmp_path / "kh", tunnel_ok=tunnel_ok)
    return _ctx(tmp_path, env.cfg, env.state, imp)


def _post_import(c, form):
    body = io.BytesIO(b"csrf=wrong")
    r = c.call("POST", "/act/import", form, {"CONTENT_LENGTH": "10", "wsgi.input": body})
    return r, body.tell()


def test_creds_front_only(tmp_path):
    """`--front-socket` without `--import-without-tls`: the forms on the front only; on the
    tunnel the page has exactly the bytes of a board without the flags, and the POSTs are 404
    with the body unread."""
    ctx = _setup_env(tmp_path, tunnel_ok=False)
    front = FrontClient(ctx, origin=f"https://{FRONT_HOST}")
    assert front.login()["status"] == 303
    page = front.call("GET", "/setup")
    assert page["status"] == 200
    assert all(a in page["body"] for a in CRED_ACTIONS)
    r, read = _post_import(front, {"csrf": "wrong"})
    assert r["status"] == 403 and read > 0  # reached the import's own reader and CSRF check

    tunnel = Client(ctx)
    assert tunnel.login()["status"] == 303
    body = tunnel.call("GET", "/setup")["body"]
    assert not any(a in body for a in CRED_ACTIONS) and "unmask to import" not in body
    plain = Client(dataclasses.replace(ctx, importer=None))
    plain.cookies = dict(tunnel.cookies)  # the same session: the same CSRF token in the page
    assert plain.call("GET", "/setup")["body"] == body
    for path in ("/act/import", "/act/discover", "/act/inventory", "/act/hv_cert", "/act/hv_add"):
        body = io.BytesIO(b"csrf=wrong")
        r = tunnel.call("POST", path, {}, {"CONTENT_LENGTH": "10", "wsgi.input": body})
        assert r["status"] == 404 and body.tell() == 0, path
    assert ctx.importer is not None and ctx.importer.tunnel_ok is False  # never mutated


def test_creds_both_with_tunnel_flag(tmp_path):
    """With `--import-without-tls` too, the forms are on both listeners."""
    ctx = _setup_env(tmp_path, tunnel_ok=True)
    for c in (FrontClient(ctx, origin=f"https://{FRONT_HOST}"), Client(ctx)):
        assert c.login()["status"] == 303
        page = c.call("GET", "/setup")["body"]
        assert all(a in page for a in CRED_ACTIONS), type(c).__name__
        r, read = _post_import(c, {"csrf": "wrong"})
        assert r["status"] == 403 and read > 0


def _bad_login(c, password="wrong"):
    c.call("GET", "/login")
    return c.call("POST", "/login", {"csrf": c.cookies["ahf_login"], "password": password})


def test_front_logins_throttled_apart_from_tunnel(tmp_path):
    """0077 r6: five bad logins on the front lock the front (429); the tunnel still logs in.
    Only a strict `True` marker counts as the front."""
    ctx = _ctx(tmp_path)
    front = FrontClient(ctx, origin=f"https://{FRONT_HOST}")
    for _ in range(4):
        assert _bad_login(front)["status"] == 200
    assert _bad_login(front)["status"] == 429  # the 5th failure locks
    assert _bad_login(front)["status"] == 429
    assert front.call("POST", "/login", {"csrf": "x", "password": PW})["status"] == 429
    assert Client(ctx).login()["status"] == 303  # the tunnel is not locked
    odd = Client(ctx)  # a non-True marker is the tunnel, not the front
    assert odd.call("GET", "/login", None, {FRONT_KEY: "1"})["status"] == 200
