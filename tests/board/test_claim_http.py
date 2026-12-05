# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The claim page over HTTP (decision 0078 r1): front only, one use, its own throttle, and the code
never in a page or a log."""

from __future__ import annotations

import pytest

from autohotfix.board import app as board_app
from autohotfix.board import auth, claim
from tests.board._pages_env import NOW
from tests.board.test_app import PW, Client
from tests.board.test_front_rules import FRONT_HOST, NAMES, FrontClient

CODE = "7KQ4-M2X0"
ORIGIN = f"https://{FRONT_HOST}"


def _ctx(tmp_path, code=CODE):
    sdir = tmp_path / "secrets"
    sdir.mkdir(mode=0o700)
    if code is not None:
        claim.write_claim(sdir, code)
    return board_app.BoardCtx(
        tmp_path / "cfg",
        tmp_path / "s.db",
        sdir,
        lambda: NOW,
        auth.Sessions(lambda: NOW),
        front_names=NAMES,
    )


def _claim(c, code=CODE, pw=PW, pw2=None):
    page = c.call("GET", "/")
    assert page["status"] == 200, page
    token = c.cookies["ahf_login"]
    assert token in page["body"]
    form = {"code": code, "password": pw, "password2": pw if pw2 is None else pw2, "token": token}
    return c.call("POST", "/claim", form)


def test_front_unclaimed_shows_claim_page(tmp_path):
    c = FrontClient(_ctx(tmp_path), origin=ORIGIN)
    for path in ("/", "/login", "/hosts", "/nope"):
        r = c.call("GET", path)
        assert r["status"] == 200, path
        body = r["body"]
        assert 'action="/claim"' in body and 'name="code"' in body
        assert 'name="password"' in body and 'name="password2"' in body
        assert CODE not in body and CODE.replace("-", "") not in body
    assert c.call("GET", "/static/board.css")["status"] == 200


def test_claim_success_then_logged_in_and_claim_gone(tmp_path):
    ctx = _ctx(tmp_path)
    c = FrontClient(ctx, origin=ORIGIN)
    r = _claim(c, code="7kq4 m2xo")
    assert r["status"] == 303 and dict(r["headers"])["Location"] == "/setup"
    assert ctx.sessions.get(c.cookies["ahf_session"]) is not None
    assert "ahf_login" not in c.cookies
    assert not (ctx.secrets_dir / claim.CLAIM_FILE).exists()
    assert auth.check_password(PW, auth.read_password(ctx.secrets_dir))
    # the board is now an ordinary password board: the login page, on both listeners
    assert "Log in" in FrontClient(ctx).call("GET", "/login")["body"]
    assert Client(ctx).login()["status"] == 303


def test_second_claim_with_same_code_404(tmp_path):
    ctx = _ctx(tmp_path)
    c = FrontClient(ctx, origin=ORIGIN)
    assert _claim(c)["status"] == 303
    other = FrontClient(ctx, origin=ORIGIN)
    form = {"code": CODE, "password": "x" * 20, "password2": "x" * 20, "token": "t"}
    r = other.call("POST", "/claim", form)
    assert r["status"] == 404
    assert auth.check_password(PW, auth.read_password(ctx.secrets_dir))
    assert Client(ctx).call("POST", "/claim", form)["status"] == 404  # the tunnel too


def test_wrong_code_counts_claim_channel_only(tmp_path):
    ctx = _ctx(tmp_path)
    c = FrontClient(ctx, origin=ORIGIN)
    for i in range(4):
        r = _claim(c, code="ZZZZ-ZZZZ")
        assert r["status"] == 200 and "Wrong or used claim code." in r["body"], i
    assert _claim(c, code="ZZZZ-ZZZZ")["status"] == 429
    assert _claim(c)["status"] == 429  # locked: even the right code
    assert ctx.sessions.locked("claim")
    assert not ctx.sessions.locked("front") and not ctx.sessions.locked("tunnel")
    assert not ctx.sessions._buckets["front"] and not ctx.sessions._buckets["tunnel"]
    assert auth.read_password(ctx.secrets_dir) is None
    auth.write_password(ctx.secrets_dir, PW)
    assert Client(ctx).login()["status"] == 303  # the tunnel login is not throttled
    assert FrontClient(ctx).login()["status"] == 303  # nor the front's


def test_passwords_differ_or_short_not_counted(tmp_path):
    ctx = _ctx(tmp_path)
    c = FrontClient(ctx, origin=ORIGIN)
    for _ in range(6):
        r = _claim(c, pw=PW, pw2=PW + "x")
        assert r["status"] == 200 and "The two passwords differ." in r["body"]
        r = _claim(c, pw="short")
        assert r["status"] == 200 and "at least 12 characters" in r["body"]
    assert not ctx.sessions._buckets["claim"]
    assert (ctx.secrets_dir / claim.CLAIM_FILE).exists()
    assert _claim(c)["status"] == 303


def test_claim_csrf_and_origin(tmp_path):
    ctx = _ctx(tmp_path)
    c = FrontClient(ctx, origin=ORIGIN)
    c.call("GET", "/")
    form = {"code": CODE, "password": PW, "password2": PW, "token": "forged"}
    assert c.call("POST", "/claim", form)["status"] == 403
    c.call("GET", "/")
    form["token"] = c.cookies["ahf_login"]
    r = c.call("POST", "/claim", form, {"HTTP_ORIGIN": "https://evil.example"})
    assert r["status"] == 403
    assert (ctx.secrets_dir / claim.CLAIM_FILE).exists()
    assert not ctx.sessions._buckets["claim"]


def test_old_code_after_reset_refused(tmp_path):
    ctx = _ctx(tmp_path)
    claim.write_claim(ctx.secrets_dir, "AAAA-BBBB")  # a reset: the old code is gone
    c = FrontClient(ctx, origin=ORIGIN)
    r = _claim(c)
    assert r["status"] == 200 and "Wrong or used claim code." in r["body"]
    assert ctx.sessions.failures("claim") == 1  # no header: the unknown bucket
    assert auth.read_password(ctx.secrets_dir) is None
    assert _claim(c, code="aaaa bbbb")["status"] == 303


def test_tunnel_unclaimed_set_password_text(tmp_path):
    ctx = _ctx(tmp_path)
    c = Client(ctx)
    want = (
        "No admin password is set. On the appliance's console choose [R], or on this host "
        "run <code>autohotfix board passwd</code>."
    )
    for method, path in (("GET", "/"), ("GET", "/login"), ("POST", "/claim"), ("POST", "/login")):
        r = c.call(method, path)
        assert r["status"] == 503 and want in r["body"], path
        assert 'action="/claim"' not in r["body"]
    assert (ctx.secrets_dir / claim.CLAIM_FILE).exists()


def test_tunnel_claim_post_never_claims(tmp_path):
    ctx = _ctx(tmp_path)
    c = Client(ctx)
    token = ctx.sessions.login_token()
    form = {"code": CODE, "password": PW, "password2": PW, "token": token}
    r = c.call("POST", "/claim", form, cookies={"ahf_login": token})
    assert r["status"] == 503 and auth.read_password(ctx.secrets_dir) is None


def test_front_no_claim_file_not_ready_503(tmp_path):
    c = FrontClient(_ctx(tmp_path, code=None), origin=ORIGIN)
    for method, path in (("GET", "/"), ("POST", "/claim")):
        r = c.call(method, path)
        assert r["status"] == 503, path
        assert (
            "This appliance is not ready to claim: read the claim code on the appliance's "
            "console." in r["body"]
        )
        assert "<form" not in r["body"].split("</header>", 1)[1]  # door page: no form at all


@pytest.mark.parametrize("damage", ["mode", "malformed"])
def test_claim_file_unreadable_is_cannot_tell(tmp_path, damage):
    ctx = _ctx(tmp_path)
    path = ctx.secrets_dir / claim.CLAIM_FILE
    if damage == "mode":
        path.chmod(0o644)
    else:
        path.write_text("not-a-hash\n")
    c = FrontClient(ctx, origin=ORIGIN)
    for method, path_ in (("GET", "/"), ("POST", "/claim")):
        r = c.call(method, path_)
        assert r["status"] == 503 and "cannot tell" in r["body"]
        assert 'action="/claim"' not in r["body"]


def test_no_code_in_logs(tmp_path, capfd):
    ctx = _ctx(tmp_path)
    c = FrontClient(ctx, origin=ORIGIN)
    r1 = _claim(c, code="ZZZZ-ZZZZ")
    r2 = _claim(c, code="7kq4m2x0")
    assert r1["status"] == 200 and r2["status"] == 303
    out = capfd.readouterr()
    text = out.out + out.err
    assert "claim failed" in text  # the failure is logged, without the code
    for needle in (CODE, "7KQ4M2X0", "7kq4m2x0", "ZZZZ-ZZZZ", PW):
        assert needle not in text
    for r in (r1, r2):
        assert CODE not in r["body"] and "ZZZZ" not in r["body"]
        assert all(CODE not in v for _, v in r["headers"])


def test_claim_session_survives_its_own_password_but_not_a_reset(tmp_path):
    ctx = _ctx(tmp_path)
    c = FrontClient(ctx, origin=ORIGIN)
    assert _claim(c)["status"] == 303
    assert c.call("GET", "/setup")["status"] != 303  # the claim's session is still valid
    auth.write_password(ctx.secrets_dir, "another-correct-horse-example")
    r = c.call("GET", "/setup")
    assert r["status"] == 303 and dict(r["headers"])["Location"] == "/login"


def test_claim_page_states_the_real_minimum(monkeypatch):
    """Carry M5: the claim form's "at least N characters" is auth.MIN_LEN, never a copy."""
    from autohotfix.board import auth, html

    monkeypatch.setattr(auth, "MIN_LEN", 17)
    assert "(at least 17 characters)" in html.claim_page("t")
