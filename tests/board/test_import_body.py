# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The import body reader, the import routing and Sessions.touch (decision 0073 r1, r4, r5, r7)."""

from __future__ import annotations

import io
from datetime import timedelta

import pytest

from autohotfix.board import _import_body, auth
from autohotfix.board import app as board_app
from tests.board.test_app import Client, Clock, reads  # noqa: F401  # reads: autouse fixture

PW_SENTINEL = "p@ss wörd"


def env(body: bytes, **extra) -> dict:
    return {
        "REQUEST_METHOD": "POST",
        "CONTENT_LENGTH": str(len(body)),
        "wsgi.input": io.BytesIO(body),
        **extra,
    }


class NoRead:
    def read(self, *a):
        pytest.fail("the body was read")

    readinto = readline = read


def test_password_field_decodes_into_bytearray():
    """decision 0073 r5: the password is decoded straight into a bytearray, never a field."""
    form = _import_body.read(env(b"csrf=t&host=192.0.2.5&password=p%40ss+w%C3%B6rd"))
    assert isinstance(form, _import_body.ImportForm)
    assert isinstance(form.password, bytearray)
    assert form.password == bytearray(PW_SENTINEL.encode())
    assert form.fields["host"] == ["192.0.2.5"]
    assert form.fields["csrf"] == ["t"]
    assert "password" not in form.fields and form.key is None


def test_key_field_decodes_into_bytearray():
    """decision 0073 r5: a pasted key is decoded straight into a bytearray, never a field."""
    key = "-----BEGIN KEY-----\nAAA+/=\n-----END KEY-----\n"
    from urllib.parse import quote_plus

    form = _import_body.read(env(f"csrf=t&key={quote_plus(key)}&host=192.0.2.5".encode()))
    assert isinstance(form.key, bytearray)
    assert form.key == bytearray(key.encode())
    assert form.fields["host"] == ["192.0.2.5"]
    assert "key" not in form.fields and form.password is None


def test_wipe_zeroes_both():
    form = _import_body.read(env(b"password=abc%21&key=xyz+1"))
    pw, key = form.password, form.key
    form.wipe()
    assert pw == bytearray(4) and key == bytearray(5)
    assert form.password is pw and form.key is key  # wiped in place, not replaced


def test_multi_valued_fields_kept():
    """decision 0073 r5: the repeated host= checkboxes are all kept."""
    form = _import_body.read(env(b"host=192.0.2.5&host=192.0.2.6&by=&fp-192.0.2.5=SHA256%3Ax"))
    assert form.fields["host"] == ["192.0.2.5", "192.0.2.6"]
    assert form.fields["by"] == [""]
    assert form.fields["fp-192.0.2.5"] == ["SHA256:x"]


def test_over_limit_is_413_and_unread():
    """decision 0073 r4: above IMPORT_MAX_BODY is 413 and nothing is read."""
    assert _import_body.IMPORT_MAX_BODY == 32768
    e = {"CONTENT_LENGTH": "32769", "wsgi.input": NoRead()}
    assert _import_body.read(e) == 413


@pytest.mark.parametrize("length", ["-1", "x", "1e3", " ", "٣"])
def test_bad_length_is_413_and_unread(length):
    assert _import_body.read({"CONTENT_LENGTH": length, "wsgi.input": NoRead()}) == 413


def test_at_limit_is_read():
    body = b"a=" + b"b" * (_import_body.IMPORT_MAX_BODY - 2)
    form = _import_body.read(env(body))
    assert form.fields["a"] == ["b" * (_import_body.IMPORT_MAX_BODY - 2)]


@pytest.mark.parametrize(
    "body",
    [
        b"password=a&password=b",  # a repeated secret
        b"key=a&key=b",
        b"password=%4",  # a bad escape
        b"password=%zz",
        b"key=abc%",
        b"host=\xc3\xa9",  # not ASCII
        b"host=%ff",  # not UTF-8 once decoded
        b"ho%ffst=1",
    ],
)
def test_bad_body_is_400(body):
    assert _import_body.read(env(body)) == 400


def test_short_body_is_400():
    e = {"CONTENT_LENGTH": "10", "wsgi.input": io.BytesIO(b"a=1")}
    assert _import_body.read(e) == 400


def test_wrong_content_type_is_400():
    assert _import_body.read(env(b"a=1", CONTENT_TYPE="multipart/form-data; boundary=x")) == 400
    ok = _import_body.read(env(b"a=1", CONTENT_TYPE="application/x-www-form-urlencoded"))
    assert ok.fields == {"a": ["1"]}


def test_raw_body_buffer_is_wiped(monkeypatch):
    """decision 0073 r5: the raw body bytearray is zeroed before read returns."""
    seen = []
    real = bytearray

    def spy(*a):
        b = real(*a)
        seen.append(b)
        return b

    monkeypatch.setattr(_import_body, "bytearray", spy, raising=False)
    form = _import_body.read(env(b"csrf=t&password=sentinel-pw"))
    assert form.password == real(b"sentinel-pw")
    others = [b for b in seen if b is not form.password]
    assert others and all(not any(b) for b in others)


def test_secret_never_in_fields_or_repr():
    form = _import_body.read(env(b"password=sentinel-pw&key=sentinel-key&csrf=t"))
    text = repr(form) + str(form.fields)
    assert "sentinel" not in text


def test_remove_leftovers(tmp_path):
    """decision 0073 r5: only our own prefixed dirs go; files, links and others stay."""
    pre = _import_body.KEY_DIR_PREFIX
    assert pre == "autohotfix-board-key-"
    a = tmp_path / f"{pre}abc"
    a.mkdir(mode=0o700)
    (a / "key").write_bytes(b"x")
    b = tmp_path / f"{pre}def"
    b.mkdir()
    other = tmp_path / "other-dir"
    other.mkdir()
    target = tmp_path / "target"
    target.mkdir()
    (target / "keep").write_text("k")
    (tmp_path / f"{pre}link").symlink_to(target)
    (tmp_path / f"{pre}file").write_text("f")
    assert _import_body.remove_leftovers(tmp_path) == 2
    assert not a.exists() and not b.exists()
    assert other.is_dir() and (target / "keep").exists()
    assert (tmp_path / f"{pre}link").is_symlink() and (tmp_path / f"{pre}file").exists()


def test_remove_leftovers_skips_foreign_owner(tmp_path, monkeypatch):
    d = tmp_path / f"{_import_body.KEY_DIR_PREFIX}x"
    d.mkdir()
    monkeypatch.setattr(_import_body.os, "getuid", lambda: 12345 + d.stat().st_uid)
    assert _import_body.remove_leftovers(tmp_path) == 0 and d.is_dir()


def test_remove_leftovers_missing_dir(tmp_path):
    assert _import_body.remove_leftovers(tmp_path / "nope") == 0


# --- routing (decision 0073 r1, r4, r5) ---

PW = "correct-horse-battery-example"


def _ctx(tmp_path, clock, importer):
    sdir = tmp_path / "secrets"
    sdir.mkdir(mode=0o700)
    auth.write_password(sdir, PW)
    return board_app.BoardCtx(
        tmp_path / "cfg",
        tmp_path / "s.db",
        sdir,
        clock,
        auth.Sessions(clock),
        importer=importer,
    )


@pytest.fixture
def clock():
    return Clock()


def _authed(ctx):
    c = Client(ctx)
    assert c.login()["status"] == 303
    return c


def _csrf(c):
    return c.ctx.sessions.get(c.cookies["ahf_session"]).csrf


def _icfg(tmp_path):
    return board_app.ImportCfg(tmp_path / "keys", tmp_path / "known_hosts")


def test_ctx_defaults(tmp_path, clock, monkeypatch):
    ctx = _ctx(tmp_path, clock, None)
    assert ctx.importer is None
    assert not ctx.import_stop.is_set()
    assert ctx.import_busy.acquire(blocking=False)
    ctx.import_busy.release()
    from autohotfix import _cli_import

    monkeypatch.setattr(_cli_import, "_make_localrunner", lambda: "lr")
    monkeypatch.setattr(_cli_import, "_make_session", lambda *a: ("sess", *a))
    assert ctx.make_localrunner() == "lr"
    assert ctx.make_session(1, 2, 3, 4, 5) == ("sess", 1, 2, 3, 4, 5)


def test_import_404_without_flags(tmp_path, clock, monkeypatch):
    """decision 0073 r1: without the serve flags POST /act/import is 404, the body unread."""
    from autohotfix.board import _act_import

    monkeypatch.setattr(_act_import, "handle", lambda *a: pytest.fail("handler called"))
    c = _authed(_ctx(tmp_path, clock, None))
    monkeypatch.setattr(_import_body, "read", lambda e: pytest.fail("body read"))
    r = c.call("POST", "/act/import", {"csrf": _csrf(c), "password": "sentinel-pw"})
    assert r["status"] == 404 and "No such page" in r["body"]
    assert "sentinel" not in r["body"]


def test_import_without_session_redirects_unread(tmp_path, clock, monkeypatch):
    c = Client(_ctx(tmp_path, clock, _icfg(tmp_path)))
    monkeypatch.setattr(_import_body, "read", lambda e: pytest.fail("body read"))
    r = c.call("POST", "/act/import", {"csrf": "x"})
    assert r["status"] == 303 and ("Location", "/login") in r["headers"]


def test_import_foreign_origin_403(tmp_path, clock, monkeypatch):
    c = _authed(_ctx(tmp_path, clock, _icfg(tmp_path)))
    monkeypatch.setattr(_import_body, "read", lambda e: pytest.fail("body read"))
    r = c.call("POST", "/act/import", {"csrf": _csrf(c)}, {"HTTP_ORIGIN": "http://evil.example"})
    assert r["status"] == 403


def test_import_csrf_mismatch_403_and_wiped(tmp_path, clock, monkeypatch):
    """decision 0073 r4: a CSRF mismatch is 403 and the secrets are wiped."""
    from autohotfix.board import _act_import

    monkeypatch.setattr(_act_import, "handle", lambda *a: pytest.fail("handler called"))
    c = _authed(_ctx(tmp_path, clock, _icfg(tmp_path)))
    forms = []
    real = _import_body.read
    monkeypatch.setattr(_import_body, "read", lambda e: forms.append(real(e)) or forms[-1])
    for csrf in (["wrong"], [], [_csrf(c), _csrf(c)]):
        body = [("csrf", v) for v in csrf] + [("password", "sentinel-pw"), ("key", "sk")]
        r = c.call("POST", "/act/import", body)
        assert r["status"] == 403 and "sentinel" not in r["body"]
        assert forms[-1].password == bytearray(len("sentinel-pw"))
        assert forms[-1].key == bytearray(2)


@pytest.mark.parametrize(
    ("raw", "status"), [(b"password=a&password=b", 400), (b"a=" + b"b" * 32767, 413)]
)
def test_import_body_refusals(tmp_path, clock, monkeypatch, raw, status):
    from autohotfix.board import _act_import

    monkeypatch.setattr(_act_import, "handle", lambda *a: pytest.fail("handler called"))
    c = _authed(_ctx(tmp_path, clock, _icfg(tmp_path)))
    environ = {
        "REQUEST_METHOD": "POST",
        "PATH_INFO": "/act/import",
        "HTTP_HOST": "127.0.0.1:8080",
        "wsgi.url_scheme": "http",
        "CONTENT_LENGTH": str(len(raw)),
        "wsgi.input": io.BytesIO(raw),
        "HTTP_COOKIE": f"ahf_session={c.cookies['ahf_session']}",
    }
    out = {}
    b"".join(c.app(environ, lambda s, h: out.setdefault("status", int(s.split()[0]))))
    assert out["status"] == status


def test_import_good_csrf_reaches_handler_then_wiped(tmp_path, clock, monkeypatch):
    from autohotfix.board import _act

    calls = []

    def handler(ctx, session, form, now):
        calls.append((ctx, session.csrf, bytes(form.password), form.fields, now))
        return board_app._Resp(200, "<p>ok</p>")

    monkeypatch.setattr("autohotfix.board._act_import.handle", handler)
    monkeypatch.setattr(_act, "handle", lambda *a: pytest.fail("shared action path used"))
    forms = []
    real = _import_body.read
    monkeypatch.setattr(_import_body, "read", lambda e: forms.append(real(e)) or forms[-1])
    ctx = _ctx(tmp_path, clock, _icfg(tmp_path))
    c = _authed(ctx)
    csrf = _csrf(c)
    body = [("csrf", csrf), ("host", "192.0.2.5"), ("host", "192.0.2.6"), ("password", "pw1")]
    r = c.call("POST", "/act/import", body)
    assert r["status"] == 200 and r["body"] == "<p>ok</p>"
    (got,) = calls
    assert got[0] is ctx and got[1] == csrf and got[2] == b"pw1" and got[4] == clock.t
    assert got[3]["host"] == ["192.0.2.5", "192.0.2.6"]
    assert forms[-1].password == bytearray(3)  # wiped once the handler returned


def test_import_busy_is_303_body_unread(tmp_path, clock, monkeypatch):
    """decision 0073 r6: while an import runs, a second submit is 303 "an import is already
    running" with nothing read (not even the CSRF field); the held lock is not released."""
    from autohotfix.board import _act_import

    monkeypatch.setattr(_act_import, "handle", lambda *a: pytest.fail("handler called"))
    ctx = _ctx(tmp_path, clock, _icfg(tmp_path))
    c = _authed(ctx)
    monkeypatch.setattr(_import_body, "read", lambda e: pytest.fail("body read"))
    assert ctx.import_busy.acquire(blocking=False)
    try:
        r = c.call("POST", "/act/import", {"csrf": "wrong", "password": "sentinel-pw"})
        assert r["status"] == 303 and ("Location", "/setup") in r["headers"]
        assert ctx.import_busy.locked()  # still the holder's
    finally:
        ctx.import_busy.release()
    page_msg = ctx.sessions.take(c.cookies["ahf_session"])
    assert page_msg == _act_import.BUSY


@pytest.mark.parametrize("outcome", ["handled", "csrf", "413", "raises"])
def test_import_lock_released_on_every_exit(tmp_path, clock, monkeypatch, outcome):
    """decision 0073 r6: the lock is held while the handler runs and released after."""
    ctx = _ctx(tmp_path, clock, _icfg(tmp_path))
    held = []

    def handler(ctx_, session, form, now):
        held.append(ctx_.import_busy.locked())
        if outcome == "raises":
            raise RuntimeError("x")
        return board_app._Resp(200, "<p>ok</p>")

    monkeypatch.setattr("autohotfix.board._act_import.handle", handler)
    c = _authed(ctx)
    csrf = "wrong" if outcome == "csrf" else _csrf(c)
    form = {"csrf": csrf, "a": "b" * (40000 if outcome == "413" else 1)}
    c.call("POST", "/act/import", form)
    assert held == ([True] if outcome in ("handled", "raises") else [])
    assert not ctx.import_busy.locked()


def test_other_actions_still_use_shared_parser(tmp_path, clock, monkeypatch):
    from autohotfix.board import _act

    monkeypatch.setattr(_import_body, "read", lambda e: pytest.fail("import reader used"))
    monkeypatch.setattr(_act, "handle", lambda ctx, s, name, form, now: board_app._Resp(200, name))
    c = _authed(_ctx(tmp_path, clock, _icfg(tmp_path)))
    r = c.call("POST", "/act/pause", {"csrf": _csrf(c)})
    assert r["status"] == 200 and r["body"] == "pause"


# --- Sessions.touch (decision 0073 r7, 0067 r4) ---


def test_touch_refreshes_idle():
    clock = Clock()
    s = auth.Sessions(clock)
    token = s.login(True)
    clock.t += timedelta(minutes=29)
    s.touch(token)
    clock.t += timedelta(minutes=29)
    assert s.get(token) is not None


def test_without_touch_idle_expires():
    clock = Clock()
    s = auth.Sessions(clock)
    token = s.login(True)
    clock.t += timedelta(minutes=58)
    assert s.get(token) is None


def test_touch_unknown_or_expired_is_noop():
    clock = Clock()
    s = auth.Sessions(clock)
    s.touch(None)
    s.touch("nope")
    token = s.login(True)
    clock.t += timedelta(minutes=31)
    s.touch(token)
    assert token not in s._sessions and s.get(token) is None


def test_import_body_named_secret_fields():
    """decision 0074 r4: the reader takes the set of secret fields; `secret` becomes a
    bytearray and `password` is then a plain field."""
    form = _import_body.read(env(b"csrf=t&secret=S%21x&password=plain"), ("secret",))
    assert isinstance(form.secrets["secret"], bytearray)
    assert form.secrets["secret"] == bytearray(b"S!x")
    assert form.fields["password"] == ["plain"] and "secret" not in form.fields
    assert form.password is None and form.key is None
    sec = form.secrets["secret"]
    form.wipe()
    assert sec == bytearray(3) and form.secrets["secret"] is sec
    assert "S!x" not in repr(form)


def test_named_secret_fields_body_limit():
    """decision 0074 r4: the body limit is the caller's (HV_MAX_BODY for hv_add)."""
    e = {"CONTENT_LENGTH": "4097", "wsgi.input": NoRead()}
    assert _import_body.read(e, ("secret",), 4096) == 413
    body = b"a=" + b"b" * 4094
    assert _import_body.read(env(body), ("secret",), 4096).fields["a"] == ["b" * 4094]


def test_named_secret_repeated_is_400():
    assert _import_body.read(env(b"secret=a&secret=b"), ("secret",)) == 400


def test_import_form_default_fields_unchanged():
    form = _import_body.read(env(b"password=pw&key=k&secret=s"))
    assert form.password == bytearray(b"pw") and form.key == bytearray(b"k")
    assert form.fields["secret"] == ["s"]
