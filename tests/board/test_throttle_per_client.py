# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The per-client login and claim throttle on the front (launch review r1 / r9 I2; decisions
0067 r3, 0077 r6, 0078 r1 as amended 2026-12-05).

On the front, failures and the lock are kept per client address (IPv4 and IPv6 per full
address), read from the header our nginx sets from `$remote_addr`. A device that keeps failing locks
only itself. The tunnel keeps its one window, and ignores the header.

Fix round 1 (ruling P27-1): IPv6 is keyed per FULL address, not per /64. Every SLAAC host on a
LAN shares one /64, so /64 buckets let a neighbour lock the admin out again.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from autohotfix.board import _client, auth, claim
from autohotfix.board import app as board_app
from autohotfix.board.serve import FRONT_KEY
from tests.board.test_app import PW, Client
from tests.board.test_front_rules import FRONT_HOST, NAMES, FrontClient

T0 = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
ORIGIN = f"https://{FRONT_HOST}"
ATTACKER, ADMIN = "192.0.2.66", "192.0.2.10"
ATTACKER6, ADMIN6 = "2001:db8:1:2::66", "2001:db8:1:2::10"  # one SLAAC /64
CODE = "7KQ4-M2X0"


class Clock:
    def __init__(self) -> None:
        self.t = T0

    def __call__(self) -> datetime:
        return self.t

    def adv(self, **kw) -> None:
        self.t += timedelta(**kw)


class AddrClient(FrontClient):
    """A front request from `addr`, as our nginx forwards it (None: no header at all)."""

    def __init__(self, ctx, addr):
        super().__init__(ctx, origin=ORIGIN)
        self.addr = addr

    def call(self, method, path, form=None, headers=None, cookies=None):
        env = {} if self.addr is None else {_client.ENVIRON_KEY: self.addr}
        return super().call(method, path, form, {**env, **(headers or {})}, cookies)


def _ctx(tmp_path, clock, *, password=True, code=None):
    sdir = tmp_path / "secrets"
    sdir.mkdir(mode=0o700)
    if password:
        auth.write_password(sdir, PW)
    if code is not None:
        claim.write_claim(sdir, code)
    return board_app.BoardCtx(
        tmp_path / "cfg", tmp_path / "s.db", sdir, clock, auth.Sessions(clock), front_names=NAMES
    )


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def fast(monkeypatch):
    """The password and claim checks without scrypt: these tests are about the throttle."""
    monkeypatch.setattr(board_app, "check_password", lambda pw, stored: pw == PW)
    monkeypatch.setattr(claim, "check_claim", lambda text, stored: claim.normalise(text) == CODE)


def _login(c, password):
    c.call("GET", "/login")
    return c.call("POST", "/login", {"csrf": c.cookies["ahf_login"], "password": password})


def _claim(c, code, pw=PW, pw2=None):
    c.call("GET", "/")
    form = {"code": code, "password": pw, "password2": pw if pw2 is None else pw2,
            "token": c.cookies.get("ahf_login", "")}  # fmt: skip
    return c.call("POST", "/claim", form)


# ---- r1's proof, as a regression test ---------------------------------------------------------


def _attack_for_two_hours(clock, attack, probe):
    """r1's schedule: the attacker fetches the form and posts a wrong guess every second (a locked
    attempt is refused before scrypt and counts nothing, so it fails once a minute, the moment
    its lock lifts), and goes first within each second. The admin probes every 7 s. Returns the probe results."""
    seen = []
    for second in range(2 * 3600):
        attack()
        if second % 7 == 3:
            seen.append(probe())
        clock.adv(seconds=1)
    return seen


def test_r1_attacker_failing_once_a_minute_never_locks_the_admin_out(tmp_path, clock, fast, capsys):
    """launch review r1: an attacker failing once a minute for 2 h kept the front locked through
    1,029 right-password attempts (0 successes). Now its lock is its own: the admin succeeds
    every time, and the attacker stays throttled."""
    ctx = _ctx(tmp_path, clock)
    attacker, admin = AddrClient(ctx, ATTACKER), AddrClient(ctx, ADMIN)

    def attack():  # GET /login + a wrong POST, as r1
        _login(attacker, "wrong-password-guess")

    seen = _attack_for_two_hours(clock, attack, lambda: _login(admin, PW)["status"])
    assert len(seen) == 1029 and set(seen) == {303}
    counted = capsys.readouterr().err.count("board: login failed on the front")
    assert 120 <= counted <= 130  # 5, then one a minute: the attacker stays throttled
    assert ctx.sessions.locked("front", _client.parse(ATTACKER))


def test_r9_i2_attacker_on_the_claim_channel_never_keeps_the_owner_from_claiming(
    tmp_path, clock, fast
):
    """r9 I2: the claim channel had the same global lock. A wrong-code device locks only itself;
    the owner from another address is never refused, and claims after 2 h of it."""
    ctx = _ctx(tmp_path, clock, password=False, code=CODE)
    attacker, owner = AddrClient(ctx, ATTACKER), AddrClient(ctx, ADMIN)

    def attack():  # GET + a wrong code
        _claim(attacker, "ZZZZ-ZZZZ")

    def probe():  # passes the lock check and is never counted: the two passwords differ
        r = _claim(owner, CODE, pw2=PW + "-other")
        return r["status"] if "differ" in r["body"] else -r["status"]

    seen = _attack_for_two_hours(clock, attack, probe)
    assert len(seen) == 1029 and set(seen) == {200}
    assert ctx.sessions.locked("claim", _client.parse(ATTACKER))
    r = _claim(owner, CODE)
    assert r["status"] == 303 and dict(r["headers"])["Location"] == "/setup"


def test_success_clears_only_its_own_client(tmp_path, clock, fast):
    ctx = _ctx(tmp_path, clock)
    a, b = AddrClient(ctx, ATTACKER), AddrClient(ctx, ADMIN)
    for _ in range(4):
        _login(a, "nope-nope-nope")
    assert _login(b, PW)["status"] == 303
    assert _login(a, "nope-nope-nope")["status"] == 429  # a's 5th, not its 1st


# ---- where the address comes from -------------------------------------------------------------


def test_tunnel_ignores_the_header_one_window_as_before(tmp_path, clock, fast):
    """The header is trusted only on the front: on the tunnel it changes nothing."""
    ctx = _ctx(tmp_path, clock)
    c = Client(ctx)
    for i in range(5):
        c.call("GET", "/login")
        c.call("POST", "/login", {"csrf": c.cookies["ahf_login"], "password": "nope"},
               {_client.ENVIRON_KEY: f"192.0.2.{100 + i}"})  # fmt: skip
    c.call("GET", "/login")
    r = c.call("POST", "/login", {"csrf": c.cookies["ahf_login"], "password": PW},
               {_client.ENVIRON_KEY: ADMIN})  # fmt: skip
    assert r["status"] == 429
    assert ctx.sessions.locked("tunnel")
    assert _login(AddrClient(ctx, ADMIN), PW)["status"] == 303  # the front is separate


def test_a_non_true_marker_never_reads_the_header(tmp_path, clock, fast):
    env = {FRONT_KEY: "1", "HTTP_HOST": "127.0.0.1", _client.ENVIRON_KEY: ADMIN}
    assert _client.client_of(env) is None
    assert _client.client_of({FRONT_KEY: True, _client.ENVIRON_KEY: ADMIN}) == _client.parse(ADMIN)


def test_r1_schedule_from_the_same_ipv6_64_never_locks_the_admin_out(tmp_path, clock, fast):
    """P27-1 (review): attacker and admin on one SLAAC /64. Per-/64 buckets refused the admin
    1028 of 1029 times; per full address it is never refused."""
    ctx = _ctx(tmp_path, clock)
    attacker, admin = AddrClient(ctx, ATTACKER6), AddrClient(ctx, ADMIN6)
    seen = _attack_for_two_hours(
        clock, lambda: _login(attacker, "wrong-password-guess"), lambda: _login(admin, PW)["status"]
    )
    assert len(seen) == 1029 and set(seen) == {303}
    assert ctx.sessions.locked("front", _client.parse(ATTACKER6))


def test_r1_schedule_from_the_same_ipv6_64_never_keeps_the_owner_from_claiming(
    tmp_path, clock, fast
):
    ctx = _ctx(tmp_path, clock, password=False, code=CODE)
    attacker, owner = AddrClient(ctx, ATTACKER6), AddrClient(ctx, ADMIN6)

    def probe():
        r = _claim(owner, CODE, pw2=PW + "-other")
        return r["status"] if "differ" in r["body"] else -r["status"]

    seen = _attack_for_two_hours(clock, lambda: _claim(attacker, "ZZZZ-ZZZZ"), probe)
    assert len(seen) == 1029 and set(seen) == {200}
    r = _claim(owner, CODE)
    assert r["status"] == 303 and dict(r["headers"])["Location"] == "/setup"


@pytest.mark.parametrize(
    "value",
    [None, "", "x", "2001:db8::1%eth0", "2001:db8::1%1", "192.0.2.1, 192.0.2.2", " 192.0.2.1", "192.0.2.1 ", "192.0.2.256",
     "2001:db8::1/64", "999.1.1.1", "192.0.2.1\n", "a" * 300],
)  # fmt: skip
def test_missing_or_garbled_header_is_the_shared_unknown_bucket(value):
    env = {FRONT_KEY: True} if value is None else {FRONT_KEY: True, _client.ENVIRON_KEY: value}
    assert _client.client_of(env) == _client.UNKNOWN


def test_unknown_bucket_locks_only_itself(tmp_path, clock, fast):
    """Fail closed for the unknown bucket only: it never locks a client with a good header."""
    ctx = _ctx(tmp_path, clock)
    nohdr, garbled = AddrClient(ctx, None), AddrClient(ctx, "not-an-address")
    for _ in range(4):
        assert _login(nohdr, "nope-nope-nope")["status"] == 200
    assert _login(garbled, "nope-nope-nope")["status"] == 429  # the same bucket
    assert _login(nohdr, PW)["status"] == 429
    assert _login(AddrClient(ctx, ADMIN), PW)["status"] == 303


def test_ipv4_and_ipv6_per_full_address(clock):
    s = auth.Sessions(clock)
    p = _client.parse
    for _ in range(5):
        s.login(False, "front", client=p("2001:db8:1:2::1"))
        s.login(False, "front", client=p(ATTACKER))
    assert s.locked("front", p("2001:db8:1:2:0:0:0:1"))  # the same address, written longer
    assert not s.locked("front", p("2001:db8:1:2::ffff"))  # same /64, another host
    assert not s.locked("front", p("2001:db8:1:2:aaaa:bbbb:cccc:dddd"))
    assert not s.locked("front", p("2001:db8:1:3::1"))
    assert s.locked("front", p(ATTACKER))
    assert s.locked("front", p("::ffff:192.0.2.66"))  # IPv4-mapped is the IPv4 address
    assert not s.locked("front", p("192.0.2.67"))
    assert not s.locked("front", _client.UNKNOWN)


def test_no_address_is_stored_or_logged(clock, capsys):
    """0067 r3 / r8 as amended: the address is kept only as a keyed digest, never logged."""
    s = auth.Sessions(clock)
    for addr in (ATTACKER, "2001:db8:1:2::1"):
        for _ in range(5):
            s.login(False, "front", client=_client.parse(addr))
        s.login(False, "claim", client=_client.parse(addr))
    dump = repr(vars(s)) + repr([vars(b) for ch in s._buckets.values() for b in ch.values()])
    dump += repr([list(ch) for ch in s._buckets.values()])
    for needle in ("192.0.2", "2001:db8", "c0000242", "20010db8"):  # text and hex forms
        assert needle not in dump.lower(), needle
    err = capsys.readouterr().err
    assert "192.0.2" not in err and "2001:db8" not in err
    assert "board: login failed on the front (5 in window)" in err


# ---- the bound on per-client state ------------------------------------------------------------


def test_churning_addresses_never_evicts_a_lock(clock, monkeypatch):
    """A locked bucket is never evicted, however many other addresses fail."""
    monkeypatch.setattr(auth, "MAX_CLIENTS", 8)
    s = auth.Sessions(clock)
    a = _client.parse(ATTACKER)
    for _ in range(5):
        s.login(False, "front", client=a)
    for i in range(200):  # IPv6 addresses: every one is a new client
        s.login(False, "front", client=_client.parse(f"2001:db8:{i:x}::1"))
    assert s.locked("front", a)
    assert len(s._buckets["front"]) <= 8 + 2  # the cap plus the unknown and overflow buckets


def test_full_table_evicts_the_oldest_unlocked_bucket(clock, monkeypatch):
    monkeypatch.setattr(auth, "MAX_CLIENTS", 3)
    s = auth.Sessions(clock)
    p = _client.parse
    for _ in range(5):
        s.login(False, "front", client=p(ATTACKER))
    for addr in ("192.0.2.1", "192.0.2.2"):
        clock.adv(seconds=1)
        for _ in range(4):
            s.login(False, "front", client=p(addr))
    clock.adv(seconds=1)
    s.login(False, "front", client=p("192.0.2.3"))  # full: the oldest unlocked (.1) goes
    assert s.failures("front", p("192.0.2.1")) == 0
    assert s.failures("front", p("192.0.2.2")) == 4
    assert s.failures("front", p("192.0.2.3")) == 1
    assert s.locked("front", p(ATTACKER))


def test_all_locked_table_overflow_never_refuses_a_client_without_failures(clock, monkeypatch):
    """With every tracked bucket locked, a new failing address goes to a shared overflow window
    that counts but never locks (r2: no lock refuses a client with no failures of its own; the
    scrypt slots and nginx's limit_req bound overflow guessing)."""
    monkeypatch.setattr(auth, "MAX_CLIENTS", 4)
    s = auth.Sessions(clock)
    p = _client.parse
    locked = [p(f"192.0.2.{i}") for i in range(1, 5)]
    for c in locked:
        for _ in range(5):
            s.login(False, "front", client=c)
    for i in range(50):
        s.login(False, "front", client=p(f"192.0.2.{200 + i}"))
    assert all(s.locked("front", c) for c in locked)
    assert not s.locked("front", p(ADMIN))
    assert s.login(True, "front", client=p(ADMIN)) is not None


def test_stale_buckets_are_pruned_before_anything_is_evicted(clock, monkeypatch):
    monkeypatch.setattr(auth, "MAX_CLIENTS", 2)
    s = auth.Sessions(clock)
    p = _client.parse
    s.login(False, "front", client=p("192.0.2.1"))
    s.login(False, "front", client=p("192.0.2.2"))
    clock.adv(minutes=16)  # both windows are now empty
    s.login(False, "front", client=p("192.0.2.3"))
    s.login(False, "front", client=p("192.0.2.4"))
    assert s.failures("front", p("192.0.2.3")) == s.failures("front", p("192.0.2.4")) == 1
    assert len(s._buckets["front"]) == 2


def test_tunnel_is_one_window_whatever_the_client(clock):
    s = auth.Sessions(clock)
    for i in range(5):
        s.login(False, "tunnel", client=_client.parse(f"192.0.2.{i}"))
    assert s.locked("tunnel") and s.locked("tunnel", _client.parse(ADMIN))


# ---- the pre-login token ----------------------------------------------------------------------


def test_many_mints_never_invalidate_an_earlier_token(clock):
    """launch review r1 MINOR: 1000 GET /login evicted the admin's token. Now it is stateless."""
    s = auth.Sessions(clock)
    first = s.login_token()
    for _ in range(5000):
        s.login_token()
    assert s.check_login_token(first)
    assert not s.check_login_token(first)  # still one use


def test_token_expires(clock):
    s = auth.Sessions(clock)
    t = s.login_token()
    u = s.login_token()
    clock.adv(seconds=auth.LOGIN_TOKEN_TTL.total_seconds() - 1)
    assert s.check_login_token(t)
    clock.adv(seconds=2)
    assert not s.check_login_token(u)


def test_token_is_bound_to_this_process_and_cannot_be_forged(clock):
    s, other = auth.Sessions(clock), auth.Sessions(clock)
    t = s.login_token()
    assert not other.check_login_token(t)  # another key (a restart)
    nonce, exp, mac = t.split(".")
    later = str(int(exp) + 3600)
    for forged in (f"{nonce}.0{exp}.{mac}", f"{nonce}.00{exp}.{mac}", f"{nonce}.{later}.{mac}", f"{nonce}x.{exp}.{mac}", f"{nonce}.{exp}.{mac[:-2]}AA",
                   f"{nonce}.{exp}", "", "a.b.c", f"{nonce}.-1.{mac}", t + "."):  # fmt: skip
        assert not s.check_login_token(forged), forged
    assert s.check_login_token(t)


def test_spent_set_overflow_never_affects_an_unspent_token(clock, monkeypatch):
    """One use is kept with a bounded set of SPENT tokens. Only a checked POST can add to it, and
    evicting an entry re-enables only that token, for the browser holding its cookie."""
    monkeypatch.setattr(auth, "MAX_SPENT_TOKENS", 16)
    s = auth.Sessions(clock)
    admin = s.login_token()
    for _ in range(100):
        assert s.check_login_token(s.login_token())
    assert len(s._spent) <= 16
    assert s.check_login_token(admin)


def test_token_without_its_cookie_is_refused(tmp_path, clock, fast):
    ctx = _ctx(tmp_path, clock)
    c, other = AddrClient(ctx, ADMIN), AddrClient(ctx, ATTACKER)
    c.call("GET", "/login")
    other.call("GET", "/login")
    token = c.cookies["ahf_login"]
    form = {"csrf": token, "password": PW}
    assert c.call("POST", "/login", form, cookies={})["status"] == 403
    assert (
        c.call("POST", "/login", form, cookies={"ahf_login": other.cookies["ahf_login"]})["status"]
        == 403
    )
    assert c.call("POST", "/login", form)["status"] == 303


def test_login_cookie_flags_unchanged(tmp_path, clock):
    ctx = _ctx(tmp_path, clock)
    r = AddrClient(ctx, ADMIN).call("GET", "/login")
    (cookie,) = [v for k, v in r["headers"] if k == "Set-Cookie" and v.startswith("ahf_login=")]
    assert cookie.endswith(f"; {board_app.COOKIE_FLAGS}")
    assert all(f in cookie for f in ("HttpOnly", "Secure", "SameSite=Strict", "Path=/"))


def test_expired_token_rerenders_the_login_form_with_a_fresh_token(tmp_path, clock, fast):
    """P27-1 minor 4: an expired token of this process, with its own cookie, is not a dead-end
    403: the form comes back with a new token and a plain message, and that token works."""
    ctx = _ctx(tmp_path, clock)
    c = AddrClient(ctx, ADMIN)
    c.call("GET", "/login")
    old = c.cookies["ahf_login"]
    clock.adv(seconds=auth.LOGIN_TOKEN_TTL.total_seconds() + 1)
    r = c.call("POST", "/login", {"csrf": old, "password": PW})
    assert r["status"] == 200 and auth.EXPIRED_TEXT in r["body"] and "<form" in r["body"]
    new = c.cookies["ahf_login"]
    assert new != old and new in r["body"]
    assert c.call("POST", "/login", {"csrf": new, "password": PW})["status"] == 303


def test_expired_token_rerenders_the_claim_form(tmp_path, clock, fast):
    ctx = _ctx(tmp_path, clock, password=False, code=CODE)
    c = AddrClient(ctx, ADMIN)
    c.call("GET", "/")
    old = c.cookies["ahf_login"]
    clock.adv(seconds=auth.LOGIN_TOKEN_TTL.total_seconds() + 1)
    form = {"code": CODE, "password": PW, "password2": PW, "token": old}
    r = c.call("POST", "/claim", form)
    assert r["status"] == 200 and auth.EXPIRED_TEXT in r["body"] and 'action="/claim"' in r["body"]
    assert c.cookies["ahf_login"] != old
    assert claim.read_claim(ctx.secrets_dir) is not None  # nothing claimed, nothing counted
    assert ctx.sessions.failures("claim", _client.parse(ADMIN)) == 0
    assert _claim(c, CODE)["status"] == 303


@pytest.mark.parametrize("which", ["login", "claim"])
def test_forged_or_foreign_token_stays_403(tmp_path, clock, fast, which):
    ctx = _ctx(tmp_path, clock, password=which == "login", code=None if which == "login" else CODE)
    c, other = AddrClient(ctx, ADMIN), auth.Sessions(clock)
    foreign = other.login_token()  # well formed, another key: never "expired", always 403
    clock.adv(seconds=auth.LOGIN_TOKEN_TTL.total_seconds() + 1)
    if which == "login":
        r = c.call(
            "POST", "/login", {"csrf": foreign, "password": PW}, cookies={"ahf_login": foreign}
        )
    else:
        form = {"code": CODE, "password": PW, "password2": PW, "token": foreign}
        r = c.call("POST", "/claim", form, cookies={"ahf_login": foreign})
    assert r["status"] == 403


def test_mismatched_claim_passwords_do_not_spend_the_token(tmp_path, clock, fast):
    """P27-1 minor 3: the token is spent only by a POST that goes on to the scrypt check, so the
    spent set grows only with checked POSTs (0067 r5 as amended)."""
    ctx = _ctx(tmp_path, clock, password=False, code=CODE)
    c = AddrClient(ctx, ADMIN)
    c.call("GET", "/")
    token = c.cookies["ahf_login"]
    for _ in range(3):
        form = {"code": CODE, "password": PW, "password2": PW + "x", "token": token}
        r = c.call("POST", "/claim", form, cookies={"ahf_login": token})
        assert r["status"] == 200 and "differ" in r["body"]
        form = {"code": CODE, "password": "short", "password2": "short", "token": token}
        assert c.call("POST", "/claim", form, cookies={"ahf_login": token})["status"] == 200
    assert len(ctx.sessions._spent) == 0
    form = {"code": CODE, "password": PW, "password2": PW, "token": token}
    assert c.call("POST", "/claim", form, cookies={"ahf_login": token})["status"] == 303
