# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The board end to end over a real loopback socket (decisions 0067, 0068; no network beyond
127.0.0.1): login, every page, logout, no secret or address anywhere, and no write to the state
DB. Only `http.client` talks to the server, which runs in a thread of this process."""

from __future__ import annotations

import hashlib
import http.client
import io
import sqlite3
import sys
import threading
from urllib.parse import urlencode

import pytest

from autohotfix import _commands, cli
from autohotfix.board import app as board_app
from autohotfix.board import auth, serve
from autohotfix.board.app import LOGIN_COOKIE, SESSION_COOKIE
from autohotfix.views.explain import SUMMARY
from tests.engine.test_run import APP, Env, _doc, _host
from tests.test_cli_explain import _row, _summary

PW = "correct-horse-battery-example"
CHANGE = {"tag": "t1", "outcome": "rolled_back", "all_checks_ran": True, "tree": "/srv/app"}
ADDR1, ADDR2 = "192.0.2.10", "192.0.2.11"
CHANNEL = {"name": "n1", "kind": "ntfy", "url": "https://push.example.test/sentinel-path-q7",
           "topic": "sentinel-topic-q7", "auth": True}  # fmt: skip
CHANNEL_SECRET = "sentinel-channel-secret-q7"


class Browser:
    """One cookie jar over `http.client`; the Secure flag is the browser's business, not ours."""

    def __init__(self, port: int):
        self.port, self.jar = port, {}
        self.seen: list[tuple[int, dict, str]] = []  # every response: status, headers, body

    def go(self, method, path, form=None, cookies=None, extra=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        jar = self.jar if cookies is None else cookies
        hdrs = {"Cookie": "; ".join(f"{k}={v}" for k, v in jar.items())} if jar else {}
        body = urlencode(form).encode() if form is not None else None
        if method == "POST":  # a real browser always sends Origin on a POST
            hdrs["Origin"] = f"http://127.0.0.1:{self.port}"
        hdrs.update(extra or {})
        if body is not None:
            hdrs["Content-Type"] = "application/x-www-form-urlencoded"
        c.request(method, path, body=body, headers=hdrs)
        r = c.getresponse()
        raw = r.read().decode("utf-8")
        headers = r.getheaders()
        c.close()
        for k, v in headers:
            if k.lower() == "set-cookie":
                name, _, rest = v.partition("=")
                val = rest.split(";")[0]
                self.jar[name] = val
                if not val:
                    self.jar.pop(name)
        self.seen.append((r.status, headers, raw))
        return r.status, dict(headers), raw

    def login(self, pw: str = PW):
        self.go("GET", "/login")
        return self.go("POST", "/login", {"csrf": self.jar[LOGIN_COOKIE], "password": pw})


def _env(tmp_path):
    doc = _doc([_host("web1", ADDR1, [APP]), _host("web2", ADDR2, [APP])])
    doc["global"]["notify"] = [CHANNEL]
    d = tmp_path / "e"
    d.mkdir()
    env = Env(d, doc)
    env.append("change_pip", "web1", CHANGE)  # an open needs-human row
    _summary(env, [_row("web1", "examplelib", "wait", "why-wait", "2026-11-29T09:00:00+00:00")])
    _summary(env, [], outcome="did_not_run", reason="no ssh to web1")
    sdir = tmp_path / "secrets"
    sdir.mkdir(mode=0o700)
    (sdir / "notify-n1.secret").write_text(CHANNEL_SECRET)
    (sdir / "notify-n1.secret").chmod(0o600)
    return env, sdir


@pytest.fixture
def board(tmp_path, monkeypatch):
    env, sdir = _env(tmp_path)
    monkeypatch.setattr(sys, "stdin", io.StringIO(PW + "\n"))
    argv = ["board", "passwd", "--secrets-dir", str(sdir), "--stdin"]
    assert cli.main(argv) == 0
    clock = lambda: board_app.datetime.now(board_app.datetime.now().astimezone().tzinfo)
    ctx = board_app.BoardCtx(env.cfg, env.state, sdir, clock, auth.Sessions(clock))
    before = set(threading.enumerate())
    server = serve.make_server("127.0.0.1", 0, board_app.make_app(ctx))
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    env.sdir, env.port, env.tmp_path = sdir, server.server_port, tmp_path
    try:
        yield env
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)
        assert not thread.is_alive()
        for t in set(threading.enumerate()) - before:
            t.join(5)
            assert not t.is_alive()


def _runs(env):
    s = env.store()
    try:
        return [r.id for r in s.ledger() if r.kind == SUMMARY]
    finally:
        s.close()


def test_board_end_to_end(board):
    """decisions 0067 r2 r4 r6, 0068 r2: / redirects to /login; a login opens Home with the
    needs-human row and its ack command; each page answers 200 with the headers; logout
    kills the old cookie."""
    b = Browser(board.port)
    status, h, _ = b.go("GET", "/")
    assert status == 303 and h["Location"] == "/login"
    assert b.login()[0] == 303 and SESSION_COOKIE in b.jar
    status, _, home = b.go("GET", "/")
    cmd = _commands.needs_human_ack("web1", "t1")
    assert status == 200 and cmd in home.replace("&lt;", "<").replace("&gt;", ">")
    newest = max(_runs(board))
    for path in ("/hosts", "/hosts/web1", "/runs", f"/runs/{newest}", "/about"):
        status, h, body = b.go("GET", path)
        assert status == 200, path
        assert h["Content-Security-Policy"].startswith("default-src 'none'")
        assert h["X-Content-Type-Options"] == "nosniff" and h["Cache-Control"] == "no-store"
        assert h["Referrer-Policy"] == "no-referrer"
        assert "Content-Type" in h and "<html" in body
    old = dict(b.jar)
    status, _, page = b.go("GET", "/about")
    csrf = page.split('name="csrf" value="')[1].split('"')[0]
    assert b.go("POST", "/logout", {"csrf": csrf})[0] == 303
    status, h, _ = b.go("GET", "/", cookies=old)
    assert status == 303 and h["Location"] == "/login"


def test_non_loopback_host_header_421(board):
    """decision 0067 r7: a request whose Host is not loopback is refused with 421."""
    c = http.client.HTTPConnection("127.0.0.1", board.port, timeout=10)
    c.request("GET", "/login", headers={"Host": "board.example.test"})
    assert c.getresponse().status == 421
    c.close()


def _sentinels(env) -> list[str]:
    return [PW, CHANNEL["topic"], "sentinel-path-q7", CHANNEL_SECRET, ADDR1, ADDR2, "192.0.2",
            str(env.cfg), str(env.state), str(env.sdir), str(env.tmp_path)]  # fmt: skip


def test_no_secret_or_address_in_any_page(board, capsys):
    """decisions 0067 r8, 0068 r5 r7 (Review Focus 3): the password, a channel topic, path and
    secret file content, a host address and the three directories appear in no page body, no
    response header and not in the server's log: for every page, a 404, the login page and a
    503 cannot-tell page."""
    b = Browser(board.port)
    b.go("GET", "/login")
    b.login("wrong-password-example")  # the failure path logs a line too
    b.login()
    newest = max(_runs(board))
    for p in ("/", "/hosts", "/hosts/web1", "/hosts/web2", "/runs", f"/runs/{newest}", "/about",
              "/static/board.css", "/login", "/nope", "/hosts/nope", "/runs/99999"):  # fmt: skip
        b.go("GET", p)
    n_ok = len(b.seen)
    assert {s for s, _, _ in b.seen} >= {200, 303, 404}
    moved = board.state.with_name("moved.db")
    board.state.rename(moved)  # the state DB is gone: pages say "cannot tell" (503)
    try:
        for p in ("/", "/runs", "/hosts"):
            assert b.go("GET", p)[0] == 503
    finally:
        moved.rename(board.state)
    assert len(b.seen) > n_ok
    log = capsys.readouterr().err
    assert "board: login failed" in log and "board: GET /hosts/web1 200" in log
    blobs = [log] + [body + "\n".join(f"{k}: {v}" for k, v in h) for _, h, body in b.seen]
    for secret in _sentinels(board):
        for blob in blobs:
            assert secret not in blob, secret


def _db_files(env):
    out = {}
    for p in (env.state, *(env.state.with_name(env.state.name + x) for x in ("-wal", "-shm"))):
        if p.exists():
            st = p.stat()
            out[p.name] = (hashlib.sha256(p.read_bytes()).hexdigest(), st.st_size, st.st_mtime_ns)
        else:
            out[p.name] = None
    return out


def _all_pages(b, env, newest):
    statuses = {}
    for p in ("/", "/hosts", "/hosts/web1", "/hosts/web2", "/runs", f"/runs/{newest}", "/about",
              "/nope"):  # fmt: skip
        statuses[p] = b.go("GET", p)[0]
    return statuses


def _same_state(env, a, b):
    """The DB file: bytes, size and mtime equal. -wal / -shm are SQLite's reader files (a
    read-only connection rewrites -shm lock bytes and touches both on every open): their
    bytes and size must be equal, and the -wal must stay empty; their mtime is not compared."""
    n = env.state.name
    assert a[n] == b[n]
    for x in ("-wal", "-shm"):
        assert (a[n + x] and a[n + x][:2]) == (b[n + x] and b[n + x][:2])
    assert not b[n + "-wal"] or b[n + "-wal"][1] == 0


def _warm(b, env, before):
    """The first read of a WAL database makes SQLite's reader files: a 0-byte -wal and a
    -shm (it cannot delete them, a read-only connection cannot write). They hold no data, so
    the first GET must leave the DB file itself identical and any -wal empty; every GET after
    that must leave all three files identical."""
    assert b.go("GET", "/")[0] in (200, 503)
    first = _db_files(env)
    name = env.state.name
    assert first[name] == before[name]
    assert first[name + "-wal"] is None or first[name + "-wal"][1] == 0
    return first


def test_every_page_leaves_db_unchanged(board):
    """decision 0068 r1 (Review Focus 5): the state DB file has the same bytes, size and mtime
    after GETting every page, and -wal / -shm are identical after the first read; also for a
    DB one migration behind (every page answers 503, with no write)."""
    b = Browser(board.port)
    assert b.login()[0] == 303
    newest = max(_runs(board))
    before = _db_files(board)
    assert before[board.state.name] is not None
    warm = _warm(b, board, before)
    statuses = _all_pages(b, board, newest)
    assert statuses["/"] == 200 and statuses["/about"] == 200 and statuses["/nope"] == 404
    _same_state(board, _db_files(board), warm)
    conn = sqlite3.connect(board.state)
    conn.execute("DELETE FROM schema_migrations WHERE version = (SELECT max(version) FROM "
                 "schema_migrations)")  # fmt: skip
    conn.commit()
    conn.close()
    behind = _db_files(board)
    assert behind[board.state.name] != before[board.state.name]
    warm = _warm(b, board, behind)
    statuses = _all_pages(b, board, newest)
    assert statuses["/"] == 503 and statuses["/hosts"] == 503
    _same_state(board, _db_files(board), warm)


def _raw(port: int, payload: bytes) -> bytes:
    import socket

    sock = socket.create_connection(("127.0.0.1", port), timeout=10)
    sock.sendall(payload)
    data = b""
    while chunk := sock.recv(4096):
        data += chunk
    sock.close()
    return data


def test_login_through_a_proxy_shaped_request(board):
    """decision 0067 r5 r7: behind nginx (Host and Origin both rewritten to http://127.0.0.1,
    as the README's map does) a login and a logout work; a foreign Origin is still a 403."""
    proxy = {"Host": "127.0.0.1", "Origin": "http://127.0.0.1"}
    b = Browser(board.port)
    b.go("GET", "/login", extra={"Host": "127.0.0.1"})
    form = {"csrf": b.jar[LOGIN_COOKIE], "password": PW}
    foreign = {"Origin": "https://board.example.test"}
    assert b.go("POST", "/login", form, extra=foreign)[0] == 403
    assert b.go("POST", "/login", form, extra=proxy)[0] == 303
    page = b.go("GET", "/about", extra={"Host": "127.0.0.1"})[2]
    csrf = page.split('name="csrf" value="')[1].split('"')[0]
    assert b.go("POST", "/logout", {"csrf": csrf}, extra=foreign)[0] == 403
    assert b.go("POST", "/logout", {"csrf": csrf}, extra=proxy)[0] == 303


def test_slow_login_bodies_do_not_hold_the_hash_slots(board):
    """decision 0067 r3: two clients that stall mid-body hold no hash slot, so a real login
    still gets 303 (not 429)."""
    import socket

    held = []
    for _ in range(3):
        sock = socket.create_connection(("127.0.0.1", board.port), timeout=10)
        sock.sendall(b"POST /login HTTP/1.0\r\nHost: 127.0.0.1\r\nContent-Length: 4000\r\n\r\nx")
        held.append(sock)
    try:
        assert Browser(board.port).login()[0] == 303
    finally:
        for sock in held:
            sock.close()


def test_parser_errors_carry_headers_and_echo_nothing(board):
    """decision 0067 r6: a request wsgiref refuses itself gets the board headers and a fixed
    body, never the client's text; the Server header names no version."""
    for payload in (b"GARBAGE-LINE\r\n\r\n", b"GET / HTTP/9.9-extra-sentinel\r\n\r\n"):
        data = _raw(board.port, payload).decode("latin-1")
        head = data.partition("\r\n\r\n")[0]
        assert head.startswith(("HTTP/1.0 400", "HTTP/1.0 505")), head
        low = head.lower()
        for want in ("content-security-policy:", "x-content-type-options: nosniff",
                     "referrer-policy: no-referrer", "cache-control: no-store"):  # fmt: skip
            assert want in low
        assert "sentinel" not in data and "GARBAGE" not in data and "CPython" not in data
    long = _raw(board.port, b"GET /" + b"a" * 70000 + b" HTTP/1.0\r\n\r\n").decode("latin-1")
    assert long.startswith("HTTP/1.0 414") and "content-security-policy" in long.lower()
    ok = _raw(board.port, b"GET /login HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n").decode()
    assert "Server: autohotfix\r\n" in ok and "CPython" not in ok and "WSGIServer" not in ok
