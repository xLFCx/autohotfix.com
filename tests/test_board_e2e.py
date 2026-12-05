# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The board end to end over a real loopback socket (decisions 0067, 0068; no network beyond
127.0.0.1): login, every page, logout, no secret or address anywhere, and no write to the state
DB. Only `http.client` talks to the server, which runs in a thread of this process."""

from __future__ import annotations

import hashlib
import http.client
import io
import itertools
import json
import sqlite3
import sys
import threading
from datetime import datetime, timedelta
from html.parser import HTMLParser
from urllib.parse import urlencode

import pytest

from autohotfix import _commands, cli
from autohotfix.board import app as board_app
from autohotfix.board import auth, serve
from autohotfix.board.app import LOGIN_COOKIE, SESSION_COOKIE
from autohotfix.config.write import load_live
from autohotfix.lanes._common import TAG_RE
from autohotfix.state import store as state_store
from autohotfix.state.controls import KILL_CLEAR, KILL_SET, PAUSE
from autohotfix.state.holds import HOLD, RELEASE, open_holds
from autohotfix.state.needs_human import RESUME, open_needs_human
from autohotfix.target.runner import Result, TargetUnreachable
from autohotfix.views.explain import SUMMARY
from tests.engine.test_run import APP, NOW, OLD, Env, _body, _doc, _host
from tests.importer.test_install import USER
from tests.test_cli_discover import FakeSock, connect_adapter
from tests.test_cli_import import HOSTS, SECRET, LocalFake, world  # noqa: F401

PW = "correct-horse-battery-example"
WHO, WHY = "alex-example", "sentinel-reason-q7 board check"
ADDR1, ADDR2 = "192.0.2.10", "192.0.2.11"
CHANNEL = {"name": "n1", "kind": "ntfy", "url": "https://push.example.test/sentinel-path-q7",
           "topic": "sentinel-topic-q7", "auth": True}  # fmt: skip
CHANNEL_SECRET = "sentinel-channel-secret-q7"


class Browser:
    """One cookie jar over `http.client`; the Secure flag is the browser's business, not ours."""

    def __init__(self, port: int):
        self.port, self.jar = port, {}
        self.seen: list[tuple[int, dict, str]] = []  # every response: status, headers, body
        self.asked: list[tuple[str, str]] = []  # every request: method, path (seen's order)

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
        self.asked.append((method, path))
        return r.status, dict(headers), raw

    def login(self, pw: str = PW):
        self.go("GET", "/login")
        return self.go("POST", "/login", {"csrf": self.jar[LOGIN_COOKIE], "password": pw})


def _env(tmp_path):
    """The summary is the engine's own: `run_once` through the engine tests' FakeRunner
    pattern. web1 has one pip change whose checks fail (an open needs-human result); the runner
    for web2 cannot be made (TargetUnreachable), so the engine writes a did_not_run row."""
    doc = _doc([_host("web1", ADDR1, [APP]), _host("web2", ADDR2, [APP])])
    doc["global"]["notify"] = [CHANNEL]
    doc["global"]["breaker"] = {"needs_human": 5, "per_h": 24}
    d = tmp_path / "e"
    d.mkdir()
    env = Env(d, doc)
    env.lane.inv[("web1", APP)] = {"examplelib": "1.0.0"}
    env.fetcher.bodies["examplelib"] = _body({"1.0.0": OLD, "1.1.0": OLD})
    env.outcomes["examplelib"] = ("failed", True)
    real = env._runner

    def runner(host, key, kh):
        if host.id == "web2":
            raise TargetUnreachable("web2", f"ssh: connect to host {ADDR2} port 22: refused")
        return real(host, key, kh)

    env._runner = runner
    rep = env.run()
    assert ("web2", "did_not_run") in {(r.host, r.status) for r in rep.rows}
    assert [c[:3] for c in env.changes] == [("web1", APP, "examplelib")]
    s = env.store()
    try:
        assert len(open_needs_human(s)) == 1 and sum(r.kind == SUMMARY for r in s.ledger()) == 1
    finally:
        s.close()
    sdir = tmp_path / "secrets"
    sdir.mkdir(mode=0o700)
    (sdir / "notify-n1.secret").write_text(CHANNEL_SECRET)
    (sdir / "notify-n1.secret").chmod(0o600)
    return env, sdir


def _inject_clock(monkeypatch, clock: dict) -> None:
    """Every wall-clock source of this flow reads the test's clock (no sleep, no real time):
    the ledger stamps, the CLI's `now` and the board's clock. A reading is the clock plus a
    running microsecond, so stamps stay strictly ordered."""
    tick = itertools.count()

    def wall() -> datetime:
        return clock["now"] + timedelta(microseconds=next(tick))

    monkeypatch.setattr(state_store, "_now", lambda: wall().isoformat(timespec="microseconds"))
    monkeypatch.setattr(cli, "_now", wall)
    clock["wall"] = wall


def _serve(env, sdir, tmp_path, clock, monkeypatch):
    """The board over a real socket on top of `env`; yields the env, joins every thread."""
    monkeypatch.setattr(sys, "stdin", io.StringIO(PW + "\n"))
    argv = ["board", "passwd", "--secrets-dir", str(sdir), "--stdin"]
    assert cli.main(argv) == 0
    ctx = board_app.BoardCtx(env.cfg, env.state, sdir, clock["wall"], auth.Sessions(clock["wall"]))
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


@pytest.fixture
def board(tmp_path, monkeypatch):
    clock = {"now": NOW + timedelta(minutes=5)}
    _inject_clock(monkeypatch, clock)
    env, sdir = _env(tmp_path)
    yield from _serve(env, sdir, tmp_path, clock, monkeypatch)


def _hold_env(tmp_path):
    """Two host holds and a tripped breaker, all written by the engine itself (`run_once`
    through the `Env` fixtures, default breaker of 2 needs-human results): on each of web1 and
    web2 the change raises after its start, so the engine's `record_hold` writes the
    `host_hold` row and the change row is a failed (needs-human) result; the second makes two,
    and a second run records `breaker_tripped` itself (the tests/engine/test_run.py:290 shape)."""
    doc = _doc([_host("web1", ADDR1, [APP]), _host("web2", ADDR2, [APP])])
    d = tmp_path / "h"
    d.mkdir()
    env = Env(d, doc)
    for h in ("web1", "web2"):
        env.lane.inv[(h, APP)] = {"examplelib": "1.0.0"}
    env.fetcher.bodies["examplelib"] = _body({"1.0.0": OLD, "1.1.0": OLD})

    def raising(lane, runner, cfg, host, tree, row, fetcher, now, waivers, tag, **kw):
        kw["on_write_start"]()
        raise RuntimeError("boom")

    rep = env.run(change=raising)
    assert rep.outcome == "failed"
    assert [r.kind for r in env.rows() if r.kind in (HOLD, "change_pip")] == [
        HOLD,
        "change_pip",
    ] * 2
    assert env.run().outcome == "did_not_run"
    assert len(env.rows("breaker_tripped")) == 1
    sdir = tmp_path / "secrets"
    sdir.mkdir(mode=0o700)
    return env, sdir


@pytest.fixture
def hold_board(tmp_path, monkeypatch):
    clock = {"now": NOW + timedelta(minutes=5)}
    _inject_clock(monkeypatch, clock)
    env, sdir = _hold_env(tmp_path)
    yield from _serve(env, sdir, tmp_path, clock, monkeypatch)


def _runs(env):
    s = env.store()
    try:
        return [r.id for r in s.ledger() if r.kind == SUMMARY]
    finally:
        s.close()


def _open_tag_gone(env) -> bool:
    s = env.store()
    try:
        return not open_needs_human(s)
    finally:
        s.close()


def _open_tag(env) -> str:
    s = env.store()
    try:
        (n,) = open_needs_human(s)
        assert n.host == "web1"
        return n.tag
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
    cmd = _commands.needs_human_ack("web1", _open_tag(board))
    assert status == 200 and cmd in home.replace("&lt;", "<").replace("&gt;", ">")
    newest = max(_runs(board))
    for path in ("/hosts", "/hosts/web1", "/runs", f"/runs/{newest}", "/about"):
        status, h, body = b.go("GET", path)
        assert status == 200, path
        assert h["Content-Security-Policy"].startswith("default-src 'none'")
        assert h["X-Content-Type-Options"] == "nosniff" and h["Cache-Control"] == "no-store"
        assert h["Referrer-Policy"] == "same-origin"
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


class _Forms(HTMLParser):
    """Every `<form action="/act/NAME">` of a page: (name, {field: value}) with the select's
    options kept apart. What the page offers is what the test posts, never a hand-built field."""

    def __init__(self):
        super().__init__()
        self.forms: list[tuple[str, dict[str, str], list[str]]] = []
        self._cur = None
        self.buttons: list[tuple[str, str, str]] = []  # (form name, formaction, label)
        self._btn = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form" and a.get("action", "").startswith("/act/"):
            assert a.get("method") == "post"
            self._cur = (a["action"][len("/act/") :], {}, [])
        elif self._cur is not None and tag == "input" and "name" in a:
            self._cur[1][a["name"]] = a.get("value", "")
        elif self._cur is not None and tag == "option":
            self._cur[2].append(a["value"])
        elif self._cur is not None and tag == "button" and "disabled" not in a:
            self._btn = [self._cur[0], a.get("formaction", ""), ""]

    def handle_data(self, data):
        if self._btn is not None:
            self._btn[2] += data

    def handle_endtag(self, tag):
        if tag == "button" and self._btn is not None:
            self.buttons.append((self._btn[0], self._btn[1], self._btn[2].strip()))
            self._btn = None
        if tag == "form" and self._cur is not None:
            self.forms.append(self._cur)
            self._cur = None


def _forms(page: str, name: str, **want) -> list[tuple[dict[str, str], list[str]]]:
    p = _Forms()
    p.feed(page)
    return [(f, o) for n, f, o in p.forms if n == name and want.items() <= f.items()]


def _formaction(page: str, name: str, label: str) -> str:
    """The `formaction` of the enabled submit button called `label` in the `name` form."""
    p = _Forms()
    p.feed(page)
    (action,) = [fa for n, fa, text in p.buttons if n == name and text == label]
    return action


def _act(b, page, name, who=WHO, why=WHY, **pick):
    """Fill in and POST the one form of `page` called `name` that carries `pick` as hidden
    fields; `for` is a select, set from its own options."""
    ((fields, opts),) = _forms(page, name, **{k: v for k, v in pick.items() if k != "for"})
    form = dict(fields) | {"by": who, "reason": why}
    if "for" in pick:
        assert pick["for"] in opts
        form["for"] = pick["for"]
    status, h, _ = b.go("POST", f"/act/{name}", form)
    assert status == 303
    return h["Location"], form


def _ids(env) -> list[int]:
    s = env.store()
    try:
        return [r.id for r in s.ledger()]
    finally:
        s.close()


def _new_rows(env, after: int):
    s = env.store()
    try:
        return [r for r in s.ledger() if r.id > after]
    finally:
        s.close()


def test_board_end_to_end_with_actions(board, capsys):
    """decisions 0069 r1-r6, 0068 r2: an engine-written run (a needs-human result on web1, a
    did_not_run host web2) is acted on through the forms the pages render: pause web1 for 4 h
    (the CLI sees it, the row says via board), ack the needs-human result, set and clear the
    kill switch, then log out: the old cookie reaches /login and writes nothing."""
    b = Browser(board.port)
    assert b.login()[0] == 303
    home = b.go("GET", "/")[2]
    tag = _open_tag(board)
    assert TAG_RE.fullmatch(tag) and _forms(home, "needs_human_ack", host="web1", tag=tag)
    assert "<h2>Did not run</h2>" in home and "web2" in home.split("<h2>Did not run</h2>")[1]
    start = max(_ids(board))
    # pause web1 for 4 h from its host page (0079 r6: /hosts has no forms); the CLI shows it
    assert not _forms(b.go("GET", "/hosts")[2], "pause_set")
    hosts = b.go("GET", "/hosts/web1")[2]
    assert not _forms(hosts, "pause_release", host="web1")
    where, _ = _act(b, hosts, "pause_set", host="web1", **{"for": "4h"})
    assert where == "/hosts/web1"
    after = b.go("GET", where)[2]
    assert "done: paused web1 until" in after and _forms(after, "pause_release", host="web1")
    (row,) = _new_rows(board, start)
    assert (row.kind, row.host_id) == (PAUSE, "web1") and row.payload["via"] == "board"
    assert (row.payload["by"], row.payload["reason"]) == (WHO, WHY)
    until = (NOW + timedelta(minutes=5, hours=4)).isoformat()[:16]
    assert until in after
    argv = ["pause", "list", "--state", str(board.state), "--config-dir", str(board.cfg)]
    capsys.readouterr()
    assert cli.main(argv + ["--host", "web1"]) == 0
    (listed,) = json.loads(capsys.readouterr().out)
    assert (listed["host"], listed["source"], listed["by"]) == ("web1", "ledger", WHO)
    assert listed["until"].startswith(until)
    # ack the needs-human result: the form and the open row are gone from Home
    home = b.go("GET", "/")[2]
    assert "Open needs-human results" in home
    where, _ = _act(b, home, "needs_human_ack", host="web1", tag=tag)
    assert where == "/" and f"done: acked {tag} on web1" in b.go("GET", where)[2]
    home = b.go("GET", "/")[2]
    assert "Open needs-human results" not in home and not _forms(home, "needs_human_ack")
    assert _open_tag_gone(board)
    # the kill switch: set, then clear; Home shows each state
    _act(b, home, "kill_set")
    home = b.go("GET", "/")[2]
    assert "done: kill switch set" in home and _forms(home, "kill_clear")
    _act(b, home, "kill_clear")
    home = b.go("GET", "/")[2]
    assert "done: kill switch cleared" in home and not _forms(home, "kill_clear")
    rows = _new_rows(board, start)
    assert [r.kind for r in rows if r.kind in (KILL_SET, KILL_CLEAR)] == [KILL_SET, KILL_CLEAR]
    assert all(r.payload.get("via") == "board" for r in rows)
    # a reload of a result page does not repeat the action
    n = len(_ids(board))
    again = b.go("GET", "/")[2]
    b.go("GET", "/hosts")
    assert len(_ids(board)) == n
    assert "done: kill switch cleared" not in again and "done:" not in again  # shown once
    # log out; the old cookie cannot act any more
    old = dict(b.jar)
    page = b.go("GET", "/about")[2]
    out = {"csrf": page.split('name="csrf" value="')[1].split('"')[0]}
    assert b.go("POST", "/logout", out)[0] == 303
    stale = dict(_forms(hosts, "pause_set", host="web1")[0][0])
    stale |= {"by": WHO, "reason": WHY, "for": "1h"}
    status, h, _ = b.go("POST", "/act/pause_set", stale, cookies=old)
    assert status == 303 and h["Location"] == "/login"
    assert len(_ids(board)) == n


def test_board_end_to_end_hold_and_breaker(hold_board):
    """decisions 0069 r1-r6, 0026, 0025: the engine wrote two host holds (changes that raised
    after their start) and tripped the breaker (two needs-human results); Home offers both
    release forms, each POST is a 303 and a `done:` message and exactly one row with
    `via: board`, and afterwards Home offers neither. Every clock is injected."""
    env = hold_board
    b = Browser(env.port)
    assert b.login()[0] == 303
    home = b.go("GET", "/")[2]
    assert _forms(home, "hold_release", host="web1") and _forms(home, "breaker_resume")
    for host in ("web1", "web2"):
        start = max(_ids(env))
        assert _forms(home, "hold_release", host=host)
        where, _ = _act(b, home, "hold_release", host=host)
        assert where == "/"
        home = b.go("GET", where)[2]
        assert f"done: released the hold of {host}" in home
        assert not _forms(home, "hold_release", host=host) and _forms(home, "breaker_resume")
        (row,) = _new_rows(env, start)
        assert (row.kind, row.host_id) == (RELEASE, host) and row.payload["via"] == "board"
        assert (row.payload["by"], row.payload["reason"]) == (WHO, WHY)
    mid = max(_ids(env))
    where, _ = _act(b, home, "breaker_resume")
    home = b.go("GET", where)[2]
    assert "done: breaker resumed" in home
    (row,) = _new_rows(env, mid)
    assert row.kind == RESUME and row.payload["via"] == "board"
    assert (row.payload["by"], row.payload["reason"]) == (WHO, WHY)
    home = b.go("GET", "/")[2]
    assert not _forms(home, "hold_release") and not _forms(home, "breaker_resume")
    s = env.store()
    try:
        assert not open_holds(s)
    finally:
        s.close()


def _sentinels(env) -> list[str]:
    return [PW, CHANNEL["topic"], "sentinel-path-q7", CHANNEL_SECRET, ADDR1, ADDR2, "192.0.2",
            str(env.cfg), str(env.state), str(env.sdir), str(env.tmp_path)]  # fmt: skip


def test_no_secret_or_address_in_any_page(board, capsys):
    """decisions 0067 r8, 0068 r5 r7, 0069 r6 (Review Focus 3): the password, a channel topic,
    path and secret file content, a host address and the three directories appear in no page
    body, no response header, no action message and not in the server's log: for every page, a
    404, the login page and a 503 cannot-tell page, before and after five kinds of action
    typed with a sentinel who and why. Those two appear only where the board shows them on
    purpose (a Held row, 0068 r2); never in the log, never on a page that has no Held table."""
    b = Browser(board.port)
    b.go("GET", "/login")
    b.login("wrong-password-example")  # the failure path logs a line too
    b.login()
    newest = max(_runs(board))
    tag = _open_tag(board)
    hosts = b.go("GET", "/hosts/web1")[2]
    _act(b, hosts, "pause_set", host="web1", **{"for": "24h"})
    _act(b, b.go("GET", "/")[2], "needs_human_ack", host="web1", tag=tag)
    _act(b, b.go("GET", "/")[2], "kill_set")
    _act(b, b.go("GET", "/hosts/web1")[2], "pause_release", host="web1")
    _act(b, b.go("GET", "/")[2], "kill_clear")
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
    assert "board: action pause_set done" in log and "board: action kill_set done" in log
    assert "board: action needs_human_ack done" in log
    assert "board: action pause_release done" in log and "board: action kill_clear done" in log
    blobs = [log] + [body + "\n".join(f"{k}: {v}" for k, v in h) for _, h, body in b.seen]
    for secret in _sentinels(board):
        for blob in blobs:
            assert secret not in blob, secret
    assert WHO not in log and "sentinel-reason" not in log  # who and why never reach the log
    for _, h, _ in b.seen:  # nor a header: the one-shot message and the redirect carry neither
        assert WHO not in "\n".join(f"{k}: {v}" for k, v in h)
    for page in ("/about", "/runs", "/static/board.css", "/login"):  # no Held table here
        _, h, body = b.go("GET", page)
        assert WHO not in body and "sentinel-reason" not in body, page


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
                     "referrer-policy: same-origin", "cache-control: no-store"):  # fmt: skip
            assert want in low
        assert "sentinel" not in data and "GARBAGE" not in data and "CPython" not in data
    long = _raw(board.port, b"GET /" + b"a" * 70000 + b" HTTP/1.0\r\n\r\n").decode("latin-1")
    assert long.startswith("HTTP/1.0 414") and "content-security-policy" in long.lower()
    ok = _raw(board.port, b"GET /login HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n").decode()
    assert "Server: autohotfix\r\n" in ok and "CPython" not in ok and "WSGIServer" not in ok


def _signoff_env(tmp_path):
    """An import-style v1: web2 is configured but not approved yet (its `approved: false`)."""
    h2 = _host("web2", ADDR2, [APP])
    h2["approved"] = False
    d = tmp_path / "s"
    d.mkdir()
    env = Env(d, _doc([_host("web1", ADDR1, [APP]), h2]))
    sdir = tmp_path / "secrets"
    sdir.mkdir(mode=0o700)
    return env, sdir


@pytest.fixture
def signoff_board(tmp_path, monkeypatch):
    clock = {"now": NOW + timedelta(minutes=5)}
    _inject_clock(monkeypatch, clock)
    env, sdir = _signoff_env(tmp_path)
    yield from _serve(env, sdir, tmp_path, clock, monkeypatch)


def test_board_end_to_end_sign_off_and_approve(signoff_board):
    """decisions 0070 r3 r5 r7, 0069 r2 r4, 0068 r7: over a real socket with every clock
    injected, sign off web2 on its host page through the parsed form (one `person` proposal,
    no config change), then approve it on /proposals through the parsed form: the live config
    has web2 approved, the proposal and the `config_approved` row both carry `via` board,
    and no page shows web2's address."""
    env = signoff_board
    b = Browser(env.port)
    assert b.login()[0] == 303
    page = b.go("GET", "/hosts/web2")[2]
    where, _ = _act(b, page, "sign_off", host="web2")
    assert where == "/hosts/web2"
    after = b.go("GET", where)[2]
    assert "done: proposal" in after and not _forms(after, "sign_off")
    assert load_live(env.cfg)[0] == 1
    s = env.store()
    try:
        (p,) = s.open_proposals()
    finally:
        s.close()
    assert (p.path, p.value, p.evidence["via"]) == ("hosts[web2].approved", True, "board")
    page = b.go("GET", "/proposals")[2]
    ((fields, _),) = _forms(page, "proposals_approve")
    assert fields["base_version"] == "1" and fields[f"p{p.id}"] == "1"
    action = _formaction(page, "proposals_approve", "Approve chosen")
    assert action == "/act/proposals_approve"  # the button's own formaction, not the form default
    form = dict(fields) | {"by": WHO, "reason": WHY}
    status, h, _ = b.go("POST", action, form)
    where = h["Location"]
    assert status == 303 and where == "/proposals"
    done = b.go("GET", where)[2]
    assert "done: approved 1 proposal(s): config is now version 2" in done
    n, cfg = load_live(env.cfg)
    assert n == 2 and next(h for h in cfg.hosts if h.id == "web2").approved
    (row,) = [r for r in env.rows() if r.kind == "config_approved"]
    assert row.payload["via"] == "board" and row.payload["reason"] == WHY
    for path in ("/", "/hosts", "/hosts/web2", "/proposals"):
        assert b.go("GET", path)[0] == 200
    for _, _, body in b.seen:
        assert ADDR1 not in body and ADDR2 not in body


# --- the import on a fresh appliance, through `board serve` and its three flags ---


def test_board_import_e2e_fresh_appliance(world, tmp_path, monkeypatch, capsys):  # noqa: F811
    """decision 0073 r1 r3 r8 r11: after `autohotfix init` and a discovery (the CLI import's
    world fixture), `board serve` with --keys-dir, --known-hosts and --import-without-tls
    answers on a real socket; Home says "not set up yet"; /setup shows the import form with
    the approve_v1 tick; posting the form the page rendered writes v1 with both hosts,
    approved by the person; Home then renders as normal, /hosts lists both hosts without an
    address, and the password shows on no page."""
    import re
    import tempfile

    from autohotfix.config.load import load_config

    (tmp_path / "tmp").mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "tmp"))
    for a in HOSTS:
        (tmp_path / f"t-{a}").mkdir(exist_ok=True)
    sdir = tmp_path / "secrets"
    sdir.mkdir(mode=0o700)
    auth.write_password(sdir, PW)
    made, real = [], serve.make_server
    monkeypatch.setattr(serve, "make_server", lambda *a: made.append(real(*a)) or made[-1])
    argv = [
        "board", "serve", "--config-dir", str(world.cfg), "--state", str(world.state),
        "--secrets-dir", str(sdir), "--port", "0", "--keys-dir", str(world.keys),
        "--known-hosts", str(world.kh), "--import-without-tls",
    ]  # fmt: skip
    codes: list[int] = []
    t = threading.Thread(target=lambda: codes.append(cli.main(argv)))
    t.start()
    try:
        for _ in range(500):
            if made:
                break
            threading.Event().wait(0.01)
        b = Browser(made[0].server_port)
        assert b.login()[0] == 303
        status, _, home = b.go("GET", "/")
        assert status == 200 and "Not set up yet" in home
        page = b.go("GET", "/setup")[2]
        ((fields, zones),) = _forms(page, "import")
        assert fields["approve_v1"] == "yes" and "UTC" in zones
        hosts = re.findall(r'name="host" value="([^"]+)"', page)
        assert sorted(hosts) == sorted(HOSTS)
        form = [("csrf", fields["csrf"]), ("back", fields["back"])]
        for a in hosts:
            form += [("host", a), (f"fp-{a}", fields[f"fp-{a}"])]
        form += [("user", USER), ("password", SECRET), ("key", ""), ("tz", "UTC")]
        form += [("approve_v1", "yes"), ("by", WHO), ("reason", WHY)]
        status, h, _ = b.go("POST", "/act/import", form)
        assert status == 303 and h["Location"] == "/setup"
        done = b.go("GET", "/setup")[2]
        assert "import: 2 imported" in done and f"configuration v1 approved by {WHO}" in done
        cfg = load_config(world.cfg / "v1.json")
        assert sorted(x.addr for x in cfg.hosts) == sorted(HOSTS)
        assert cfg.version == 1 and cfg.approved_by == WHO
        status, _, home = b.go("GET", "/")
        assert status == 200 and "Not set up yet" not in home
        assert "<h1>Home</h1>" in home and "<h2>Needs you</h2>" in home
        status, _, hosts_page = b.go("GET", "/hosts")
        assert status == 200 and all(x.id in hosts_page for x in cfg.hosts)
    finally:
        if made:
            made[0].shutdown()
        t.join(10)
    assert not t.is_alive() and codes == [0]
    for _, _, body in b.seen:
        assert SECRET not in body
    for body in (home, hosts_page):  # only the unmasked /setup shows addresses
        assert not any(a in body for a in HOSTS)
    assert SECRET not in capsys.readouterr().err


# --- plan 21 task 7: cached zones, the hypervisor flow end to end ---


def test_zones_cached_once(world, tmp_path, monkeypatch):  # noqa: F811
    """decision 0074 r11: the time-zone list is built once per process; two Setup renders and
    one import POST call `zoneinfo.available_timezones` once in all."""
    import zoneinfo

    from autohotfix.board import page_setup_import
    from tests.board.test_act_import import BW, A

    page_setup_import.zones.cache_clear()
    calls = []
    real = zoneinfo.available_timezones
    monkeypatch.setattr(zoneinfo, "available_timezones", lambda: calls.append(1) or real())
    bw = BW(world, tmp_path, monkeypatch, fresh=False)
    for _ in range(2):
        assert bw.c.call("GET", "/setup")["status"] == 200
    assert bw.post(bw.form(A))["status"] == 303
    assert len(calls) == 1
    assert page_setup_import.zones() == real() | {"UTC"}
    page_setup_import.zones.cache_clear()


PVE_DER = b"der-bytes-of-the-e2e-pve-certificate"
PVE_FP = ":".join(f"{b:02X}" for b in hashlib.sha256(PVE_DER).digest())
PVE_SECRET = "e2e-secret-sentinel-5c1d"


def test_e2e_hv_cert_then_add_then_approve(world, tmp_path, monkeypatch, capsys):  # noqa: F811
    """decision 0074 r2 r4 r5 r11 r12: through `board serve` on a real socket with a fake
    Proxmox behind `hv_connect`: read the certificate, add the connection with the form the page
    rendered, then approve the proposal on /proposals. The token file is 0600 with exactly the
    secret, the live config holds the connection, and the secret is on no page."""
    import re
    import stat
    import tempfile

    from tests.board.test_act_hv_add import Pve

    (tmp_path / "tmp").mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "tmp"))
    for a in HOSTS:
        (tmp_path / f"t-{a}").mkdir(exist_ok=True)
    sdir = tmp_path / "secrets"
    sdir.mkdir(mode=0o700)
    auth.write_password(sdir, PW)
    pve = Pve()
    pve.der = PVE_DER
    real_ctx = board_app.BoardCtx

    def ctx_with_fake(*a, **k):
        ctx = real_ctx(*a, **k)
        ctx.hv_connect = pve
        return ctx

    monkeypatch.setattr(board_app, "BoardCtx", ctx_with_fake)
    made, real = [], serve.make_server
    monkeypatch.setattr(serve, "make_server", lambda *a: made.append(real(*a)) or made[-1])
    argv = [
        "board", "serve", "--config-dir", str(world.cfg), "--state", str(world.state),
        "--secrets-dir", str(sdir), "--port", "0", "--keys-dir", str(world.keys),
        "--known-hosts", str(world.kh), "--import-without-tls",
    ]  # fmt: skip
    # a config version must exist: import one host first through the CLI path of the page
    codes: list[int] = []
    t = threading.Thread(target=lambda: codes.append(cli.main(argv)))
    t.start()
    try:
        for _ in range(500):
            if made:
                break
            threading.Event().wait(0.01)
        b = Browser(made[0].server_port)
        assert b.login()[0] == 303
        page = b.go("GET", "/setup")[2]
        ((fields, _),) = _forms(page, "import")
        host = min(HOSTS)
        form = [("csrf", fields["csrf"]), ("back", fields["back"]), ("host", host),
                (f"fp-{host}", fields[f"fp-{host}"]), ("user", USER), ("password", SECRET),
                ("key", ""), ("tz", "UTC"), ("approve_v1", "yes"), ("by", WHO), ("reason", WHY)]  # fmt: skip
        assert b.go("POST", "/act/import", form)[0] == 303
        # step 1: read the certificate
        page = b.go("GET", "/setup")[2]
        ((f1, _),) = _forms(page, "hv_cert")
        url = "https://192.0.2.50:8006"
        status, h, _ = b.go("POST", "/act/hv_cert", {"csrf": f1["csrf"], "url": url})
        assert status == 303 and h["Location"] == "/setup"
        page = b.go("GET", "/setup")[2]
        assert PVE_FP in page
        ((f2, _),) = _forms(page, "hv_add")
        assert f2["url"] == url
        # step 2: add
        assert f2["fp_shown"] == PVE_FP
        add = {"csrf": f2["csrf"], "url": url, "fp_ok": "yes", "fp_shown": f2["fp_shown"],
               "fingerprint": "", "id": "lab",
               "token_id": "autohotfix@pve!board", "secret": PVE_SECRET, "by": WHO,
               "reason": WHY}  # fmt: skip
        status, h, _ = b.go("POST", "/act/hv_add", add)
        assert status == 303 and h["Location"] == "/setup"
        done = b.go("GET", "/setup")[2]
        assert "hypervisor lab: token works" in done and "proposal #" in done
        tf = sdir / "proxmox-lab.token"
        assert stat.S_IMODE(tf.stat().st_mode) == 0o600 and tf.read_text() == PVE_SECRET
        assert all(PVE_SECRET not in a for r in pve.requests for a in map(str, r[:2]))
        # approve on Proposals
        page = b.go("GET", "/proposals")[2]
        ((pf, _),) = _forms(page, "proposals_approve")
        assert len([k for k in pf if re.fullmatch(r"p\d+", k)]) == 1
        approve = dict(pf) | {"by": WHO, "reason": WHY}
        status, h, _ = b.go("POST", "/act/proposals_approve", approve)
        assert status == 303
        assert "done: approved 1 proposal(s)" in b.go("GET", h["Location"])[2]
        _n, cfg = load_live(world.cfg)
        (hv,) = [x for x in cfg.hypervisors if x.id == "lab"]
        assert (hv.kind, hv.url, hv.tls_fingerprint) == (
            "proxmox",
            url,
            hashlib.sha256(PVE_DER).digest(),
        )
    finally:
        if made:
            made[0].shutdown()
        t.join(10)
    assert not t.is_alive() and codes == [0]
    for _, _, body in b.seen:
        assert PVE_SECRET not in body
    assert PVE_SECRET not in capsys.readouterr().err


# --- plan 23 task 7: the onboarding path with no shell (decision 0076) ---


class _DiscoverLocal(LocalFake):
    """The discover side of the appliance: ssh-keyscan answers the import world's host keys
    (so the import's own key check agrees with what discover stored), and no neighbours."""

    def run(self, argv, stdin=b"", timeout=30.0, env=None, pass_fds=()):
        if argv == ["ip", "-j", "neigh"]:
            return Result(0, b"[]", b"")
        return super().run(argv, stdin, timeout, env, pass_fds)


def _ssh_banner(addr, port, timeout):
    if addr in HOSTS:
        return FakeSock(b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n")
    raise ConnectionRefusedError()


def test_onboarding_without_shell(tmp_path, monkeypatch, capsys):
    """decision 0076 r1-r5, r7: on a fresh appliance (`autohotfix init` only) and a real
    `board serve` with its three flags, every onboarding step runs from the board with fakes for
    ssh: discover finds both hosts, import writes v1 approved by the person, inventory reads
    both hosts and writes proposals, approving them makes v2, and "Start observing" opens a
    period. Each step leaves its rows; no body but the unmasked /setup shows an address."""
    import re
    import tempfile

    from autohotfix import _cli_discover, _cli_import, _cli_inventory
    from autohotfix.state import discovered
    from autohotfix.state import observe as _observe
    from autohotfix.state.init import init_state
    from tests.inventory.test_run import HostFake
    from tests.test_cli_import import Session

    cidr = "192.0.2.4/30"
    (tmp_path / "tmp").mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "tmp"))
    cfg_dir, state = tmp_path / "cfg", tmp_path / "state.db"
    keys, kh = tmp_path / "keys", tmp_path / "known_hosts"
    init_state(state, "test", cfg_dir)
    monkeypatch.setattr(_cli_discover, "_make_localrunner", _DiscoverLocal)
    monkeypatch.setattr(_cli_discover, "_make_connect", lambda: connect_adapter(_ssh_banner))

    def make_session(lr, addr, user, cred, kh_path):
        (tmp_path / f"t-{addr}").mkdir(exist_ok=True)
        return Session(tmp_path / f"t-{addr}", addr)

    monkeypatch.setattr(_cli_import, "_make_localrunner", LocalFake)
    monkeypatch.setattr(_cli_import, "_make_session", make_session)
    inventoried: list[str] = []
    monkeypatch.setattr(_cli_inventory, "_make_runner",
                        lambda host, key, k: inventoried.append(host.id) or HostFake())  # fmt: skip
    sdir = tmp_path / "secrets"
    sdir.mkdir(mode=0o700)
    auth.write_password(sdir, PW)
    made, real = [], serve.make_server
    monkeypatch.setattr(serve, "make_server", lambda *a: made.append(real(*a)) or made[-1])
    argv = [
        "board", "serve", "--config-dir", str(cfg_dir), "--state", str(state),
        "--secrets-dir", str(sdir), "--port", "0", "--keys-dir", str(keys),
        "--known-hosts", str(kh), "--import-without-tls",
    ]  # fmt: skip
    codes: list[int] = []
    t = threading.Thread(target=lambda: codes.append(cli.main(argv)))
    t.start()

    def rows(kind):
        return [r for r in _ledger(state) if r.kind == kind]

    try:
        for _ in range(500):
            if made:
                break
            threading.Event().wait(0.01)
        b = Browser(made[0].server_port)
        assert b.login()[0] == 303
        # 1. discover: the form the page rendered, one typed range
        page = b.go("GET", "/setup")[2]
        assert "no scan has run yet" in page
        ((fields, _),) = _forms(page, "discover")
        assert fields.pop("own") == "yes"  # an unticked checkbox: a browser does not send it
        form = dict(fields) | {"cidr": cidr, "by": WHO, "reason": WHY}
        status, h, _ = b.go("POST", "/act/discover", form)
        assert status == 303 and h["Location"] == "/setup"
        page = b.go("GET", "/setup")[2]
        assert "discover: 2 addresses scanned, 2 with SSH; see the Discover table" in page
        s = state_store.Store(state)
        try:
            assert sorted(x.addr for x in discovered.all(s)) == sorted(HOSTS)
        finally:
            s.close()
        assert len(rows("discover_run")) == 1 and len(rows("board_discover")) == 1
        # 2. import both found hosts, approving v1 on the same form
        ((fields, _),) = _forms(page, "import")
        hosts = re.findall(r'name="host" value="([^"]+)"', page)
        assert sorted(hosts) == sorted(HOSTS)
        form = [("csrf", fields["csrf"]), ("back", fields["back"])]
        for a in hosts:
            form += [("host", a), (f"fp-{a}", fields[f"fp-{a}"])]
        form += [("user", USER), ("password", SECRET), ("key", ""), ("tz", "UTC")]
        form += [("approve_v1", "yes"), ("by", WHO), ("reason", WHY)]
        status, h, _ = b.go("POST", "/act/import", form)
        assert status == 303 and h["Location"] == "/setup"
        page = b.go("GET", "/setup")[2]
        assert "import: 2 imported" in page and f"configuration v1 approved by {WHO}" in page
        n, cfg = load_live(cfg_dir)
        ids = [x.id for x in cfg.hosts]
        assert n == 1 and sorted(x.addr for x in cfg.hosts) == sorted(HOSTS)
        assert sorted(r.host_id for r in rows("host_imported")) == sorted(ids)
        # 3. inventory every ticked host from the Inventory section
        ((fields, _),) = _forms(page, "inventory")
        ticked = re.findall(r'name="host" value="([^"]+)" checked', page)
        assert sorted(ticked) == sorted(ids)
        form = [("csrf", fields["csrf"]), *(("host", x) for x in ticked)]
        form += [("by", WHO), ("reason", WHY)]
        status, h, _ = b.go("POST", "/act/inventory", form)
        assert status == 303 and h["Location"] == "/setup"
        page = b.go("GET", "/setup")[2]
        assert "inventory: 2 passed" in page, page
        assert sorted(inventoried) == sorted(ids) and len(rows("board_inventory")) == 1
        assert sorted(r.host_id for r in rows("inventory_run")) == sorted(ids)
        # 4. approve the inventory's proposals on Proposals
        page = b.go("GET", "/proposals")[2]
        ((pf, _),) = _forms(page, "proposals_approve")
        assert [k for k in pf if re.fullmatch(r"p\d+", k)]
        status, h, _ = b.go("POST", "/act/proposals_approve", dict(pf) | {"by": WHO, "reason": WHY})
        assert status == 303
        assert "done: approved" in b.go("GET", h["Location"])[2]
        assert load_live(cfg_dir)[0] == 2 and len(rows("config_approved")) == 1
        # 5. start observing the first host on Observation
        page = b.go("GET", "/observation")[2]
        where, form = _act(b, page, "observe_start", host=ids[0])
        assert where == "/observation" and form["hours"] == "48"
        done = b.go("GET", where)[2]
        assert f"done: observation of {ids[0]} started for 48 h" in done
        s = state_store.Store(state)
        try:
            assert _observe.host_state(s, ids[0]).period_hours == 48
        finally:
            s.close()
        assert [r.host_id for r in rows("observe_started")] == [ids[0]]
        (row,) = rows("board_observe_start")
        assert row.payload["via"] == "board" and row.payload["host"] == ids[0]
        for path in ("/", "/hosts", *(f"/hosts/{x}" for x in ids), "/runs", "/proposals"):
            assert b.go("GET", path)[0] == 200, path
    finally:
        if made:
            made[0].shutdown()
        t.join(10)
    assert not t.is_alive() and codes == [0]
    sentinels = (*HOSTS, cidr)
    shown = 0
    for (method, path), (_, _, body) in zip(b.asked, b.seen, strict=True):
        assert SECRET not in body
        if (method, path) != ("GET", "/setup"):  # only the unmasked /setup shows addresses
            assert not any(x in body for x in sentinels), (method, path)
        else:
            shown += all(a in body for a in HOSTS)
    assert shown >= 3  # positive control: the check above sees the addresses where they are
    for kind in ("board_discover", "board_inventory", "board_observe_start"):
        for r in rows(kind):
            assert r.payload["by"] == WHO and r.payload["via"] == "board"
            assert not any(x in json.dumps(r.payload) for x in sentinels), kind
    err = capsys.readouterr().err
    assert SECRET not in err and not any(x in err for x in sentinels)


def _ledger(state):
    s = state_store.Store(state)
    try:
        return list(s.ledger())
    finally:
        s.close()
