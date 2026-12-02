# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`POST /act/discover` and the Setup discover form (decision 0076 r1, r2, r6, r7): the
board runs the CLI's scan and store, with the setup lock, the stop event and the deadline."""

from __future__ import annotations

import dataclasses
import json
import re
import threading

import pytest

from autohotfix import _cli_discover, cli
from autohotfix.board import _act_discover, _act_import, _act_setup, _import_body, auth, page_setup
from autohotfix.board import app as board_app
from autohotfix.discover import scan as _scan
from autohotfix.discover.run import SKIPPED_WHY, STOPPED_BEFORE
from autohotfix.discover.scan import DidNotRun
from autohotfix.localrun import FakeLocalRunner
from autohotfix.state import discovered
from autohotfix.state.init import init_state
from autohotfix.state.store import Store
from autohotfix.target.runner import Result
from tests.board._pages_env import NOW, PW, Client, make, render
from tests.board.test_page_setup_hv import FIX, _env, _norm
from tests.test_cli_discover import _NEIGH, _SCAN, connect_adapter
from tests.test_cli_discover import _connect as cli_connect
from tests.views._setup_data import discovered as seed_discovered
from tests.views._setup_data import run_row

SCAN_ARGV = ["ssh-keyscan", "-T", "5", "-t", "ed25519,ecdsa,rsa", "-p", "22", "--", "192.0.2.5"]
NEIGH_ARGV = ["ip", "-j", "neigh"]
ADDR_ARGV = ["ip", "-j", "-4", "addr"]
SENTINEL = "198.51.100.64/30"  # typed, then quoted back by a failing step
SENT_ADDRS = ("198.51.100.64", "198.51.100.65", "198.51.100.66", "198.51.100.67")


def _ok_lr():
    return FakeLocalRunner([(SCAN_ARGV, Result(0, _SCAN.encode(), b"")),
                            (NEIGH_ARGV, Result(0, _NEIGH, b""))])  # fmt: skip


def _addr_json(cidr_local: str, prefix: int) -> bytes:
    info = [{"family": "inet", "local": cidr_local, "prefixlen": prefix}]
    return json.dumps([{"ifname": "eth0", "addr_info": info}]).encode()


class BD:
    """A logged-in board with the serve flags (or not) and the CLI's discover fakes wired."""

    def __init__(self, tmp_path, monkeypatch, *, flags=True, fresh=False, lr=None,
                 connect=cli_connect):  # fmt: skip
        if fresh:
            self.cfg, self.state = tmp_path / "cfg", tmp_path / "state.db"
            init_state(self.state, "test", self.cfg)
        else:
            env = make(tmp_path)
            self.cfg, self.state = env.cfg, env.state
        self.lr = lr if lr is not None else _ok_lr()
        self.connects: list[str] = []
        self.on_connect = None

        def counted(addr, port, timeout):
            self.connects.append(addr)
            if self.on_connect:
                self.on_connect()
            return connect(addr, port, timeout)

        monkeypatch.setattr(_cli_discover, "_make_localrunner", lambda: self.lr)
        monkeypatch.setattr(_cli_discover, "_make_connect", lambda: connect_adapter(counted))
        sdir = tmp_path / "secrets"
        sdir.mkdir(mode=0o700)
        auth.write_password(sdir, PW)
        imp = board_app.ImportCfg(tmp_path / "k", tmp_path / "kh") if flags else None
        self.mono = [0.0]
        self.ctx = board_app.BoardCtx(
            self.cfg, self.state, sdir, lambda: NOW, auth.Sessions(lambda: NOW), importer=imp,
            monotonic=lambda: self.mono[0],
        )  # fmt: skip
        self.said: list[str] = []
        real_say = self.ctx.sessions.say
        self.ctx.sessions.say = lambda tok, text: (self.said.append(text), real_say(tok, text))
        self.c = Client(self.ctx)
        assert self.c.login()["status"] == 303
        self.bodies: list[str] = []

    @property
    def csrf(self) -> str:
        return self.ctx.sessions.get(self.c.cookies["ahf_session"]).csrf

    def form(self, cidr="192.0.2.4/30", own=None, by="alex-example", reason="find hosts",
             more=()):  # fmt: skip
        f = [("csrf", self.csrf)]
        if cidr is not None:
            f.append(("cidr", cidr))
        if own is not None:
            f.append(("own", own))
        f += [("by", by), ("reason", reason), *more]
        return f

    def post(self, form):
        r = self.c.call("POST", "/act/discover", form)
        self.bodies.append(r["body"])
        return r

    def ledger(self, kind):
        s = Store(self.state)
        try:
            return [r.payload for r in s.ledger() if r.kind == kind]
        finally:
            s.close()

    def rows(self):
        s = Store(self.state)
        try:
            return discovered.all(s)
        finally:
            s.close()


@pytest.fixture
def bd(tmp_path, monkeypatch):
    return BD(tmp_path, monkeypatch)


def _loc(r) -> str:
    return dict(r["headers"]).get("Location", "")


def _ok(bd, r, msg):
    assert r["status"] == 303 and _loc(r) == "/setup", r["body"]
    assert bd.said == [msg]


# --- enabling and the page -------------------------------------------------------------


def test_no_flags_404_and_setup_unchanged(tmp_path, monkeypatch):
    """0076 r1: without the serve flags the POST is 404 with the body unread, and /setup is
    byte-identical to the renderings captured before plan 21 (flags off)."""
    env = _env(tmp_path)
    s = env.store()
    seed_discovered(s, "192.0.2.10", mac="aa:bb:cc:dd:ee:ff")
    seed_discovered(s, "192.0.2.77")
    run_row(s)
    s.close()
    for name, q in (("plain", ""), ("masked", "mask=1")):
        status, body = render(env, page_setup.render, {"query": q})
        assert status == 200
        assert _norm(body) == _norm((FIX / f"setup_pre_p21_{name}.html").read_text())
        assert "/act/discover" not in body and "unmask to scan" not in body
    sub = tmp_path / "b"
    sub.mkdir()
    bd = BD(sub, monkeypatch, flags=False)
    monkeypatch.setattr(_import_body, "read", lambda *a, **k: pytest.fail("body read"))
    r = bd.post(bd.form())
    assert r["status"] == 404
    assert bd.connects == [] and bd.lr.calls == [] and bd.ledger("discover_run") == []
    get = bd.c.call("GET", "/setup")
    assert get["status"] == 200 and "/act/discover" not in get["body"]


def test_setup_form_unmasked(bd):
    body = bd.c.call("GET", "/setup")["body"]
    form = body[body.index('action="/act/discover"') :]
    form = form[: form.index("</form>")]
    assert '<textarea name="cidr" rows="4"' in form
    assert 'type="checkbox" name="own" value="yes"' in form
    assert "also scan this appliance&#x27;s own subnets" in form
    assert 'name="by"' in form and 'name="reason"' in form and ">Scan</button>" in form
    assert 'name="csrf"' in form


def test_masked_has_no_form(bd):
    body = bd.c.call("GET", "/setup", headers={"QUERY_STRING": "mask=1"})["body"]
    assert "<p>unmask to scan</p>" in body
    assert "/act/discover" not in body and 'name="cidr"' not in body


def test_no_config_version_admitted(tmp_path, monkeypatch):
    """0076 r2: discover precedes import, so a fresh appliance is admitted and rows stored."""
    bd = BD(tmp_path, monkeypatch, fresh=True)
    assert not (bd.cfg / "v1.json").exists()
    r = bd.post(bd.form())
    _ok(bd, r, "discover: 2 addresses scanned, 1 with SSH; see the Discover table")
    assert [d.addr for d in bd.rows()] == ["192.0.2.5", "192.0.2.6"]
    (run,) = bd.ledger("discover_run")
    assert run["outcome"] == "ok"
    body = bd.c.call("GET", "/setup")["body"]
    assert 'action="/act/discover"' in body


# --- fields ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "over,field",
    [
        ({"cidr": None}, "cidr"),
        ({"cidr": ""}, "cidr"),
        ({"cidr": "192.0.2.0/33"}, "cidr"),
        ({"cidr": "2001:db8::/64"}, "cidr"),
        ({"cidr": "\n".join(f"192.0.2.{i * 4}/30" for i in range(5))}, "cidr"),
        ({"own": "on"}, "own"),
        ({"cidr": None, "own": "on"}, "own"),
        ({"by": ""}, "by"),
        ({"reason": "  "}, "reason"),
        ({"more": [("cidr", "192.0.2.8/30")]}, "cidr"),
        ({"more": [("own", "yes"), ("own", "yes")]}, "own"),
    ],
)
def test_bad_fields_400(bd, over, field):
    r = bd.post(bd.form(**over))
    assert r["status"] == 400
    assert f"bad request: {field}" in r["body"]
    assert bd.connects == [] and bd.lr.calls == []
    assert bd.ledger("discover_run") == [] and bd.ledger("board_discover") == []
    assert "192.0.2" not in r["body"] and "2001:db8" not in r["body"]


def test_blank_lines_dropped_and_crlf(bd):
    r = bd.post(bd.form(cidr="\r\n192.0.2.4/30\r\n\r\n  \r\n"))
    _ok(bd, r, "discover: 2 addresses scanned, 1 with SSH; see the Discover table")
    assert bd.ledger("discover_run")[0]["cidrs"] == ["192.0.2.4/30"]


def test_typed_over_limit_400_before_connect(bd):
    r = bd.post(bd.form(cidr="198.51.100.0/20\n192.0.2.0/24"))
    assert r["status"] == 400 and "bad request: cidr: more than 4096 addresses" in r["body"]
    assert bd.connects == [] and bd.lr.calls == []
    assert bd.ledger("discover_run") == [] and bd.ledger("board_discover") == []


# --- the scan --------------------------------------------------------------------------


def test_overlap_counts_unique_addresses(tmp_path, monkeypatch):
    """Review Focus 2: a typed range overlapping the own subnet is scanned once per address."""
    lr = FakeLocalRunner([(ADDR_ARGV, Result(0, _addr_json("192.0.2.5", 30), b"")),
                          (SCAN_ARGV, Result(0, _SCAN.encode(), b"")),
                          (NEIGH_ARGV, Result(0, _NEIGH, b""))])  # fmt: skip
    bd = BD(tmp_path, monkeypatch, lr=lr)
    r = bd.post(bd.form(cidr="192.0.2.4/30\n192.0.2.5/32", own="yes"))
    _ok(bd, r, "discover: 2 addresses scanned, 1 with SSH; see the Discover table")
    assert sorted(bd.connects) == ["192.0.2.5", "192.0.2.6"]
    lr.assert_done()
    (row,) = bd.ledger("board_discover")
    assert row == {"by": "alex-example", "reason": "find hosts", "via": "board",
                   "outcome": "ok", "addresses": 2, "ssh_hosts": 1, "skipped": 0}  # fmt: skip


def test_same_rows_as_cli(tmp_path, monkeypatch, capsys):
    """0076 r2, r5: the same fake world gives the same discovered rows and discover_run row."""
    (tmp_path / "b").mkdir()
    bd = BD(tmp_path / "b", monkeypatch, fresh=True)
    _ok(bd, bd.post(bd.form()), "discover: 2 addresses scanned, 1 with SSH; see the Discover table")
    cli_state = tmp_path / "cli.db"
    init_state(cli_state, "test", tmp_path / "clicfg")
    bd.lr = _ok_lr()  # the patched factory returns the current one
    assert cli.main(["discover", "--state", str(cli_state), "--cidr", "192.0.2.4/30"]) == 0
    capsys.readouterr()
    s = Store(cli_state)
    try:
        cli_rows = discovered.all(s)
        cli_runs = [r.payload for r in s.ledger() if r.kind == "discover_run"]
        cli_board = [r for r in s.ledger() if r.kind == "board_discover"]
    finally:
        s.close()

    def strip(rows):
        return [dataclasses.replace(r, seen_at="") for r in rows]

    assert strip(bd.rows()) == strip(cli_rows)
    assert bd.ledger("discover_run") == cli_runs
    assert cli_board == [] and len(bd.ledger("board_discover")) == 1


def test_busy_303_body_unread(bd, monkeypatch):
    """0076 r6: the shared setup lock; busy is 303 with BUSY, body unread."""
    assert _act_import.BUSY == (
        "another setup job is already running (import, connection check, discover or inventory)"
    )
    held, release = threading.Event(), threading.Event()

    def hold():
        with bd.ctx.import_busy:
            held.set()
            release.wait(10)

    t = threading.Thread(target=hold)
    t.start()
    try:
        assert held.wait(10)
        monkeypatch.setattr(_import_body, "read", lambda *a, **k: pytest.fail("body read"))
        r = bd.post(bd.form())
    finally:
        release.set()
        t.join(10)
    assert r["status"] == 303 and _loc(r) == "/setup"
    assert bd.said == [_act_import.BUSY]
    assert bd.connects == [] and bd.ledger("discover_run") == []
    assert not bd.ctx.import_busy.locked()


def test_lock_released_after_scan(bd):
    bd.post(bd.form())
    assert not bd.ctx.import_busy.locked()


def test_stop_before_scan_did_not_run(bd):
    bd.ctx.import_stop.set()
    r = bd.post(bd.form())
    _ok(bd, r, f"discover did not run: {STOPPED_BEFORE}")
    assert bd.connects == [] and bd.rows() == []
    (run,) = bd.ledger("discover_run")
    assert run["outcome"] == "did_not_run"
    (row,) = bd.ledger("board_discover")
    assert row["outcome"] == "did_not_run" and row["via"] == "board"
    assert (row["addresses"], row["ssh_hosts"], row["skipped"]) == (None, None, 0)


@pytest.mark.parametrize("how", ["deadline", "stop"])
def test_deadline_after_probes_skipped_message(bd, how):
    """0076 r2: after the probes the rows are kept, the skipped host gets SKIPPED_WHY, ok."""

    def late():
        if how == "deadline":
            bd.mono[0] = _act_discover.DEADLINE_S + 1.0
        else:
            bd.ctx.import_stop.set()

    bd.on_connect = late
    bd.lr = FakeLocalRunner([(NEIGH_ARGV, Result(0, _NEIGH, b""))])  # no ssh-keyscan call
    r = bd.post(bd.form())
    _ok(bd, r, "discover: 2 addresses scanned, 1 with SSH; see the Discover table; "
               "1 key scans skipped; scan again")  # fmt: skip
    bd.lr.assert_done()
    rows = {d.addr: d for d in bd.rows()}
    assert set(rows) == {"192.0.2.5", "192.0.2.6"}
    assert rows["192.0.2.5"].ssh and SKIPPED_WHY in rows["192.0.2.5"].why
    (run,) = bd.ledger("discover_run")
    assert run["outcome"] == "ok" and run["skipped"] == 1
    (row,) = bd.ledger("board_discover")
    assert (row["outcome"], row["addresses"], row["ssh_hosts"], row["skipped"]) == ("ok", 2, 1, 1)


def test_deadline_is_600_s():
    assert _act_discover.DEADLINE_S == 600 and _act_discover.MAX_CIDRS == 4


def test_unexpected_error_one_discover_run_row(bd, monkeypatch):
    """run_scan writes its own did_not_run row and re-raises: the board writes no second one,
    and its message and row carry the type name only."""

    def boom(*a, **k):
        raise OSError("disk on fire at 192.0.2.5")

    monkeypatch.setattr(_cli_discover._scan, "probe_all", boom)
    r = bd.post(bd.form())
    _ok(bd, r, "discover did not run: OSError")
    assert len(bd.ledger("discover_run")) == 1
    (row,) = bd.ledger("board_discover")
    assert row["outcome"] == "did_not_run"
    assert "fire" not in json.dumps(row) and not bd.ctx.import_busy.locked()


def test_state_not_writable_did_not_run(bd, monkeypatch):
    monkeypatch.setattr(_act_discover, "check_state", lambda *a, **k: "boom")
    r = bd.post(bd.form())
    assert r["status"] == 303 and bd.said[0].startswith("discover did not run: ")
    assert bd.connects == [] and bd.ledger("discover_run") == []


def test_log_line(bd, capsys):
    bd.post(bd.form())
    err = capsys.readouterr().err
    assert "board: discover ok 2 addresses 1 ssh\n" in err


# --- no address ------------------------------------------------------------------------


def _assert_clean(bd, err):
    texts = {"said": "\n".join(bd.said), "log": err, "bodies": "\n".join(bd.bodies),
             "row": json.dumps(bd.ledger("board_discover"))}  # fmt: skip
    for where, t in texts.items():
        for a in (SENTINEL, *SENT_ADDRS, "198.51.100"):
            assert a not in t, (where, a, t)
    assert re.search(r"\d+\.\d+\.\d+\.\d+", texts["said"] + texts["log"]) is None


@pytest.mark.parametrize("text", ["at192.0.2.1", "192.0.2.1_a", "id.192.0.2.1"])
def test_masked_address_touching_a_word(text):
    """An address glued to a letter, digit, `_` or `.` is masked too (no boundary rule)."""
    out = _act_setup.masked(text)
    assert "192.0.2.1" not in out and "<address>" in out
    assert re.search(r"\d+\.\d+\.\d+\.\d+", out) is None


def test_no_address_anywhere(bd, monkeypatch, capsys):
    """0076 r7: a reason quoting the typed CIDR or an address is masked in the message; the
    log line, the board_discover row and every response body hold none either. The CLI's
    own discover_run row still holds the CIDRs (unchanged)."""

    def neigh(lr):
        raise DidNotRun(f"ip -j neigh failed for {SENTINEL} near {SENT_ADDRS[1]} (rc 1)")

    monkeypatch.setattr(_scan, "neighbour_macs", neigh)
    bd.lr = FakeLocalRunner([])
    capsys.readouterr()
    r = bd.post(bd.form(cidr=SENTINEL))
    assert r["status"] == 303
    (msg,) = bd.said
    assert msg.startswith("discover did not run: ip -j neigh failed for ")
    bd.post(bd.form(cidr=SENTINEL + "\n198.51.100.0/33"))  # a 400 body
    bd.post(bd.form(cidr=SENTINEL, own="on"))
    _assert_clean(bd, capsys.readouterr().err)
    runs = bd.ledger("discover_run")
    assert runs and runs[0]["cidrs"] == [SENTINEL]  # the CLI's row, as the CLI writes it
    page = bd.c.call("GET", "/setup", headers={"QUERY_STRING": "mask=1"})["body"]
    assert "198.51.100.6" not in page
