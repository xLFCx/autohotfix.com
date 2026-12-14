# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`POST /act/<name>`: the seven control actions and the three proposal actions
(`proposals_approve`, `proposals_reject`, `sign_off`) through the board with the CLI's rules
(decisions 0069 r1-r6, 0070 r3-r7), behind the session, Origin and CSRF checks of decision
0067 r5."""

from __future__ import annotations

import html as std_html
import re
import sqlite3
import threading

import pytest

from autohotfix import actions, cli
from autohotfix import approve as approve_mod
from autohotfix.board import _act, _act_observe, _act_onboard, _act_proposals
from autohotfix.board import app as board_app
from autohotfix.state import bad_releases as BR
from autohotfix.state import check as state_check
from autohotfix.state import controls
from autohotfix.state import needs_human as nh
from autohotfix.state.controls import ControlUnreadable
from autohotfix.state.store import Store
from tests.board._pages_env import APP, NOW, Client, app_client, make
from tests.engine.test_run import _doc, _host

BY, WHY = "alex-example", "maintenance window"
LOG = re.compile(r"\Aboard: action [a-z_]+ (done|refused|cannot tell|bad request)\Z")


def _seed(env) -> None:
    env.append("host_hold", "web1", {"host": "web1", "tag": "t1", "reason": "rollback failed"})
    env.append("change_started", "web1", {"host": "web1", "tag": "t0", "tree": APP})
    env.append(
        "change_pip", "web1",
        {"outcome": "failed", "all_checks_ran": True, "mode": "apply", "tag": "t0"},
    )  # fmt: skip
    env.append("breaker_tripped", None, {"count": 5, "window_h": 24})


def _csrf(c) -> str:
    return c.ctx.sessions.get(c.cookies["ahf_session"]).csrf


def _post(c, name, csrf=None, **fields):
    form = {"csrf": _csrf(c) if csrf is None else csrf, "by": BY, "reason": WHY, "back": "/"}
    form |= {k.rstrip("_"): v for k, v in fields.items()}
    return c.call("POST", f"/act/{name}", form)


def _loc(r) -> str:
    return next(v for k, v in r["headers"] if k == "Location")


def _msg(c, r) -> str:
    """Follow the 303 and return the one-shot message shown at the top of the page."""
    assert r["status"] == 303, r
    page = c.call("GET", _loc(r))
    assert page["status"] == 200, page["body"]
    m = re.search(r'<p class="message" role="status">(.*?)</p>', page["body"])
    return m[1] if m else ""


def _count(env, kind=None) -> int:
    return len(env.rows(kind))


@pytest.fixture
def board(tmp_path):
    env = make(tmp_path)
    _seed(env)
    return env, app_client(env, tmp_path)


BAD_RELEASE = {"kind": "pip", "package": "foo-bar", "version": "1.2.0", "old": "1.1.0",
               "tree": APP, "tag": "t1", "cause": "rolled_back", "by": "autohotfix",
               "reason": "r"}  # fmt: skip


def test_each_action_through_board_writes_cli_row_plus_via(tmp_path, monkeypatch, capsys):
    """0069 r2: each board action appends the CLI command's row (same kind, host, payload)
    plus `"via": "board"`; the CLI's own row has no via key. Behind 0067 r5's CSRF."""
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    a, b = make(tmp_path / "a"), make(tmp_path / "b")
    _seed(a)
    _seed(b)
    for env in (a, b):  # decision 0082: one open bad release to release
        env.append(BR.SET, "web1", BAD_RELEASE)
    c = app_client(b, tmp_path / "b")
    monkeypatch.setattr(cli, "_now", lambda: NOW)
    st, cd = ["--state", str(a.state)], ["--config-dir", str(a.cfg)]
    who = ["--by", BY, "--reason", WHY]
    cases = [
        (["kill", "set", *st, *who], "kill_set", {}, "done: kill switch set"),
        (["kill", "clear", *st, *who], "kill_clear", {}, "done: kill switch cleared"),
        (
            ["pause", "set", *st, *cd, "--host", "web1", "--for", "4h", *who],
            "pause_set", {"host": "web1", "for_": "4h"},
            "done: paused web1 until 2026-11-28T16:00:00+00:00",
        ),
        (
            ["pause", "release", *st, *cd, "--host", "web1", *who],
            "pause_release", {"host": "web1"}, "done: released the pause of web1",
        ),
        (
            ["hold", "release", *st, "--host", "web1", *who],
            "hold_release", {"host": "web1"}, "done: released the hold of web1",
        ),
        (
            ["needs-human", "ack", *st, "--host", "web1", "--tag", "t0", *who],
            "needs_human_ack", {"host": "web1", "tag": "t0"}, "done: acked t0 on web1",
        ),
        (["breaker", "resume", *st, *cd, *who], "breaker_resume", {}, "done: breaker resumed"),
        (  # 0081 r4: the package is posted as `name`
            ["pkg-hold", "set", *st, *cd, "--host", "web1", "--tree", APP, "--package", "Foo_Bar",
             "--for", "7d", *who],
            "pkg_hold_set", {"host": "web1", "tree": APP, "name_": "Foo_Bar", "hold_for": "7d"},
            f"done: package hold on foo-bar in web1 {APP} until 2026-12-05T12:00:00+00:00",
        ),
        (
            ["pkg-hold", "release", *st, *cd, "--host", "web1", "--tree", APP, "--package",
             "foo-bar", *who],
            "pkg_hold_release", {"host": "web1", "tree": APP, "name_": "foo-bar"},
            f"done: released the package hold on foo-bar in web1 {APP}",
        ),
        (  # decision 0082
            ["bad-release", "release", *st, "--kind", "pip", "--package", "Foo_Bar", "--version",
             "1.2", *who],
            "bad_release_release", {"kind": "pip", "name_": "Foo_Bar", "version": "1.2"},
            "done: released the bad release foo-bar==1.2.0 (pip)",
        ),
    ]  # fmt: skip
    dispatched = set(_act_proposals.NAMES) | set(_act_observe.NAMES)
    dispatched |= {"forget_host_key"}  # board only: the appliance has no shell (r6)
    dispatched |= set(_act_onboard.NAMES)  # proposals (0060) and `notify test`: B8
    assert {name for _, name, _, _ in cases} == set(_act.ACTIONS) - dispatched
    for argv, name, fields, done in cases:
        assert cli.main(argv) == 0, argv
        want = a.rows()[-1]
        n = _count(b)
        assert _msg(c, _post(c, name, **fields)) == done
        assert _count(b) == n + 1
        got = b.rows()[-1]
        assert "via" not in want.payload
        assert got.payload.pop("via") == "board"
        assert (got.kind, got.host_id, got.payload) == (want.kind, want.host_id, want.payload)


def test_refusal_is_303_with_message_and_no_row(board):
    """0069 r5: a CLI refusal is refused the same way, a 303 with "refused: <text>", no row."""
    env, c = board
    for name, fields, text in [
        ("kill_clear", {}, "kill switch is already clear"),
        ("pause_release", {"host": "web2"}, "no open pause for host &#x27;web2&#x27;"),
        ("hold_release", {"host": "web2"}, "no open hold for host &#x27;web2&#x27;"),
        ("needs_human_ack", {"host": "web1", "tag": "t9"},
         "no open needs-human result for host &#x27;web1&#x27; tag &#x27;t9&#x27;"),
    ]:  # fmt: skip
        n = _count(env)
        r = _post(c, name, **fields)
        assert r["status"] == 303 and _loc(r) == "/"
        assert _msg(c, r) == f"refused: {text}"
        assert _count(env) == n


def test_reload_after_action_does_not_repeat(board):
    """0069 r4 (Review Focus 1): post, redirect, get. The answer is a 303 with no body, so a
    reload re-sends the GET; the message shows once and the pause row is written once."""
    env, c = board
    r = _post(c, "pause_set", host="web1", for_="1h")
    assert r["status"] == 303 and r["body"] == ""
    first = c.call("GET", _loc(r))
    again = c.call("GET", _loc(r))
    assert "done: paused web1" in first["body"]
    assert 'class="message"' not in again["body"]
    assert _count(env, "host_pause") == 1


def test_double_ack_second_refused_one_row(board):
    """0069 r5 (Review Focus 1): a double click or a second tab: exactly one ack row, and
    the second request says "refused"."""
    env, c = board
    assert _msg(c, _post(c, "needs_human_ack", host="web1", tag="t0")) == "done: acked t0 on web1"
    second = _msg(c, _post(c, "needs_human_ack", host="web1", tag="t0"))
    assert second.startswith("refused: no open needs-human result")
    assert _count(env, "needs_human_ack") == 1


@pytest.mark.parametrize("when", ["before_the_request", "after_the_store_opened"])
def test_action_while_db_locked_cannot_tell(board, monkeypatch, when):
    """0069 r5, 0021 (Review Focus 2): the engine holds a BEGIN IMMEDIATE transaction while
    the op clicks. The answer is "cannot tell" and no row, within the store's busy timeout
    (set to zero here, so the test never waits)."""
    env, c = board
    fast = lambda p, **_: Store(p, busy_timeout=0)  # overrides the 2 s board wait
    blocker = sqlite3.connect(env.state, isolation_level=None)
    n = _count(env)
    if when == "before_the_request":
        monkeypatch.setattr(state_check, "Store", fast)  # check_state's own writable open
        c.ctx.open_store = fast
        blocker.execute("BEGIN IMMEDIATE")
    else:

        def open_then_lock(p):
            s = fast(p)
            blocker.execute("BEGIN IMMEDIATE")
            return s

        c.ctx.open_store = open_then_lock
    try:
        r = _post(c, "kill_set")
        assert r["status"] == 303
        msg = c.ctx.sessions.take(c.cookies["ahf_session"])
    finally:
        blocker.execute("ROLLBACK")
        blocker.close()
    assert msg == "cannot tell: the state database is busy; try again"
    assert "may have been recorded" not in msg
    assert _count(env) == n


def test_real_lock_held_before_request_says_busy_writes_nothing(board, monkeypatch):
    """0069 r5 (final fix wave): a second connection holds BEGIN IMMEDIATE before the request;
    the writable check_state hits the lock and the board says busy, not "cannot be read". The
    wait is the shortest the test can inject (0), so it never sleeps."""
    env, c = board
    fast = lambda p, **_: Store(p, busy_timeout=0)
    monkeypatch.setattr(state_check, "Store", fast)
    c.ctx.open_store = fast
    blocker = sqlite3.connect(env.state, isolation_level=None)
    n = _count(env)
    blocker.execute("BEGIN IMMEDIATE")
    try:
        msg = _msg(c, _post(c, "kill_set"))
    finally:
        blocker.execute("ROLLBACK")
        blocker.close()
    assert msg == "cannot tell: the state database is busy; try again"
    assert _count(env) == n


def test_state_reason_maps_only_a_locked_or_busy_suffix():
    """A reason that ENDS with the lock words is busy; the words inside a path are not."""
    from autohotfix.board._reasons import _state_reason as sr

    busy = "the state database is busy; try again"
    assert sr("cannot read state DB x: OperationalError: database is locked") == busy
    assert sr("cannot read state DB x: OperationalError: database is busy") == busy
    mid = "cannot read state DB /srv/locked/database is locked/state.db: OSError: denied"
    assert sr(mid) == "the state database cannot be read"


def test_action_config_unreadable_cannot_tell(board, monkeypatch):
    """0069 r5, 0068 r7: a config that cannot be read is "cannot tell", value-free (no path,
    the directories redacted without the config), and nothing is written."""
    env, c = board

    def broken(d):
        raise PermissionError(13, "Permission denied", str(d))

    monkeypatch.setattr(_act, "load_live", broken)
    n = _count(env)
    msg = _msg(c, _post(c, "kill_set"))
    assert msg == "cannot tell: PermissionError: Permission denied"
    assert _count(env) == n


def test_action_rejects_bad_fields_writes_nothing(board, capsys):
    """0069 r3 r4, 0067 r5 (Review Focus 3): an unknown action, a host not in the config, a
    tag with `;`, a `by` with a newline, a bidi or 201-character reason, a missing field,
    no CSRF token or a foreign Origin: 400 or 403, zero rows, and no value echoed."""
    env, c = board
    long = "q" * 201
    cases = [
        ("reboot", {}, 400, "action", "reboot"),
        ("pause_set", {"host": "web9", "for_": "1h"}, 400, "host", "web9"),
        ("pause_set", {"host": "../web1", "for_": "1h"}, 400, "host", "../web1"),
        ("pause_set", {"host": "web1", "for_": "2h"}, 400, "for", "2h"),
        ("pause_set", {"for_": "1h"}, 400, "host", None),
        ("needs_human_ack", {"host": "web1", "tag": "t0;zzq"}, 400, "tag", "zzq"),
        ("kill_set", {"by": "alex\nqqzv"}, 400, "by", "qqzv"),
        ("kill_set", {"by": "   "}, 400, "by", None),
        ("kill_set", {"reason": "\u202eqqzv"}, 400, "reason", "qqzv"),
        ("kill_set", {"reason": long}, 400, "reason", long),
        ("kill_set", {"csrf": ""}, 403, None, None),
        ("kill_set", {"csrf": "forged-token"}, 403, None, "forged-token"),
    ]
    n = _count(env)
    for name, fields, status, field, value in cases:
        csrf = fields.pop("csrf", None)
        r = _post(c, name, csrf=csrf, **fields)
        assert r["status"] == status, (name, fields)
        if field is not None:
            assert f"bad request: {field}" in r["body"]
        if value is not None:  # the page's logout form carries the random session token
            assert value not in r["body"].replace(_csrf(c), "")
    no_by = {"csrf": _csrf(c), "reason": WHY}
    assert c.call("POST", "/act/kill_set", no_by)["status"] == 400
    foreign = {"HTTP_ORIGIN": "https://x.example"}
    form = {"csrf": _csrf(c), "by": BY, "reason": WHY}
    assert c.call("POST", "/act/kill_set", form, foreign)["status"] == 403
    assert _count(env) == n
    assert c.ctx.sessions.take(c.cookies["ahf_session"]) is None
    err = capsys.readouterr().err
    assert "reboot" not in err and "board: action unknown bad request" in err


def test_hold_released_elsewhere_refused(board, capsys):
    """0069 r5 (Review Focus 4): the page is out of date. The hold is released through the
    CLI, then the board form is sent: "refused: no open hold", no second release row."""
    env, c = board
    argv = ["hold", "release", "--state", str(env.state), "--host", "web1", "--by", BY]
    assert cli.main([*argv, "--reason", WHY]) == 0
    msg = _msg(c, _post(c, "hold_release", host="web1"))
    assert msg == "refused: no open hold for host &#x27;web1&#x27;"
    assert _count(env, "host_hold_release") == 1


def test_message_redacted(board):
    """0069 r5, 0068 r7 (Review Focus 5): a refusal quoting a recorded value that carries a
    host address and an absolute board directory is redacted, both in the stored message
    and on the page."""
    env, c = board
    by = f"ops via 192.0.2.10 from {env.state.parent}"
    env.append(
        "host_pause", "web1", {"by": by, "reason": "r", "until": "2026-12-30T00:00:00+00:00"}
    )
    _post(c, "pause_set", host="web1", for_="1h")
    stored = c.ctx.sessions.take(c.cookies["ahf_session"])
    assert stored.startswith("refused: host already paused until")
    assert "192.0.2.10" not in stored and str(env.state.parent) not in stored
    assert "<address of web1>" in stored and "<state-dir>" in stored
    shown = _msg(c, _post(c, "pause_set", host="web1", for_="1h"))
    assert "192.0.2.10" not in shown and str(env.state.parent) not in shown
    assert "&lt;address of web1&gt;" in shown


def test_back_only_board_pages(board):
    """0069 r4: the 303 goes to the form's page only when it is `/`, `/hosts` or
    `/hosts/<id>`; anything else (another site, /runs, a path trick) goes to `/`."""
    _, c = board
    for back, want in [
        ("https://x.example/", "/"),
        ("/runs", "/"),
        ("//x.example/hosts", "/"),
        ("/hosts/../runs", "/"),
        ("/hosts/web1/x", "/"),
        ("/hosts/web1\n", "/"),
        ("", "/"),
        ("/", "/"),
        ("/hosts", "/hosts"),
        ("/hosts/web1", "/hosts/web1"),
    ]:
        assert _loc(_post(c, "kill_clear", back=back)) == want, back


def test_action_log_line_has_no_who_or_why(board, capsys, monkeypatch):
    """0069 r6, 0044: one line per action, `board: action <name> <outcome>`, and nothing
    else: no who, why, host, tag or token."""
    _, c = board
    capsys.readouterr()
    reason = "qqzv-private-reason"
    _post(c, "pause_set", host="web2", for_="1h", reason=reason)  # done
    _post(c, "hold_release", host="web2", reason=reason)  # refused
    _post(c, "needs_human_ack", host="web1", tag="t0;x", reason=reason)  # bad request
    monkeypatch.setattr(_act, "load_live", lambda d: (_ for _ in ()).throw(OSError(5, "EIO")))
    _post(c, "kill_set", reason=reason)  # cannot tell
    lines = capsys.readouterr().err.splitlines()
    assert lines == [
        "board: action pause_set done",
        "board: action hold_release refused",
        "board: action needs_human_ack bad request",
        "board: action kill_set cannot tell",
    ]
    assert all(LOG.match(x) for x in lines)
    joined = "\n".join(lines)
    for secret in (BY, reason, "web2", "web1", "t0", _csrf(c), c.cookies["ahf_session"]):
        assert secret not in joined


def test_unauthenticated_action_redirects_login_no_row(board, tmp_path):
    """0067 r2 r5, 0069 r4: an action with no session (or a forged cookie) is a 303 to the
    login page and writes nothing, whatever form it carries."""
    env, c = board
    n = _count(env)
    anon = Client(c.ctx)
    form = {"csrf": _csrf(c), "by": BY, "reason": WHY}
    for jar in ({}, {"ahf_session": "forged"}):
        r = anon.call("POST", "/act/kill_set", form, cookies=jar)
        assert r["status"] == 303 and _loc(r) == "/login"
    assert _count(env) == n


def test_padded_who_is_stripped_like_the_cli(board):
    """0069 r3, 0011: `by` and `reason` are stripped before they are checked and recorded,
    as the CLI does; the row carries the stripped values."""
    env, c = board
    msg = _msg(c, _post(c, "kill_set", by=f"  {BY}\t", reason=f"\n{WHY} "))
    assert msg == "done: kill switch set"
    p = env.rows("kill_switch_set")[-1].payload
    assert (p["by"], p["reason"], p["via"]) == (BY, WHY, "board")


class _ArrivingLock:
    """The writer lock, announcing a caller the moment it asks for the lock."""

    def __init__(self, arrived):
        self._lock, self._arrived = threading.Lock(), arrived

    def __enter__(self):
        self._arrived.set()
        return self._lock.__enter__()

    def __exit__(self, *exc):
        return self._lock.__exit__(*exc)


@pytest.mark.parametrize("name", ["needs_human_ack", "kill_set"])
def test_parallel_submits_write_one_row(board, monkeypatch, capsys, name):
    """0069 r5 (Review Focus 1, review I1): two parallel submits of the same form (the
    server is threaded). The first caller's read waits until the second request has either
    asked for the writer lock or reached the same read, so without the lock both would read
    before either appends. With it: exactly one row, one "done" and one "refused"."""
    env, c = board
    second = threading.Event()
    monkeypatch.setattr(_act, "_LOCK", _ArrivingLock(second))
    target = (nh, "open_needs_human") if name == "needs_human_ack" else (controls, "kill_switch")
    real, calls, guard, first_in = getattr(*target), [], threading.Lock(), threading.Event()

    def reader(*a, **k):
        with guard:
            calls.append(threading.current_thread().name)
            first = len(calls) == 1
        if first:
            first_in.set()
            assert second.wait(timeout=30), "the second request never arrived"
        else:
            second.set()
        return real(*a, **k)

    monkeypatch.setattr(*target, reader)
    fields = {"host": "web1", "tag": "t0"} if name == "needs_human_ack" else {}
    kind = "needs_human_ack" if name == "needs_human_ack" else "kill_switch_set"
    n = _count(env, kind)
    capsys.readouterr()
    out: list = []
    one = threading.Thread(target=lambda: out.append(_post(c, name, **fields)), name="one")
    one.start()
    assert first_in.wait(timeout=30)  # the first request is inside its read: start the second
    two = threading.Thread(target=lambda: out.append(_post(c, name, **fields)), name="two")
    two.start()
    one.join(30)
    two.join(30)
    assert [r["status"] for r in out] == [303, 303]
    assert _count(env, kind) == n + 1
    lines = sorted(capsys.readouterr().err.splitlines())
    assert lines == [f"board: action {name} done", f"board: action {name} refused"]


@pytest.mark.parametrize(
    "exc", [KeyError("payload"), ControlUnreadable(1, "x")], ids=["KeyError", "ControlUnreadable"]
)
def test_failure_after_the_append_says_maybe_recorded(board, monkeypatch, capsys, exc):
    """0069 r5 r6, 0021 (review M1): a read that fails AFTER the row was appended is a 303,
    "cannot tell" with the may-have-been-recorded suffix (never "nothing written"), the
    action's log line, and exactly the one row; any exception type, the type only shown."""
    env, c = board
    real, seen = controls.kill_switch, []

    def second_read_fails(store):
        seen.append(1)
        if len(seen) > 1:
            raise exc
        return real(store)

    monkeypatch.setattr(controls, "kill_switch", second_read_fails)
    n = _count(env, "kill_switch_set")
    capsys.readouterr()
    r = _post(c, "kill_set")
    assert r["status"] == 303
    msg = c.ctx.sessions.take(c.cookies["ahf_session"])
    assert msg.startswith(f"cannot tell: {type(exc).__name__}")
    assert msg.endswith(" (the action may have been recorded; reload the page to see)")
    assert "payload" not in msg
    assert capsys.readouterr().err.splitlines() == ["board: action kill_set cannot tell"]
    assert _count(env, "kill_switch_set") == n + 1


_UNCLEAN = " (the state database did not close cleanly)"


def _close_raises(p):
    """A writable store whose close() closes and then raises OSError (a failed close)."""
    s = Store(p, busy_timeout=0)
    real = s.close

    def close():
        real()
        raise OSError(5, "Input/output error")

    s.close = close
    return s


def test_close_failure_after_write_keeps_done(board, capsys):
    """0069 r5 (amended 2026-11-29), 0021: the close fails AFTER the action returned. The
    write happened, so it is never "cannot tell": 303, exactly one row, "done: ..." with the
    close suffix, and the log line says done."""
    env, c = board
    c.ctx.open_store = _close_raises
    n = _count(env, "kill_switch_set")
    capsys.readouterr()
    r = _post(c, "kill_set")
    assert r["status"] == 303
    msg = c.ctx.sessions.take(c.cookies["ahf_session"])
    assert msg == "done: kill switch set" + _UNCLEAN
    assert _count(env, "kill_switch_set") == n + 1
    assert capsys.readouterr().err.splitlines() == ["board: action kill_set done"]


def test_close_failure_after_refusal_keeps_refused(board, capsys):
    """0069 r5 (amended 2026-11-29), 0021: a refusal whose close fails stays "refused" with
    the close suffix, writes nothing, and logs refused."""
    env, c = board
    c.ctx.open_store = _close_raises
    n = _count(env)
    capsys.readouterr()
    r = _post(c, "kill_clear")
    assert r["status"] == 303
    msg = c.ctx.sessions.take(c.cookies["ahf_session"])
    assert msg == "refused: kill switch is already clear" + _UNCLEAN
    assert _count(env) == n
    assert capsys.readouterr().err.splitlines() == ["board: action kill_clear refused"]


def test_close_failure_after_action_raised_keeps_cannot_tell(board, monkeypatch):
    """0069 r5, 0021: the action raised before any write and then the close fails: today's
    cannot-tell message, no close suffix, no row."""
    env, c = board
    c.ctx.open_store = _close_raises
    monkeypatch.setattr(controls, "kill_switch", lambda s: (_ for _ in ()).throw(KeyError("k")))
    n = _count(env)
    _post(c, "kill_set")
    msg = c.ctx.sessions.take(c.cookies["ahf_session"])
    assert msg == "cannot tell: KeyError: a stored row has an unexpected shape"
    assert _count(env) == n


def test_raise_after_write_then_close_fails(board, monkeypatch, capsys):
    """0069 r5 (amended 2026-11-29), 0021: the action writes its row and then raises, and then
    the close fails too. The row is there, so it is 303 "cannot tell" with the maybe-recorded
    suffix and NOT the close suffix, and the log line says cannot tell."""
    env, c = board
    c.ctx.open_store = _close_raises
    real, seen = controls.kill_switch, []

    def second_read_fails(store):
        seen.append(1)
        if len(seen) > 1:
            raise KeyError("payload")
        return real(store)

    monkeypatch.setattr(controls, "kill_switch", second_read_fails)
    n = _count(env, "kill_switch_set")
    capsys.readouterr()
    r = _post(c, "kill_set")
    assert r["status"] == 303
    msg = c.ctx.sessions.take(c.cookies["ahf_session"])
    assert msg == (
        "cannot tell: KeyError: a stored row has an unexpected shape"
        " (the action may have been recorded; reload the page to see)"
    )
    assert _UNCLEAN not in msg
    assert _count(env, "kill_switch_set") == n + 1
    assert capsys.readouterr().err.splitlines() == ["board: action kill_set cannot tell"]


def test_unknown_host_400_before_writable_open(board, monkeypatch):
    """0069 r4 r5, 0021: the read-only config load runs first, then the host check: a host
    not in the config is a 400 before the writable state check opens anything."""
    _, c = board
    calls: list = []
    real = _act.check_state
    monkeypatch.setattr(_act, "check_state", lambda *a, **k: calls.append(1) or real(*a, **k))
    opened: list = []
    c.ctx.open_store = lambda p: opened.append(p) or Store(p, busy_timeout=0)
    r = _post(c, "pause_set", host="web9", for_="1h")
    assert r["status"] == 400 and "bad request: host" in r["body"]
    assert calls == [] and opened == []
    assert _msg(c, _post(c, "kill_set")) == "done: kill switch set"
    assert calls == [1] and len(opened) == 1  # the probe really is wired in


def test_board_busy_timeout_is_two_seconds(board, monkeypatch):
    """0069 r5, 0021: every board writable open waits at most BOARD_BUSY_TIMEOUT (2 s) for
    the lock: the default open_store and check_state's own Store open both get it."""
    _, c = board
    assert _act.BOARD_BUSY_TIMEOUT == 2.0
    seen: list = []

    def recording(p, **k):
        seen.append(k.get("busy_timeout"))
        return Store(p, busy_timeout=0)

    monkeypatch.setattr(state_check, "Store", recording)
    monkeypatch.setattr(board_app, "Store", recording)
    c.ctx.open_store = board_app.BoardCtx.open_store  # the dataclass default, not Store
    assert c.ctx.open_store is not Store
    assert _msg(c, _post(c, "kill_set")) == "done: kill switch set"
    assert seen == [2.0, 2.0]  # check_state's open, then the action's open


def test_growth_measured_by_last_id(board, monkeypatch):
    """0069 r5, 0021: _act measures ledger growth with ledger_last_id(), never by decoding
    the whole ledger with store.ledger() (the action itself is stubbed out here)."""
    _, c = board
    used: list = []

    def opener(p):
        s = Store(p, busy_timeout=0)
        s.ledger = lambda *a, **k: used.append("ledger") or []
        last = s.ledger_last_id
        s.ledger_last_id = lambda: used.append("last_id") or last()
        return s

    c.ctx.open_store = opener
    monkeypatch.setattr(_act, "_call", lambda *a: _act.actions.Result(0, {}))
    assert _msg(c, _post(c, "kill_set")) == "done: kill switch set"
    assert used == ["last_id"]
    used.clear()
    monkeypatch.setattr(_act, "_call", lambda *a: (_ for _ in ()).throw(KeyError("k")))
    _post(c, "kill_set")
    assert used == ["last_id", "last_id"]  # before, and the _after re-read


def test_unexpected_error_reason_is_not_shape(board, monkeypatch):
    """0069 r5, 0021, 0068 r7: an exception outside the shape errors is "<Type>: an
    unexpected error"; ValueError, TypeError, KeyError and AttributeError keep "a stored
    row has an unexpected shape". Type only, never the text."""
    _, c = board
    for exc, want in [
        (RuntimeError("qqzv"), "RuntimeError: an unexpected error"),
        (KeyError("qqzv"), "KeyError: a stored row has an unexpected shape"),
    ]:
        monkeypatch.setattr(controls, "kill_switch", lambda s, e=exc: (_ for _ in ()).throw(e))
        _post(c, "kill_set")
        assert c.ctx.sessions.take(c.cookies["ahf_session"]) == f"cannot tell: {want}"
    for exc in (ValueError(), TypeError(), AttributeError()):
        assert _act._why(exc).endswith(": a stored row has an unexpected shape")
    assert _act._why(LookupError("x")) == "LookupError: an unexpected error"


def test_page_put_back_never_overwrites_newer_message(board, monkeypatch):
    """0069 r4 r5, 0021: a page that fails puts its one-shot message back, but never over a
    newer message (an action that finished while the page was rendering)."""
    _, c = board
    tok = c.cookies["ahf_session"]
    c.ctx.sessions.say(tok, "done: older")

    def page(ctx, store, cfg, params):
        ctx.sessions.say(tok, "done: newer")
        raise board_app.CannotTell("x")

    monkeypatch.setitem(board_app.ROUTES, "/", page)
    assert c.call("GET", "/")["status"] == 503
    assert c.ctx.sessions.take(tok) == "done: newer"


def test_pre_count_failure_runs_no_action(board):
    """0069 r5, 0021: the pre-action ledger_last_id() read fails: no action runs, the answer
    is "cannot tell" with no may-have-been-recorded suffix, and no row is written."""
    env, c = board

    def opener(p):
        s = Store(p, busy_timeout=0)
        s.ledger_last_id = lambda: (_ for _ in ()).throw(sqlite3.DatabaseError("qqzv"))
        return s

    c.ctx.open_store = opener
    n = _count(env)
    _post(c, "kill_set")
    msg = c.ctx.sessions.take(c.cookies["ahf_session"])
    assert msg == "cannot tell: DatabaseError: cannot read the state database"
    assert _count(env) == n


# -- the proposal actions (decision 0070 r3 to r7, through 0069 r2 to r6) -------------------

WEB2 = {"id": "web2", "addr": "192.0.2.20", "ssh_user": "root", "os": "debian-12",
        "windows": {"tz": "UTC"}}  # fmt: skip
IMPORT_EV = {"addr": "192.0.2.21", "user": "root", "key_comment": "autohotfix-web2",
             "key_sha256": "SHA256:example", "keys_dir": "/etc/autohotfix/keys",
             "known_hosts": "/etc/autohotfix/known_hosts"}  # fmt: skip


def _add(env, *args) -> int:
    s = env.store()
    try:
        return s.add_proposal(*args)
    finally:
        s.close()


def _open(env) -> list:
    s = env.store()
    try:
        return s.open_proposals()
    finally:
        s.close()


def _to_v2(env) -> None:
    """Move the config to version 2 by a plain approve (the CLI's function)."""
    pid = _add(env, "person", "web1", "hosts[web1].reboot_group", "g0", {"base_version": 1})
    s = env.store()
    try:
        assert approve_mod.approve(s, env.cfg, [pid], "op", 1) == 2
    finally:
        s.close()


def _versions(env) -> list[str]:
    return sorted(p.name for p in env.cfg.iterdir())


def _ppost(c, name, ids, base="2", **extra):
    """POST a proposal action with the boxes `ids` ticked, back to /proposals."""
    form = {"csrf": _csrf(c), "by": BY, "reason": WHY, "back": "/proposals", "base_version": base}
    form |= {f"p{i}": "1" for i in ids} | extra
    return c.call("POST", f"/act/{name}", form)


def _cli_err(capsys, argv) -> str:
    """The CLI's refusal text for `argv` (its stderr without the `autohotfix: ` prefix)."""
    capsys.readouterr()
    assert cli.main(argv) != 0
    err = capsys.readouterr().err
    assert err.startswith("autohotfix: ")
    return err.removeprefix("autohotfix: ").rstrip("\n")


@pytest.fixture
def props(tmp_path):
    env = make(tmp_path)
    _to_v2(env)
    return env, app_client(env, tmp_path)


def test_board_approve_writes_version(props):
    """decision 0070 r5, 0069 r2: approving two proposals from the board writes the CLI's
    next version file and its `config_approved` row, plus `via` board and the reason."""
    env, c = props
    a = _add(env, "person", "web1", "hosts[web1].reboot_group", "g1", {"base_version": 2})
    b = _add(env, "person", "web2", "hosts[web2].reboot_group", "g2", {"base_version": 2})
    r = _ppost(c, "proposals_approve", [a, b])
    assert _loc(r) == "/proposals"
    assert _msg(c, r) == "done: approved 2 proposal(s): config is now version 3"
    assert (env.cfg / "v3.json").exists()
    row = env.rows("config_approved")[-1]
    assert row.payload["via"] == "board" and row.payload["reason"] == WHY
    assert row.payload["version"] == 3 and sorted(row.payload["proposal_ids"]) == [a, b]
    assert _open(env) == []


def test_approve_from_old_page_refused(props, capsys):
    """decision 0070 r5, 0069 r5 (Review Focus 1, two tabs): a page rendered at version 2,
    then an approve through the CLI moves the config to 3; the board's approve with
    base_version=2 is refused, writes no v4.json and leaves its proposal open."""
    env, c = props
    a = _add(env, "person", "web1", "hosts[web1].reboot_group", "g1", {"base_version": 2})
    b = _add(env, "person", "web2", "hosts[web2].reboot_group", "g2", {"base_version": 2})
    page = c.call("GET", "/proposals")["body"]
    assert 'name="base_version" value="2"' in page
    argv = ["proposals", "approve", "--state", str(env.state), "--config-dir", str(env.cfg),
            "--base-version", "2", "--by", BY, str(a)]  # fmt: skip
    assert cli.main(argv) == 0
    n = _count(env)
    r = _ppost(c, "proposals_approve", [b], base="2")
    assert _msg(c, r) == "refused: config is at version 3; review the proposals again"
    assert not (env.cfg / "v4.json").exists() and _count(env) == n
    assert [p.id for p in _open(env)] == [b]


def test_stale_approve_refused(props, capsys):
    """decision 0070 r5, 0054 r7 (Review Focus 5): an inventory proposal made against
    version 1 while the config is at 2 is refused with the CLI's StaleProposal text; nothing
    is written and it stays open."""
    env, c = props
    old = _add(env, "inventory", "web1", "hosts[web1].os", "debian13", {"base_version": 1})
    argv = ["proposals", "approve", "--state", str(env.state), "--config-dir", str(env.cfg),
            "--base-version", "2", "--by", BY, str(old)]  # fmt: skip
    text = _cli_err(capsys, argv)
    n, files = _count(env), _versions(env)
    r = _ppost(c, "proposals_approve", [old])
    assert _msg(c, r) == std_html.escape(f"refused: {text}", quote=True)
    assert _count(env) == n and _versions(env) == files
    assert [p.id for p in _open(env)] == [old]


def _bad_sets() -> list:
    many = {f"p{i}": "1" for i in range(1, 52)}
    return [{"p0": "1"}, {"p-1": "1"}, {"px": "1"}, {"p1234567890123": "1"}, many, {},
            {"p3": "on"}, {"p3": "1", "p03": "1"}]  # fmt: skip  # p03 fails the key regex


@pytest.mark.parametrize("name", ["proposals_approve", "proposals_reject"])
@pytest.mark.parametrize("boxes", _bad_sets(), ids=["p0", "p-1", "px", "p13", "51", "none",
                                                    "on", "p3-and-p03"])  # fmt: skip
def test_bad_id_sets_400(props, name, boxes):
    """decision 0070 r4, 0069 r4 (Review Focus 3): a garbled id field, 51 boxes, no box, a
    value that is not "1" or a duplicate through two spellings is HTTP 400 naming `ids`;
    the ledger, the proposals and the config dir are unchanged."""
    env, c = props
    for i in range(3):
        _add(env, "person", "web1", f"hosts[web1].units[u{i}.service].health", None,
             {"base_version": 2})  # fmt: skip
    before = (_count(env), _versions(env), [p.id for p in _open(env)])
    form = {"csrf": _csrf(c), "by": BY, "reason": WHY, "back": "/proposals", "base_version": "2"}
    r = c.call("POST", f"/act/{name}", form | boxes)
    assert r["status"] == 400 and "bad request: ids" in r["body"]
    assert (_count(env), _versions(env), [p.id for p in _open(env)]) == before


@pytest.mark.parametrize("base", ["0", "02", "x", "1234567890", ""])
def test_bad_base_version_400(props, base):
    """decision 0070 r4: `base_version` must be a positive integer of at most 9 digits."""
    env, c = props
    pid = _add(env, "person", "web1", "hosts[web1].reboot_group", "g1", {"base_version": 2})
    r = _ppost(c, "proposals_approve", [pid], base=base)
    assert r["status"] == 400 and "bad request: base_version" in r["body"]
    assert [p.id for p in _open(env)] == [pid]


def test_unknown_or_closed_id_refused(props, capsys):
    """decision 0070 r4 r5 r6, ruling P2: an unknown id or one that is not open needs a read,
    so it is a refusal with the CLI's own text (not a 400), and nothing is written."""
    env, c = props
    closed = _add(env, "person", "web1", "hosts[web1].reboot_group", "g1", {"base_version": 2})
    s = env.store()
    s.set_proposal_status([closed], "rejected", "op")
    s.close()
    st, cd = ["--state", str(env.state)], ["--config-dir", str(env.cfg)]
    for pid in (999, closed):
        for name, argv in [
            ("proposals_approve",
             ["proposals", "approve", *st, *cd, "--base-version", "2", "--by", BY, str(pid)]),
            ("proposals_reject", ["proposals", "reject", *st, "--by", BY, str(pid)]),
        ]:  # fmt: skip
            text = _cli_err(capsys, argv)
            n, files = _count(env), _versions(env)
            r = _ppost(c, name, [pid])
            assert r["status"] == 303
            assert _msg(c, r) == std_html.escape(f"refused: {text}", quote=True)
            assert _count(env) == n and _versions(env) == files


def test_approve_oserror_cannot_tell(props, monkeypatch):
    """decision 0070 r5, 0021 (Review Focus 4): the version file was linked but the commit
    failed (the CLI's exit 4): "cannot tell: the new config version may exist", never done or
    a bare refused."""
    env, c = props
    pid = _add(env, "person", "web1", "hosts[web1].reboot_group", "g1", {"base_version": 2})
    real = approve_mod.write_version

    def linked_then_fails(*a, **k):
        real(*a, **k)
        raise OSError("disk full")

    monkeypatch.setattr(approve_mod, "write_version", linked_then_fails)
    msg = _msg(c, _ppost(c, "proposals_approve", [pid]))
    assert msg.startswith(
        "cannot tell: the new config version may exist; reload the proposals page before retrying"
    )
    assert (env.cfg / "v3.json").exists()  # it may exist: here it does
    assert [p.id for p in _open(env)] == [pid] and not env.rows("config_approved")[1:]


def test_board_reject_row_and_message(tmp_path):
    """decision 0070 r6, 0069 r2: a board reject writes one `proposals_rejected` row with
    `ids`, `via` and `reason`; an imported host's `hosts[<id>]` proposal adds that its key
    stays installed, a plain one does not."""
    env = make(tmp_path, _doc([_host("web1", "192.0.2.10", [APP])]))
    c = app_client(env, tmp_path)
    imp = _add(env, "import", "web2", "hosts[web2]", WEB2, IMPORT_EV)
    inv = _add(env, "inventory", "web1", "hosts[web1].os", "debian13", {"base_version": 1})
    plain = _add(env, "person", "web1", "hosts[web1].reboot_group", "g1", {"base_version": 1})
    r = _ppost(c, "proposals_reject", [imp, inv], base="1")
    assert _msg(c, r) == (
        "done: rejected 2 proposal(s) (its key stays installed on the host: see the README)"
    )
    (row,) = env.rows("proposals_rejected")
    assert row.payload == {"ids": [imp, inv], "via": "board", "reason": WHY}
    assert _msg(c, _ppost(c, "proposals_reject", [plain], base="1")) == (
        "done: rejected 1 proposal(s)"
    )
    assert _open(env) == []


def test_reject_message_has_no_address(tmp_path, monkeypatch):
    """decision 0070 r2 r6, 0068 r7 (Review Focus 2): the imported web2 is not in the config;
    after its proposal is rejected (no longer open) the 303 message and the page still never
    show its value addr or its evidence addr: the message is redacted with the proposals
    read BEFORE the action."""
    env = make(tmp_path, _doc([_host("web1", "192.0.2.10", [APP])]))
    c = app_client(env, tmp_path)
    imp = _add(env, "import", "web2", "hosts[web2]", WEB2, IMPORT_EV)
    real = actions.proposals_reject

    def quoting(store, ids, by, reason, via):  # a reject whose text quotes both addresses
        r = real(store, ids, by, reason, via)
        return actions.Result(r.code, f"{r.out} for 192.0.2.20 and 192.0.2.21")

    monkeypatch.setattr(actions, "proposals_reject", quoting)
    r = _ppost(c, "proposals_reject", [imp], base="1")
    page = c.call("GET", _loc(r))["body"]
    assert "192.0.2.20" not in page and "192.0.2.21" not in page
    w = "&lt;address of web2&gt;"
    assert f"rejected 1 proposal(s) for {w} and {w}" in page
    assert _open(env) == []


def _signoff_env(tmp_path):
    h2 = _host("web2", "192.0.2.11", [APP])
    h2["approved"] = False
    env = make(tmp_path, _doc([_host("web1", "192.0.2.10", [APP]), h2]))
    return env, app_client(env, tmp_path)


def test_sign_off_adds_proposal_only(tmp_path):
    """decision 0070 r7, 0060: sign-off adds one open `person` proposal
    `hosts[web2].approved = true` with evidence {base_version, reason, by, via} and changes no
    config; a second sign-off and one on an approved host are refused before any write."""
    env, c = _signoff_env(tmp_path)
    files = _versions(env)
    r = _post(c, "sign_off", host="web2", back="/hosts/web2")
    assert _loc(r) == "/hosts/web2"
    (p,) = _open(env)
    assert _msg(c, r) == f"done: proposal {p.id} added: approve it on the proposals page"
    assert (p.source, p.host_id, p.path, p.value) == ("person", "web2", "hosts[web2].approved",
                                                      True)  # fmt: skip
    assert p.evidence == {"base_version": 1, "reason": WHY, "by": BY, "via": "board"}
    assert _versions(env) == files
    again = _post(c, "sign_off", host="web2", back="/hosts/web2")
    assert _msg(c, again) == "refused: an approval proposal for web2 is already open"
    assert _msg(c, _post(c, "sign_off", host="web1")) == "refused: host web1 is already approved"
    assert [q.id for q in _open(env)] == [p.id] and _versions(env) == files
    assert _post(c, "sign_off", host="web9")["status"] == 400  # not in the config (0069 r4)


def test_proposal_read_failure_cannot_tell_writes_nothing(props, monkeypatch):
    """decision 0070 r2, 0021: the open proposals are read before the action (for the
    message's redactor); when that read fails the outcome is cannot tell and nothing runs."""
    env, c = props
    pid = _add(env, "person", "web1", "hosts[web1].reboot_group", "g1", {"base_version": 2})

    def broken(self, host_id=None):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(Store, "open_proposals", broken)
    msg = _msg_raw(c, _ppost(c, "proposals_approve", [pid]))
    monkeypatch.undo()
    assert msg.startswith("cannot tell: ") and "may have been recorded" not in msg
    assert [p.id for p in _open(env)] == [pid] and not (env.cfg / "v3.json").exists()


def _msg_raw(c, r) -> str:
    """The one-shot message, taken from the session directly (the page itself would need
    the broken read)."""
    assert r["status"] == 303, r
    return c.ctx.sessions.take(c.cookies["ahf_session"]) or ""


def test_approve_commit_failure_cannot_tell_may_exist(props, monkeypatch):
    """decision 0070 r5, 0021, 0069 r5 (Review Focus 4, fix round 1 C1): the version file is
    linked and then the COMMIT itself fails (an sqlite error from `Store._mark`, not an
    OSError): the outcome is "cannot tell: the new config version may exist", never a plain
    cannot tell that reads as nothing written."""
    env, c = props
    pid = _add(env, "person", "web1", "hosts[web1].reboot_group", "g1", {"base_version": 2})

    def fails(self, ids, status, by):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(Store, "_mark", fails)
    msg = _msg(c, _ppost(c, "proposals_approve", [pid]))
    assert msg.startswith(_act_proposals.MAY_EXIST), msg
    assert (env.cfg / "v3.json").exists()
    assert [p.id for p in _open(env)] == [pid]


def test_approve_busy_lock_says_busy_when_no_version_written(props, monkeypatch):
    """decision 0069 r5 (the README's locked-database promise), 0070 r5, 0021 (final review
    M2): a lock wait that fails inside approve (BEGIN IMMEDIATE: "database is locked") before
    any version file above base_version exists says "the state database is busy; try again";
    the COMMIT-failure case (a version file linked) still says it may exist."""
    env, c = props
    pid = _add(env, "person", "web1", "hosts[web1].reboot_group", "g1", {"base_version": 2})

    def locked(self, ids, status, by):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(Store, "claim_proposals", locked)
    msg = _msg(c, _ppost(c, "proposals_approve", [pid]))
    assert msg == "cannot tell: the state database is busy; try again"
    assert not (env.cfg / "v3.json").exists() and [p.id for p in _open(env)] == [pid]

    def linked_then_locked(self, ids, status, by):  # a version above the base now exists
        (env.cfg / "v3.json").write_text("{}")
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(Store, "claim_proposals", linked_then_locked)
    msg = _msg_raw(c, _ppost(c, "proposals_approve", [pid]))  # the page would read the v3
    assert msg.startswith(_act_proposals.MAY_EXIST), msg


def _unreadable_env(tmp_path, doc=None):
    """A board whose one open proposal row cannot be read: its `value` is not JSON, so
    `Store.open_proposals()` raises (`Store._row` json-loads it)."""
    env = make(tmp_path, doc)
    _seed(env)
    pid = _add(env, "person", "web1", "hosts[web1].reboot_group", "g1", {"base_version": 1})
    conn = sqlite3.connect(env.state)
    try:
        with conn:
            conn.execute("UPDATE proposals SET value = 'not json {' WHERE id = ?", (pid,))
    finally:
        conn.close()
    s = env.store()
    try:
        with pytest.raises(ValueError):
            s.open_proposals()
    finally:
        s.close()
    return env, app_client(env, tmp_path), pid


def test_kill_set_runs_when_proposals_unreadable(tmp_path, capsys):
    """decision 0070 r2 (amended), 0021: a control action does not need the proposals, so an
    unreadable proposal row does not stop it; the message says the proposals were not read."""
    env, c, _ = _unreadable_env(tmp_path)
    capsys.readouterr()
    r = _post(c, "kill_set")
    assert r["status"] == 303
    msg = _msg_raw(c, r)
    assert msg.startswith("done:") and msg.endswith(_act._NO_PROPS)
    rows = env.rows(controls.KILL_SET)
    assert len(rows) == 1 and rows[0].payload["via"] == "board"
    assert "board: action kill_set done\n" in capsys.readouterr().err


@pytest.mark.parametrize("name", ["pause_set", "hold_release"])
def test_pause_and_hold_release_run_when_proposals_unreadable(tmp_path, name):
    env, c, _ = _unreadable_env(tmp_path)
    fields = {"host": "web1"} | ({"for_": "4h"} if name == "pause_set" else {})
    before = _count(env)
    msg = _msg_raw(c, _post(c, name, **fields))
    assert msg.startswith("done:") and msg.endswith(_act._NO_PROPS)
    assert _count(env) == before + 1


def test_fallback_still_redacts_config_addresses(tmp_path):
    """0044, 0068 r7: with the proposals unread the message is still redacted from the config:
    a refusal quoting web2's address shows `<address of web2>`, plus the `_NO_PROPS` suffix."""
    doc = _doc([_host("web1", "192.0.2.10", [APP]), _host("web2", "192.0.2.20", [APP])])
    env, c, _ = _unreadable_env(tmp_path, doc)
    env.append(
        "host_pause", "web2",
        {"by": "ops via 192.0.2.20", "reason": "r", "until": "2026-12-30T00:00:00+00:00"},
    )  # fmt: skip
    msg = _msg_raw(c, _post(c, "pause_set", host="web2", for_="1h"))
    assert msg.startswith("refused: host already paused until")
    assert msg.endswith(_act._NO_PROPS)
    assert "192.0.2.20" not in msg and "<address of web2>" in msg


def test_approve_still_cannot_tell_when_proposals_unreadable(tmp_path):
    env, c, pid = _unreadable_env(tmp_path)
    files, n = _versions(env), _count(env)
    r = _ppost(c, "proposals_approve", [pid], base="1")
    assert _msg_raw(c, r).startswith("cannot tell:")
    assert _count(env) == n and _versions(env) == files


def test_pages_still_503_when_proposals_unreadable(tmp_path):
    _, c, _ = _unreadable_env(tmp_path)
    for path in ("/", "/hosts", "/proposals"):
        r = c.call("GET", path)
        assert r["status"] == 503 and "cannot tell" in r["body"], path


def test_suffix_order_unclean_close_then_no_props(tmp_path, monkeypatch):
    """The suffixes are deterministic: outcome, then the unclean close, then _NO_PROPS."""
    _, c, _ = _unreadable_env(tmp_path)
    monkeypatch.setattr(_act, "_closed", lambda store: store.close() or False)
    msg = _msg_raw(c, _post(c, "kill_set"))
    assert msg == f"done: kill switch set{_act._UNCLEAN}{_act._NO_PROPS}"


def test_no_action_field_starts_with_p():
    """Plan 16 task 4: no field any action reads starts with `p`, so `_act_proposals.ids` (which
    treats every `p...` key as a proposal id) can never mistake one for an id. The set is
    derived from the code: every ACTIONS field, every checked field and the common ones."""
    from autohotfix.board import _act

    fields = {f for names in _act.ACTIONS.values() for f in names}
    fields |= set(_act._FIELD_OK) | {"by", "reason", "csrf", "back"}
    assert {"host", "tag", "for", "base_version", "by", "reason", "csrf", "back"} <= fields
    assert not [f for f in fields if f.startswith("p")]
