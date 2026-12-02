# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`POST /act/observe_start`, `observe_propose` and `observe_propose_all` (decision 0076 r4,
r5): the CLI's `observe start` and `observe propose` from the Observation page, with one
`board_observe_*` ledger row after the library's own row."""

from __future__ import annotations

import pytest

from autohotfix.board import _act, _act_observe, page_observation
from autohotfix.observe import propose as propose_mod
from autohotfix.state import observe
from tests.board._pages_env import NOW, app_client, make, render
from tests.board.test_act import BY, WHY, _count, _msg, _post
from tests.views._observe_data import START, seed


def _obs(c, name, **fields):
    return _post(c, name, back="/observation", **fields)


def _env(tmp_path, seeded=("web1",)):
    env = make(tmp_path)
    s = env.store()
    try:
        for h in seeded:
            seed(s, h)
    finally:
        s.close()
    return env, app_client(env, tmp_path)


def _period(env, host):
    s = env.store()
    try:
        return observe.host_state(s, host)
    finally:
        s.close()


def test_start_writes_period_and_rows(tmp_path):
    env, c = _env(tmp_path, seeded=())
    msg = _msg(c, _obs(c, "observe_start", host="web2", hours="12"))
    assert msg == "done: observation of web2 started for 12 h"
    st = _period(env, "web2")
    assert st.period_start == NOW and st.period_hours == 12
    started = env.rows("observe_started")
    assert len(started) == 1 and started[0].host_id == "web2"
    assert started[0].payload == {"by": BY, "hours": 12, "period_start": NOW.isoformat()}
    board = env.rows("board_observe_start")
    assert len(board) == 1 and board[0].id > started[0].id  # after the library's own row
    assert board[0].host_id == "web2"
    assert board[0].payload == {"host": "web2", "hours": 12, "by": BY, "reason": WHY,
                                "via": "board"}  # fmt: skip


@pytest.mark.parametrize("hours", ["0", "721", "48.0", " 48", "1e2", "048", ""])
def test_hours_shapes_400(tmp_path, hours):
    env, c = _env(tmp_path, seeded=())
    n = _count(env)
    r = _obs(c, "observe_start", host="web1", hours=hours)
    assert r["status"] == 400 and "bad request: hours" in r["body"]
    assert _count(env) == n and _period(env, "web1") is None


def test_hours_bounds_pass(tmp_path):
    _, c = _env(tmp_path, seeded=())
    assert _msg(c, _obs(c, "observe_start", host="web1", hours="720")).endswith("for 720 h")
    assert _msg(c, _obs(c, "observe_start", host="web2", hours="1")).endswith("for 1 h")


@pytest.mark.parametrize("name", ["observe_start", "observe_propose"])
def test_unknown_host_400(tmp_path, name):
    env, c = _env(tmp_path)
    n = _count(env)
    r = _obs(c, name, host="web9", hours="48")
    assert r["status"] == 400 and "bad request: host" in r["body"]
    assert _count(env) == n


def test_restart_running_period(tmp_path):
    """Review Focus 5: the form of an observed host says the period is discarded; a restart
    moves period_start, as the CLI does."""
    env, c = _env(tmp_path)
    body = c.call("GET", "/observation")["body"]
    web1 = body[body.index("<h2>web1</h2>") : body.index("<h2>web2</h2>")]
    web2 = body[body.index("<h2>web2</h2>") :]
    assert "restart observation (the current period is discarded)" in web1
    assert "restart observation" not in web2 and "Start observing" in web2
    assert _period(env, "web1").period_start == START
    msg = _msg(c, _obs(c, "observe_start", host="web1", hours="48"))
    assert msg == "done: observation of web1 started for 48 h"
    assert _period(env, "web1").period_start == NOW


def test_propose_one_host(tmp_path):
    env, c = _env(tmp_path)
    msg = _msg(c, _obs(c, "observe_propose", host="web1"))
    rows = env.rows("observe_propose")
    assert len(rows) == 1 and rows[0].payload["outcome"] == "proposed"
    pid = rows[0].payload["proposal_id"]
    assert msg == f"done: web1 proposed (#{pid})"
    board = env.rows("board_observe_propose")
    assert len(board) == 1 and board[0].id > rows[0].id
    assert board[0].payload == {"hosts": ["web1"], "outcomes": ["proposed"],
                                "proposal_ids": [pid], "by": BY, "reason": WHY,
                                "via": "board"}  # fmt: skip


def test_propose_one_unfinished_host_refused_text(tmp_path):
    """The per-host button runs any host, as `--host` does: propose's own refusal text."""
    env, c = _env(tmp_path)
    msg = _msg(c, _obs(c, "observe_propose", host="web2"))
    rows = env.rows("observe_propose")
    assert len(rows) == 1 and rows[0].payload["outcome"] == "refused"
    assert msg == f"done: web2 refused: {rows[0].payload['why']}"
    assert env.rows("board_observe_propose")[0].payload["proposal_ids"] == [None]


def test_propose_equal_text(tmp_path, monkeypatch):
    env, c = _env(tmp_path)
    eq = propose_mod.ProposeResult("equal", None, "same as the config")
    monkeypatch.setattr(_act_observe, "propose_host", lambda *a: eq)
    assert _msg(c, _obs(c, "observe_propose", host="web1")) == "done: web1 equal"
    row = env.rows("board_observe_propose")[0].payload
    assert row["outcomes"] == ["equal"] and row["proposal_ids"] == [None]


def test_propose_all_only_finished(tmp_path):
    env, c = _env(tmp_path)  # web1 finished, web2 never observed
    s = env.store()
    try:  # web2 mid-period: started now, not finished
        observe.start(s, "web2", 48, NOW, "op")
    finally:
        s.close()
    msg = _msg(c, _obs(c, "observe_propose_all"))
    rows = env.rows("observe_propose")
    assert [r.host_id for r in rows] == ["web1"]  # the unfinished host gets no row
    assert msg == f"done: web1 proposed (#{rows[0].payload['proposal_id']})"
    board = env.rows("board_observe_propose")
    assert len(board) == 1 and board[0].payload["hosts"] == ["web1"]


def test_propose_all_config_order_and_one_failure(tmp_path, monkeypatch):
    """Finished hosts in config order; an exception in one host is that host's `did not run`
    and the others still run."""
    env, c = _env(tmp_path, seeded=("web1", "web2"))
    real = propose_mod.propose_host

    def flaky(store, cfg, version, host, now):
        if host.id == "web1":
            raise KeyError("192.0.2.10")
        return real(store, cfg, version, host, now)

    monkeypatch.setattr(_act_observe, "propose_host", flaky)
    msg = _msg(c, _obs(c, "observe_propose_all"))
    pid = env.rows("observe_propose")[0].payload["proposal_id"]
    assert msg == f"done: web1 did not run (KeyError); web2 proposed (#{pid})"
    assert "192.0.2." not in msg
    board = env.rows("board_observe_propose")[0].payload
    assert board["hosts"] == ["web1", "web2"]
    assert board["outcomes"] == ["did_not_run", "proposed"]
    assert board["proposal_ids"] == [None, pid]


def test_propose_all_none_finished_refused_nothing_written(tmp_path):
    env, c = _env(tmp_path, seeded=())
    n = _count(env)
    msg = _msg(c, _obs(c, "observe_propose_all"))
    assert msg == "refused: no finished observation period"
    assert _count(env) == n


def test_board_row_failure_keeps_outcome(tmp_path, monkeypatch):
    """The library's row stands when the board row cannot be written; the message says so."""
    env, c = _env(tmp_path, seeded=())

    def broken(store, kind, host, payload):
        raise OSError("disk full")

    monkeypatch.setattr(_act_observe, "_row", broken)
    msg = _msg(c, _obs(c, "observe_start", host="web1", hours="48"))
    assert msg.startswith("done: observation of web1 started for 48 h (the board_observe_start")
    assert len(env.rows("observe_started")) == 1 and not env.rows("board_observe_start")


def test_back_observation_allowed(tmp_path):
    _, c = _env(tmp_path, seeded=())
    r = _obs(c, "observe_start", host="web1", hours="48")
    assert r["status"] == 303
    assert dict(r["headers"])["Location"] == "/observation"
    assert _act._back({"back": "/observation"}) == "/observation"
    assert _act._back({"back": "/observation/x"}) == "/"


def test_actions_and_fields():
    assert _act.ACTIONS["observe_start"] == ("host", "hours")
    assert _act.ACTIONS["observe_propose"] == ("host",)
    assert _act.ACTIONS["observe_propose_all"] == ()
    assert _act_observe.NAMES == ("observe_start", "observe_propose", "observe_propose_all")


def test_page_has_forms_not_command(tmp_path):
    env, _ = _env(tmp_path)
    status, body = render(env, page_observation.render)
    assert status == 200
    assert "autohotfix observe start" not in body
    assert not hasattr(page_observation, "START_CMD")
    assert body.count('action="/act/observe_start"') == 2
    assert body.count('action="/act/observe_propose"') == 1  # web1 only: its period ended
    assert body.count('action="/act/observe_propose_all"') == 1
    assert body.index("observe_propose_all") < body.index("<h2>web1</h2>")
    assert body.count('name="back" value="/observation"') == 4
    assert body.count('name="csrf" value="tok"') == 5  # the four forms and the logout form
    assert 'type="number" name="hours" value="48" min="1" max="720"' in body
    assert "Start observing" in body and "Propose windows" in body
    assert "Propose for all finished" in body


def test_page_no_propose_all_when_none_finished(tmp_path):
    env = make(tmp_path)
    status, body = render(env, page_observation.render)
    assert status == 200
    assert "observe_propose_all" not in body and 'action="/act/observe_propose"' not in body
    assert body.count('action="/act/observe_start"') == 2
