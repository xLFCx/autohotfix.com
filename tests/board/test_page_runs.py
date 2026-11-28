# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Runs pages (decision 0068 r4, r6, r7; decision 0021): newest 50, did-not-run, one run."""

from __future__ import annotations

import re
import sqlite3

import pytest

from autohotfix.board import page_runs
from autohotfix.board.app import CannotTell
from autohotfix.views.explain import SUMMARY
from tests.board._pages_env import app_client, make, render
from tests.test_cli_explain import _row, _summary


def _ids(env):
    s = env.store()
    try:
        return [r.id for r in s.ledger() if r.kind == SUMMARY]
    finally:
        s.close()


def test_runs_list_newest_first_50(tmp_path):
    """decision 0068 r4: /runs lists the 50 newest run_summary rows, newest first."""
    env = make(tmp_path)
    for i in range(55):
        _summary(env, [], reason=f"reason-{i:02d}")
    status, body = render(env, page_runs.render_list)
    assert status == 200
    assert len(re.findall(r"<td>reason-", body)) == 50
    assert "reason-54" in body and "reason-05" in body and "reason-04" not in body
    assert body.index("reason-54") < body.index("reason-53") < body.index("reason-05")
    assert f'href="/runs/{_ids(env)[-1]}"' in body


def test_runs_empty_says_so(tmp_path):
    """decision 0068 r4: no summary yet is said in words."""
    status, body = render(make(tmp_path), page_runs.render_list)
    assert status == 200 and "no run recorded yet" in body


def test_did_not_run_shown_distinctly(tmp_path):
    """decision 0068 r4, 0021: a did_not_run outcome has class outcome-dnr and the words
    'did not run', never 'passed'."""
    env = make(tmp_path)
    _summary(env, [], outcome="did_not_run", reason="no ssh to web1")
    _summary(env, [], outcome="passed", reason="all fine")
    _, body = render(env, page_runs.render_list)
    assert body.count('class="outcome-dnr"') == 1
    dnr = body[body.index("outcome-dnr") :]
    assert dnr.startswith('outcome-dnr">did not run</td><td>no ssh to web1')
    assert "passed" in body  # the other row is the passed one
    _, one = render(env, page_runs.render_one, {"n": str(_ids(env)[0])})
    assert 'class="outcome-dnr">did not run' in one and "passed" not in one


def test_run_page_rows_and_changes(tmp_path):
    """decision 0068 r4: /runs/<id> shows that summary's rows and its changes, escaped."""
    env = make(tmp_path)
    env.append(SUMMARY, None, {
        "outcome": "passed", "reason": "r1", "kill_switch": None, "breaker": None,
        "rows": [_row("web1", "examplelib", "wait", "why <b>x</b>")],
        "changes": [{"host": "web1", "tag": "t-42", "outcome": "ok", "all_checks_ran": True}],
    })  # fmt: skip
    status, body = render(env, page_runs.render_one, {"n": str(_ids(env)[0])})
    assert status == 200 and "examplelib" in body and "why &lt;b&gt;x&lt;/b&gt;" in body
    assert "t-42" in body and "all checks ran" in body and "192.0.2" not in body


def test_run_page_non_summary_id_404(tmp_path):
    """decision 0068 r4: an id that is not a run_summary, or is not there, is a 404."""
    env = make(tmp_path)
    _summary(env, [])
    env.append("pause", "web1", {})
    s = env.store()
    other = next(r.id for r in s.ledger() if r.kind != SUMMARY)
    s.close()
    for n in (other, 99999):
        status, body = render(env, page_runs.render_one, {"n": str(n)})
        assert status == 404 and "No such run" in body


def test_run_page_malformed_row_is_cannot_tell_not_404(tmp_path):
    """decision 0068 r6: a summary that exists but is malformed is cannot-tell, never a 404
    and never 'None'."""
    env = make(tmp_path)
    env.append(SUMMARY, None, {"outcome": "passed", "reason": "r", "rows": "nope"})
    env.append(SUMMARY, None, {"outcome": None, "reason": "r", "rows": [], "changes": []})
    bad_changes = {"outcome": "passed", "reason": "r", "rows": [], "changes": ["x"]}
    env.append(SUMMARY, None, bad_changes)
    for n in _ids(env):
        with pytest.raises(CannotTell):
            render(env, page_runs.render_one, {"n": str(n)})
    with pytest.raises(CannotTell):
        render(env, page_runs.render_list)


def test_runs_cannot_tell_on_state_too_old(tmp_path):
    """decision 0068 r6, r7: a DB one migration behind gives 503 with the StateTooOld text and
    no path, through the real open_read_only."""
    env = make(tmp_path)
    _summary(env, [])
    n = _ids(env)[0]  # before the DB is made old: a writable Store would migrate it again
    con = sqlite3.connect(env.state)
    top = con.execute("SELECT max(version) FROM schema_migrations").fetchone()[0]
    con.execute("DELETE FROM schema_migrations WHERE version = ?", (top,))
    con.commit()
    con.close()
    c = app_client(env, tmp_path)
    for path in ("/runs", f"/runs/{n}"):
        r = c.call("GET", path)
        assert r["status"] == 503
        assert "cannot tell: StateTooOld: state DB is at migration" in r["body"]
        assert "run any writing command first" in r["body"]
        assert str(tmp_path) not in r["body"] and "state.db" not in r["body"]


def test_runs_pages_over_the_app(tmp_path):
    """decision 0068 r4: /runs and /runs/<n> are routed; an unknown id is 404."""
    env = make(tmp_path)
    _summary(env, [_row("web1", "examplelib", "wait", "w")], reason="via-app")
    c = app_client(env, tmp_path)
    assert "via-app" in c.call("GET", "/runs")["body"]
    n = _ids(env)[0]
    assert "examplelib" in c.call("GET", f"/runs/{n}")["body"]
    assert c.call("GET", "/runs/99999")["status"] == 404
