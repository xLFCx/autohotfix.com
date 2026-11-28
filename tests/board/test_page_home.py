# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Home page (decision 0068 r2, r7): sections, closing commands, cannot-tell, escaping."""

from __future__ import annotations

import pytest

from autohotfix import _commands
from autohotfix.board import page_home
from autohotfix.board.app import CannotTell
from autohotfix.notify.alerts import breaker, hold, kill, needs_human
from autohotfix.state.controls import KILL_SET, PAUSE
from autohotfix.state.holds import HOLD
from tests.board._pages_env import app_client, make, render
from tests.test_cli_explain import _row, _summary

CHANGE = {"tag": "t1", "outcome": "rolled_back", "all_checks_ran": True, "tree": "/srv/app"}


def _home(env):
    status, body = render(env, page_home.render)
    assert status == 200
    return body


def test_home_sections_render_rows(tmp_path):
    """decision 0068 r2: one row per section, each with its why, when and vulnerability ids."""
    env = make(tmp_path)
    vuln = {"vulns": ["GHSA-aaaa-bbbb-cccc", "CVE-2099-0001"]}
    _summary(env, [
        _row("web1", "examplelib", "refused", "why-refused", "when-refused") | vuln,
        _row("web2", "examplecore", "wait", "why-wait", "2026-11-29T09:00:00+00:00"),
    ])  # fmt: skip
    body = _home(env)
    for s in ("examplelib", "why-refused", "when-refused", "GHSA-aaaa-bbbb-cccc", "CVE-2099-0001",
              "examplecore", "why-wait", "2026-11-29T09:00:00+00:00"):  # fmt: skip
        assert s in body
    assert body.index("why-refused") < body.index("Automatic") < body.index("why-wait")


def test_home_needs_human_shows_ack_command(tmp_path):
    """decision 0068 r2: an open needs-human result shows the exact ack command, the string
    the alert names (one shared helper)."""
    env = make(tmp_path)
    env.append("change_pip", "web1", CHANGE)
    cmd = _commands.needs_human_ack("web1", "t1")
    assert cmd in _home(env).replace("&lt;", "<").replace("&gt;", ">")
    s = env.store()
    alert = needs_human(s)["needs_human/web1/t1"]
    s.close()
    assert f"close: {cmd}" in alert.body


def test_home_held_shows_kill_switch_and_pauses(tmp_path):
    """decision 0068 r2: Held lists the kill switch, a hold and a pause, each with who, why,
    until and its closing command."""
    env = make(tmp_path)
    env.append(KILL_SET, None, {"by": "op1", "reason": "kill-why"})
    env.append(HOLD, "web2", {"reason": "hold-why"})
    env.append(
        PAUSE, "web1", {"until": "2026-11-29T00:00:00+00:00", "by": "op2", "reason": "p-why"}
    )
    body = _home(env).replace("&lt;", "<").replace("&gt;", ">")
    for s in ("kill-why", "op1", "hold-why", "p-why", "op2", "2026-11-29T00:00:00+00:00",
              _commands.kill_clear(), _commands.hold_release("web2")):  # fmt: skip
        assert s in body


def test_commands_are_the_alert_strings(tmp_path):
    """decision 0061, 0068 r2: every alert body's close line is the shared helper's string."""
    env = make(tmp_path)
    env.append(KILL_SET, None, {"by": "op1", "reason": "r"})
    env.append(HOLD, "web2", {"reason": "h"})
    env.append("breaker_tripped", None, {"count": 3, "window_h": 24})
    s = env.store()
    try:
        assert f"close: {_commands.kill_clear()}" in kill(s)["kill_switch"].body
        assert f"close: {_commands.hold_release('web2')}" in hold(s)["hold/web2"].body
        assert f"close: {_commands.breaker_resume()}" in breaker(s)["breaker"].body
    finally:
        s.close()
    assert _commands.breaker_resume() in _home(env).replace("&lt;", "<").replace("&gt;", ">")


def test_home_open_alerts_listed(tmp_path):
    """decision 0068 r2: the open alerts are listed with since and priority."""
    env = make(tmp_path)
    env.append(HOLD, "web2", {"reason": "hold-why"})
    body = _home(env)
    assert "autohotfix: hold web2" in body and "high" in body


def test_home_last_run_did_not_run_is_distinct(tmp_path):
    """decision 0068 r4: a did_not_run last run is shown as did_not_run, with its reason."""
    env = make(tmp_path)
    _summary(env, [_row("web1", "examplelib", "did_not_run", "no ssh")], "did_not_run", "no-conn")
    body = _home(env)
    assert 'class="did-not-run"' in body and "did_not_run: no-conn" in body


def test_home_unreadable_control_row_cannot_tell(tmp_path):
    """decision 0068 r6: a control row that cannot be read is 503 with the row id, never a
    clean-looking Home."""
    env = make(tmp_path)
    env.append(KILL_SET, None, {"by": "op1"})  # no reason: unreadable
    c = app_client(env, tmp_path)
    r = c.call("GET", "/")
    assert r["status"] == 503
    assert "cannot tell" in r["body"] and "ControlUnreadable" in r["body"]
    assert "ledger row" in r["body"] and "<table" not in r["body"]
    with pytest.raises(CannotTell) as e:
        render(env, page_home.render)
    assert "ledger row" in str(e.value)


def test_script_in_reason_escaped(tmp_path):
    """decision 0068 r7: markup in a stored reason is shown escaped."""
    env = make(tmp_path)
    _summary(env, [_row("web1", "examplelib", "refused", "<script>alert(1)</script>")])
    body = _home(env)
    assert "<script>" not in body and "&lt;script&gt;" in body


def test_bidi_in_why_made_visible(tmp_path):
    """decision 0068 r7: a direction-changing character in a why is shown as an escape."""
    env = make(tmp_path)
    bidi = chr(0x202E)
    _summary(env, [_row("web1", "examplelib", "refused", f"ok{bidi}gpj.exe")])
    body = _home(env)
    assert bidi not in body and "\\u202e" in body


def test_home_no_address(tmp_path):
    """decision 0068 r7: no host address on Home."""
    env = make(tmp_path)
    _summary(env, [_row("web1", "examplelib", "wait", "w")])
    assert "192.0.2" not in _home(env)
