# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Home page (decision 0068 r2, r7): sections, closing commands, cannot-tell, escaping."""

from __future__ import annotations

import re

import pytest

from autohotfix import _commands
from autohotfix.board import page_home
from autohotfix.board.app import CannotTell
from autohotfix.notify.alerts import breaker, hold, kill, needs_human
from autohotfix.state.controls import KILL_SET, PAUSE
from autohotfix.state.holds import HOLD
from tests.board._pages_env import app_client, make, render
from tests.engine.test_run import _doc, _host
from tests.test_cli_explain import _row, _summary

CHANGE = {"tag": "t1", "outcome": "failed", "all_checks_ran": True, "tree": "/srv/app"}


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


def _without_csrf(body):
    """The body with every CSRF token value removed: a random token could contain "None"."""
    for token in set(re.findall(r'name="csrf" value="([^"]*)"', body)) | {"tok"}:
        body = body.replace(token, "")
    return body


def _cannot_tell(env, tmp_path, path):
    r = app_client(env, tmp_path).call("GET", path)
    assert r["status"] == 503 and "cannot tell" in r["body"] and "<table" not in r["body"]
    assert "None" not in _without_csrf(r["body"])


@pytest.mark.parametrize("payload", [{"rows": []}, {"outcome": "passed", "rows": []}])
def test_home_run_summary_without_outcome_or_reason_cannot_tell(tmp_path, payload):
    """decision 0068 r6: a run_summary with no outcome or no reason is 503, not 'None: None'."""
    env = make(tmp_path)
    env.append("run_summary", None, payload | {"changes": []})
    _cannot_tell(env, tmp_path, "/")


@pytest.mark.parametrize("bad", [5, "CVE-2099-0001"])
def test_bad_vulns_cannot_tell_on_home_and_host(tmp_path, bad):
    """decision 0068 r6: vulns that is not a list of strings is 503 on / and /hosts/web1."""
    env = make(tmp_path)
    _summary(env, [_row("web1", "examplelib", "refused", "w") | {"vulns": bad}])
    c = app_client(env, tmp_path)
    for path in ("/", "/hosts/web1"):
        r = c.call("GET", path)
        assert r["status"] == 503 and "cannot tell" in r["body"] and "<table" not in r["body"]


def test_needs_you_rows_show_closing_command(tmp_path):
    """decision 0068 r2: a needs_human row with a change tag shows the ack command; the other
    Needs-you statuses point at explain."""
    env = make(tmp_path)
    row = _row("web1", "examplelib", "needs_human", "change t9 rolled_back")
    _summary(env, [row, _row("web2", "examplecore", "refused", "why-r")])
    env.append("run_summary", None, {"outcome": "passed", "reason": "ok", "rows": [row,
        _row("web2", "examplecore", "refused", "why-r")],
        "changes": [{"host": "web1", "tag": "t9", "outcome": "rolled_back",
                     "all_checks_ran": True}]})  # fmt: skip
    body = _home(env).replace("&lt;", "<").replace("&gt;", ">")
    assert _commands.needs_human_ack("web1", "t9") in body
    assert "see `autohotfix explain" in body.replace("&#x27;", "'")


def test_home_last_run_outcome_shape_matches_runs(tmp_path):
    """plan 12 I2: "PASSED" is 503 on Home as on /runs, never a 200 with an unknown outcome."""
    env = make(tmp_path)
    env.append("run_summary", None, {"outcome": "PASSED", "reason": "r", "rows": [], "changes": []})
    c = app_client(env, tmp_path)
    assert c.call("GET", "/")["status"] == 503 and c.call("GET", "/runs")["status"] == 503


@pytest.mark.parametrize(
    "payload",
    [
        {"tag": "t1", "outcome": "passed", "all_checks_ran": None},
        {"tag": "t1", "outcome": "PASSED", "all_checks_ran": True},
        {"tag": "", "outcome": "passed", "all_checks_ran": True},
        {"tag": "t1", "outcome": "passed", "all_checks_ran": "yes"},
    ],
)
def test_home_unshaped_applied_row_cannot_tell(tmp_path, payload):
    """plan 12 I2: an Applied row not shaped as the engine writes it is 503, not "passed ... None"."""
    env = make(tmp_path)
    env.append("change_pip", "web1", payload)
    _cannot_tell(env, tmp_path, "/")


def test_home_applied_refusal_without_tag_shows_blank_tag(tmp_path):
    """The `lane` command records a refusal before any tag exists: Home reads it (no "None")."""
    env = make(tmp_path)
    env.append("change_pip", "web1", {"outcome": "did_not_run", "all_checks_ran": False})
    body = _home(env)
    assert "did_not_run" in body and "None" not in _without_csrf(body)


def test_home_non_dict_ledger_payload_is_503_not_500(tmp_path):
    """plan 12 M1: a change row whose payload is a list is cannot-tell on /, /hosts, /hosts/web1."""
    env = make(tmp_path)
    env.append("change_pip", "web1", [1, 2])
    c = app_client(env, tmp_path)
    for path in ("/", "/hosts", "/hosts/web1"):
        r = c.call("GET", path)
        assert r["status"] == 503 and "cannot tell" in r["body"], path


def test_home_unknown_row_status_is_503_not_missing(tmp_path):
    """plan 12 M2: a row with a status the engine does not write is not dropped from Home."""
    env = make(tmp_path)
    _summary(env, [_row("web1", "examplelib", "needs-you", "why-x")])
    _cannot_tell(env, tmp_path, "/")


def test_home_did_not_run_lists_every_host(tmp_path):
    """decision 0068 r2 amended, 0021: web1 and web2 both did not run; both are listed with why."""
    env = make(tmp_path)
    _summary(env, [_row("web1", "examplelib", "did_not_run", "why-web1-unreachable"),
                   _row("web2", "examplelib", "did_not_run", "why-web2-locked")])  # fmt: skip
    body = _home(env)
    sect = body[body.index("Did not run</h2>") : body.index("Automatic</h2>")]
    for s in ("web1", "web2", "why-web1-unreachable", "why-web2-locked"):
        assert s in sect


def test_lock_busy_listed(tmp_path):
    """decision 0068 r2 amended: a lock_busy row sits in Did not run, not in Automatic."""
    env = make(tmp_path)
    _summary(env, [_row("web1", "examplelib", "lock_busy", "why-lock-busy")])
    body = _home(env)
    assert (
        body.index("Did not run</h2>") < body.index("why-lock-busy") < body.index("Automatic</h2>")
    )


def test_did_not_run_section_between_needs_you_and_automatic(tmp_path):
    """decision 0068 r2 amended: the order is Needs you, Did not run, Automatic; an empty
    section still shows, with none (0021: empty never reads as missing)."""
    env = make(tmp_path)
    body = _home(env)
    a, b, c = (body.index(f"{h}</h2>") for h in ("Needs you", "Did not run", "Automatic"))
    assert a < b < c
    assert "<p>none</p>" in body[b:c]


def test_rows_show_tree(tmp_path):
    """0068 r7, 0069: two did-not-run rows for one host and package on trees `apt` and
    `/srv/site` are both visible and distinct, on Home and on /hosts/web1."""
    env = make(tmp_path)
    one = _row("web1", "examplelib", "did_not_run", "why-apt") | {"tree": "apt"}
    two = _row("web1", "examplelib", "did_not_run", "why-site") | {"tree": "/srv/site"}
    _summary(env, [one, two], "did_not_run", "no-conn")
    c = app_client(env, tmp_path)  # through the app: the request's redaction is on
    sect = c.call("GET", "/")["body"]
    sect = sect[sect.index("Did not run</h2>") : sect.index("Automatic</h2>")]
    r = c.call("GET", "/hosts/web1")
    assert r["status"] == 200
    host = r["body"]
    for body in (sect, host):
        assert "<th>tree</th>" in body
        assert "<td>apt</td>" in body and "<td>/srv/site</td>" in body
        assert body.index("<th>host</th>") < body.index("<th>tree</th>") < body.index("<th>package")


def test_did_not_run_why_redacted(tmp_path):
    """0068 r7, 0021: an address planted in a did-not-run why is absent from the page."""
    env = make(tmp_path)
    _summary(env, [_row("web1", "examplelib", "did_not_run", "ssh to 192.0.2.10 failed")])
    body = app_client(env, tmp_path).call("GET", "/")["body"]
    assert "192.0.2.10" not in body and "ssh to" in body and "address of web1" in body


@pytest.mark.parametrize("bad", [{"why": ""}, {"tree": None}, {"status": "did_not_runs"}])
def test_malformed_did_not_run_row_503(tmp_path, bad):
    """0068 r6, 0021: a did-not-run row not shaped as the engine writes it is 503."""
    env = make(tmp_path)
    _summary(env, [_row("web1", "examplelib", "did_not_run", "w") | bad])
    _cannot_tell(env, tmp_path, "/")


def test_did_not_run_rows_absent_from_automatic(tmp_path):
    """0068 r2, 0021: a did_not_run and a lock_busy row are listed once, in Did not run, and
    never in Automatic."""
    env = make(tmp_path)
    _summary(env, [_row("web1", "examplelib", "did_not_run", "why-dnr"),
                   _row("web2", "examplelib", "lock_busy", "why-busy"),
                   _row("web2", "examplecore", "wait", "why-wait")])  # fmt: skip
    body = _home(env)
    auto = body[body.index("Automatic</h2>") : body.index("Applied in")]
    assert "why-wait" in auto and "why-dnr" not in auto and "why-busy" not in auto
    assert body.count("why-dnr") == 1 and body.count("why-busy") == 1


def test_configured_tree_under_state_dir_not_rewritten(tmp_path):
    """0068 r7 N2: a tree the operator configured under the state dir shows as it is in the
    tree column (the default redactor keeps the directory), on Home and /hosts/web1."""
    tree = str(tmp_path / "e" / "site")  # make() puts the state file in tmp_path / "e"
    env = make(tmp_path, _doc([_host("web1", "192.0.2.10", [tree])]))
    _summary(env, [_row("web1", "examplelib", "wait", "w") | {"tree": tree}])
    c = app_client(env, tmp_path)
    for path in ("/", "/hosts/web1"):
        assert f"<td>{tree}</td>" in c.call("GET", path)["body"], path
