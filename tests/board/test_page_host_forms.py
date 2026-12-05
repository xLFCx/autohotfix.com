# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The onboarding forms on a host's page and the Alert channels section of /setup (launch review
B8; decision 0068 as amended 2026-12-05): plain POST forms (no script), every machine field
through `attr`, configured text redacted and never put back into an input."""

from __future__ import annotations

import re

from autohotfix.board import app as board_app
from autohotfix.board._act_onboard import WATCH_TEXT
from tests.board._pages_env import app_client, make
from tests.board.test_act import _msg
from tests.board.test_act_hostrun import _post
from tests.board.test_act_onboard import CHAN, _doc_bare
from tests.engine.test_run import UNIT
from tests.test_cli_revert import SNAP, R

FORM = re.compile(r'<form class="act" method="post" action="/act/([a-z_]+)">')


def _client(env, tmp_path, flags=True):
    c = app_client(env, tmp_path)
    if flags:
        c.ctx.importer = board_app.ImportCfg(env.keys, env.tmp / "kh")
    c.ctx.background = lambda fn: fn()
    return c


def test_host_page_has_the_unit_reboot_and_watch_forms(tmp_path):
    env = make(tmp_path, _doc_bare())
    c = _client(env, tmp_path)
    body = c.call("GET", "/hosts/web1")["body"]
    names = FORM.findall(body)
    assert {"unit_set", "reboot_policy", "watch_set", "reboot_now"} <= set(names)
    assert "<script" not in body.lower()
    assert f'name="unit" value="{UNIT}"' in body
    assert "none: a restart or drain is refused" in body  # the missing precheck says so
    assert WATCH_TEXT.split(" (")[0].split(", ")[0] in body
    assert 'name="watch" value="off"' in body  # the loader's default is on: the button turns off
    # the configured precheck/command is never an input value
    assert 'name="check_cmd" type="text"' in body and 'name="check_cmd" value' not in body


def test_configured_text_is_redacted_not_echoed(tmp_path):
    """A health URL with the host's address shows the address redacted (0068 r7)."""
    d = _doc_bare()
    d["hosts"][0]["units"][0]["health"] = [{"url": "http://192.0.2.10:8080/h", "expect": 200}]
    env = make(tmp_path, d)
    body = _client(env, tmp_path).call("GET", "/hosts/web1")["body"]
    assert "192.0.2.10" not in body


def test_reboot_button_needs_the_serve_flags_and_an_approved_host(tmp_path):
    env = make(tmp_path, _doc_bare())
    body = _client(env, tmp_path, flags=False).call("GET", "/hosts/web1")["body"]
    assert "reboot_now" not in FORM.findall(body) and "credential forms" in body
    d = _doc_bare()
    d["hosts"][0]["reboot"] = "never"
    (tmp_path / "n").mkdir()
    env = make(tmp_path / "n", d)
    body = _client(env, tmp_path / "n").call("GET", "/hosts/web1")["body"]
    assert "reboot_now" not in FORM.findall(body) and "has reboot: never" in body


def test_snapshot_shows_what_is_lost_and_its_revert_form(tmp_path, monkeypatch):
    """0027: the page names what reverting loses; the form wants the typed name."""
    (tmp_path / "r").mkdir()
    r = R(tmp_path / "r", monkeypatch)
    c = _client(r.env, tmp_path)
    assert "no snapshot of this host can be reverted to" in c.call("GET", "/hosts/web1")["body"]
    r.net()
    body = c.call("GET", "/hosts/web1")["body"]
    assert "revert" in FORM.findall(body) and f'name="snapshot" value="{SNAP}"' in body
    assert "everything written on web1 since" in body
    assert 'name="confirm" type="text"' in body
    msg = _msg(c, _post(c, "revert", host="web1", snapshot=SNAP, confirm=SNAP, unreachable="no",
                        back="/hosts/web1"))  # fmt: skip
    assert msg.startswith(f"revert web1 to {SNAP}: done")


def test_setup_lists_channels_with_secret_state_and_their_buttons(tmp_path):
    env = make(tmp_path, _doc_bare())
    c = _client(env, tmp_path)
    body = c.call("GET", "/setup")["body"]
    assert "<h2>Alert channels</h2>" in body
    assert "<td>ops</td><td>webhook</td><td>not needed</td>" in body
    assert {"notify_test", "notify_remove"} <= set(FORM.findall(body))
    assert '<form class="act" method="post" action="/act/notify_set">' in body
    assert CHAN["url"] not in body  # a channel's target is not shown
    assert "<script" not in body.lower()
    c.ctx.importer = None
    body = c.call("GET", "/setup")["body"]
    assert "Alert channels" not in body  # flags off: /setup unchanged
