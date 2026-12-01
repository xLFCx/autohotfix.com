# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The board on a fresh appliance (`autohotfix init`, no config version yet): /setup and /about
render, every other page says "Not set up yet", every action is refused (decision 0073 r11,
decision 0068 r6 amendment). A corrupt config is still "cannot tell"."""

from __future__ import annotations

import re

import pytest

from autohotfix.board import app as board_app
from autohotfix.board import auth
from autohotfix.state.check import check_state
from autohotfix.state.init import init_state
from autohotfix.state.store import Store
from tests.board._pages_env import NOW, PW, Client
from tests.views._setup_data import discovered


class _Fresh:
    def __init__(self, tmp_path):
        self.state, self.cfg = tmp_path / "state.db", tmp_path / "cfg"
        init_state(self.state, "test", self.cfg)
        s = Store(self.state)
        try:
            discovered(s, "192.0.2.5")
        finally:
            s.close()
        sdir = tmp_path / "secrets"
        sdir.mkdir(mode=0o700)
        auth.write_password(sdir, PW)
        ctx = board_app.BoardCtx(
            self.cfg, self.state, sdir, lambda: NOW, auth.Sessions(lambda: NOW)
        )
        self.client = Client(ctx)
        assert self.client.login()["status"] == 303

    def ledger(self) -> list:
        s = Store(self.state)
        try:
            return [(r.id, r.kind) for r in s.ledger()]
        finally:
            s.close()


@pytest.fixture
def fresh(tmp_path):
    return _Fresh(tmp_path)


def test_setup_renders_without_config(fresh):
    """decision 0073: /setup shows discover/import, no hypervisors, no next steps, no names."""
    r = fresh.client.call("GET", "/setup")
    assert r["status"] == 200, r["body"]
    body = r["body"]
    assert "192.0.2.5" in body
    assert "Hypervisors" in body
    nxt = body.split("<h2>Next steps</h2>", 1)
    assert len(nxt) == 1 or "<li>" not in nxt[1]
    assert "Names" not in body
    assert str(fresh.state.parent) not in body  # the paths-only redactor stays active


def test_about_renders_without_config(fresh):
    """decision 0073: /about renders as today."""
    r = fresh.client.call("GET", "/about")
    assert r["status"] == 200, r["body"]
    assert "Outbound destinations" in r["body"]


@pytest.mark.parametrize(
    "path", ["/", "/hosts", "/runs", "/proposals", "/observation", "/hosts/web1", "/runs/1"]
)
def test_other_pages_say_not_set_up(fresh, path):
    """decision 0073: every other page is 200 and points to Setup."""
    r = fresh.client.call("GET", path)
    assert r["status"] == 200, r["body"]
    assert "Not set up yet" in r["body"]
    assert 'href="/setup"' in r["body"]


def test_actions_refused_without_config(fresh):
    """decision 0073: an action is 303 back with the fixed message; nothing is written."""
    c = fresh.client
    before = fresh.ledger()
    csrf = c.ctx.sessions.get(c.cookies["ahf_session"]).csrf
    form = {"csrf": csrf, "by": "alex-example", "reason": "maintenance window", "back": "/"}
    r = c.call("POST", "/act/kill_set", form)
    assert r["status"] == 303
    assert dict(r["headers"])["Location"] == "/"
    page = c.call("GET", "/")
    assert page["status"] == 200
    m = re.search(r'<p class="message" role="status">(.*?)</p>', page["body"])
    assert m and m[1] == board_app.NOT_SET_UP_ACTION == "not set up yet: import a host first"
    assert fresh.ledger() == before


def test_corrupt_config_still_cannot_tell(fresh):
    """decision 0073: only a missing config version is "not set up"; a corrupt one is 503."""
    (fresh.cfg / "v1.json").write_text("{")
    assert fresh.client.call("GET", "/setup")["status"] == 503


def test_state_check_passes_with_no_config(fresh):
    """decision 0073: the pairing check accepts an initialised state with no config version."""
    assert check_state(fresh.state, fresh.cfg, read_only=True) == ""


def test_action_has_version_oserror_takes_cannot_tell_path(fresh, monkeypatch):
    """decision 0073: a config dir has_version cannot list is not "not set up": the normal path
    reports cannot tell and nothing is written."""
    from autohotfix.board import _act

    def broken(d):
        raise PermissionError(13, "Permission denied", str(d))

    monkeypatch.setattr(_act, "has_version", broken)
    c = fresh.client
    before = fresh.ledger()
    csrf = c.ctx.sessions.get(c.cookies["ahf_session"]).csrf
    form = {"csrf": csrf, "by": "alex-example", "reason": "maintenance window", "back": "/"}
    r = c.call("POST", "/act/kill_set", form)
    assert r["status"] == 303
    page = c.call("GET", "/")
    m = re.search(r'<p class="message" role="status">(.*?)</p>', page["body"])
    assert m and m[1].startswith("cannot tell:")
    assert m[1] != board_app.NOT_SET_UP_ACTION
    assert fresh.ledger() == before
