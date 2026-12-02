# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The import form on /setup (decision 0073 r3): only with import flags, only unmasked."""

from __future__ import annotations

import re
import zoneinfo

from autohotfix.board import app as board_app
from autohotfix.board import auth, page_setup, page_setup_import
from tests.board._pages_env import NOW, PW, Client, make
from tests.views._setup_data import SHA, discovered


def _client(env, tmp_path, importer):
    sdir = tmp_path / "secrets"
    sdir.mkdir(mode=0o700)
    auth.write_password(sdir, PW)
    imp = board_app.ImportCfg(tmp_path / "k", tmp_path / "kh") if importer else None
    ctx = board_app.BoardCtx(
        env.cfg, env.state, sdir, lambda: NOW, auth.Sessions(lambda: NOW), importer=imp
    )
    c = Client(ctx)
    assert c.login()["status"] == 303
    return c


def _seed(env):
    s = env.store()
    try:
        discovered(s, "192.0.2.6")
        discovered(s, "192.0.2.10")  # web1's address: already in config
        discovered(s, "192.0.2.7", supported=False)
    finally:
        s.close()


def _get(c, target):
    path, _, q = target.partition("?")
    return c.call("GET", path, headers={"QUERY_STRING": q})["body"]


def test_no_form_without_import_flags(tmp_path):
    env = make(tmp_path)
    _seed(env)
    body = _get(_client(env, tmp_path, False), "/setup")
    assert 'action="/act/import"' not in body and "unmask to import" not in body
    assert "<h2>Discover</h2>" in body


def test_form_lists_unimported_ssh_hosts_with_radio_per_key(tmp_path):
    env = make(tmp_path)
    _seed(env)
    page = _get(_client(env, tmp_path, True), "/setup")
    body = page[page.index('action="/act/import"') :]  # the Inventory form also has `host`
    body = body[: body.index("</form>")]
    assert body.count('name="host"') == 1
    assert 'name="host" value="192.0.2.6"' in body
    assert f'name="fp-192.0.2.6" value="{SHA}"' in body
    assert 'name="fp-192.0.2.10"' not in body and 'name="fp-192.0.2.7"' not in body
    assert "checked" not in body


def test_form_fields(tmp_path):
    env = make(tmp_path)
    _seed(env)
    body = _get(_client(env, tmp_path, True), "/setup")
    form = body[body.index('<form class="act" method="post" action="/act/import">') :]
    assert 'name="user"' in form
    assert 'name="password" type="password" autocomplete="off"' in form
    assert '<textarea name="key"' in form
    assert f'<option value="{page_setup_import.own_zone()}" selected>' in form
    assert 'name="by"' in form and 'name="reason"' in form
    assert re.search(r'name="csrf" value="[^"]+"', form)
    assert 'name="back" value="/setup"' in form
    assert "<script" not in form and "style=" not in form


def test_approve_v1_only_without_config(tmp_path):
    env = make(tmp_path)
    _seed(env)
    assert "approve_v1" not in _get(_client(env, tmp_path, True), "/setup")
    d = {"hosts": [{"addr": "192.0.2.6", "supported": True, "imported_as": None,
                    "keys": [{"type": "ssh-ed25519", "sha256": SHA}]}]}  # fmt: skip

    class V:
        names = None

        def addr(self, a):
            return page_setup.Shown(a)

    out = page_setup_import.form(d, V(), csrf="t", cfg_exists=False, zone="UTC")
    assert 'name="approve_v1" value="yes" required' in out
    assert "I approve the first configuration (v1) with the hosts that import successfully" in out


def test_masked_has_no_form_and_no_address(tmp_path):
    env = make(tmp_path)
    _seed(env)
    body = _get(_client(env, tmp_path, True), "/setup?mask=1")
    assert '<form class="act" method="post" action="/act/import"' not in body
    assert "unmask to import" in body
    assert "192.0.2." not in body


def test_own_zone_is_a_zone():
    assert page_setup_import.own_zone() in zoneinfo.available_timezones() | {"UTC"}


def test_no_radio_is_required_with_two_hosts(tmp_path):
    """A required radio blocks submit per group even for an unticked host (decision 0073)."""
    env = make(tmp_path)
    s = env.store()
    try:
        discovered(s, "192.0.2.6")
        discovered(s, "192.0.2.8")
    finally:
        s.close()
    body = _get(_client(env, tmp_path, True), "/setup")
    assert body.count('type="radio"') == 2
    assert not re.search(r'type="radio"[^>]*required', body)
