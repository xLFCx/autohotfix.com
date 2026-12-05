# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`POST /act/notify_set` (launch review B8; decisions 0060 r2, 0062 r5 and 0069 as amended
2026-12-05): an alert channel added or replaced from /setup as a `global.notify` person proposal,
its secret stored as `notify-<name>.secret` (0600) and never echoed, logged or put in the ledger
or the proposal."""

from __future__ import annotations

import os
import stat

import pytest

from autohotfix._secret import read_secret_file
from autohotfix.board import _act_notify
from autohotfix.board import app as board_app
from autohotfix.config.write import load_live
from autohotfix.notify import transports
from tests.board._pages_env import app_client, make
from tests.board.test_act import BY, WHY, _csrf, _loc, _msg, _ppost

SECRET = "dummy-secret-for-tests-0001"
BLANK = {f: "" for f in _act_notify.ALL_FIELDS}
NTFY = BLANK | {"name": "ops", "kind": "ntfy", "url": "https://ntfy.example", "topic": "ahf",
                "auth": "yes"}  # fmt: skip
MAIL = BLANK | {"name": "mail", "kind": "email", "smtp_host": "mail.example", "tls": "starttls",
                "user": "alerts", "from": "ahf@example.com",
                "to": "op@example.com, two@example.com"}  # fmt: skip


@pytest.fixture
def board(tmp_path):
    env = make(tmp_path)
    c = app_client(env, tmp_path)
    c.ctx.importer = board_app.ImportCfg(env.keys, env.tmp / "kh")
    return env, c


def _post(c, fields, secret=SECRET, csrf=None):
    form = {"csrf": _csrf(c) if csrf is None else csrf, "by": BY, "reason": WHY} | fields
    if secret is not None:
        form["secret"] = secret
    return c.call("POST", "/act/notify_set", form)


def _props(env):
    s = env.store()
    try:
        return s.open_proposals()
    finally:
        s.close()


def _file(c, name="ops"):
    return c.ctx.secrets_dir / f"notify-{name}.secret"


def test_add_channel_proposes_it_and_stores_the_secret_the_cli_way(board, capfd):
    """B8 point 3: one `global.notify` proposal (no secret in it); the secret file the
    transports read, 0600, exactly the secret; one `notify_channel_set` row without it."""
    env, c = board
    r = _post(c, NTFY)
    assert r["status"] == 303 and _loc(r) == "/setup"
    msg = _msg(c, r)
    assert msg.startswith("done: alert channel ops: proposal #") and "secret is stored" in msg
    (p,) = _props(env)
    assert p.path == "global.notify" and p.host_id is None and p.evidence["via"] == "board"
    assert p.value == [{"name": "ops", "kind": "ntfy", "url": "https://ntfy.example",
                        "topic": "ahf", "auth": True}]  # fmt: skip
    f = _file(c)
    assert stat.S_IMODE(os.lstat(f).st_mode) == 0o600 and f.read_bytes() == SECRET.encode()
    assert read_secret_file(f) == SECRET  # the file passes the secret-file rules (0044)
    (row,) = env.rows(_act_notify.KIND)
    assert row.payload == {"channel": "ops", "kind": "ntfy", "proposal": p.id,
                           "secret": "written", "by": BY, "reason": WHY, "via": "board"}  # fmt: skip
    out, err = capfd.readouterr()
    assert SECRET not in out + err and err.strip().endswith("board: notify_set done")
    s = env.store()
    try:
        dumped = repr([r.payload for r in s.ledger(None)]) + repr(s.open_proposals())
    finally:
        s.close()
    assert SECRET not in dumped
    for page in ("/setup", "/proposals"):
        assert SECRET not in c.call("GET", page)["body"]
    # approved: the channel is live and the transport finds its secret
    assert "config is now version 2" in _msg(c, _ppost(c, "proposals_approve", [p.id], base="1"))
    (ch,) = load_live(env.cfg)[1].global_.notify
    assert transports._read_secret(ch, c.ctx.secrets_dir) == SECRET


def test_email_channel_and_its_secret(board):
    env, c = board
    assert "proposal #" in _msg(c, _post(c, MAIL))
    (p,) = _props(env)
    assert p.value[0]["to"] == ["op@example.com", "two@example.com"]
    assert _file(c, "mail").read_bytes() == SECRET.encode()


def test_replacing_only_the_secret_of_a_configured_channel_needs_no_proposal(board):
    env, c = board
    _msg(c, _post(c, NTFY))
    _msg(c, _ppost(c, "proposals_approve", [_props(env)[0].id], base="1"))
    msg = _msg(c, _post(c, NTFY, secret="dummy-rotated-0002"))
    assert msg == "done: alert channel ops: its secret is stored"
    assert _props(env) == [] and _file(c).read_bytes() == b"dummy-rotated-0002"
    assert env.rows(_act_notify.KIND)[-1].payload["proposal"] is None


@pytest.mark.parametrize(
    ("fields", "secret", "why"),
    [
        (NTFY, "", "channel ops needs a secret: enter it"),
        (NTFY | {"auth": "no"}, "", None),  # needs none: fine without one
    ],
)
def test_secret_needed(board, fields, secret, why):
    env, c = board
    msg = _msg(c, _post(c, fields, secret=secret))
    if why:
        assert why in msg and _props(env) == [] and not _file(c).exists()
    else:
        assert msg.startswith("done:") and not _file(c).exists()


def test_open_notify_proposal_refuses_and_writes_no_secret(board):
    env, c = board
    _msg(c, _post(c, NTFY))
    os.unlink(_file(c))
    msg = _msg(c, _post(c, MAIL))
    assert "a proposal for global.notify is already open" in msg
    assert len(_props(env)) == 1 and not _file(c, "mail").exists()


@pytest.mark.parametrize(
    ("over", "secret", "bad"),
    [
        ({"name": "-x"}, SECRET, "name"),
        ({"kind": "pager"}, SECRET, "kind"),
        ({"url": "http://ntfy.example"}, SECRET, "auth"),  # a secret is never sent over http
        ({"topic": "a b"}, SECRET, "topic"),
        ({"smtp_host": "mail.example"}, SECRET, "smtp_host"),  # not an ntfy field
        ({"auth": "maybe"}, SECRET, "auth"),
        ({"auth": "no"}, SECRET, "secret"),  # a secret this channel never uses
        ({}, "x" * 600, "secret"),
        ({}, "dummy\x01ctl", "secret"),
        ({"by": ""}, SECRET, "by"),
    ],
)
def test_bad_field_is_400_naming_it_and_never_the_secret(board, over, secret, bad):
    env, c = board
    r = _post(c, NTFY | over, secret=secret)
    assert r["status"] == 400 and f"bad request: {bad}" in r["body"]
    assert secret not in r["body"]
    assert _props(env) == [] and not _file(c).exists()


def test_the_secret_input_is_never_prefilled(board):
    _env, c = board
    _msg(c, _post(c, NTFY))
    body = c.call("GET", "/setup")["body"]
    assert 'name="secret" type="password"' in body
    assert SECRET not in body and 'name="secret" type="password" value' not in body
