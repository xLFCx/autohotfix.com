# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`POST /act/notify_set` (launch review B8; decisions 0060 r2, 0062 r5 and 0069 as amended
2026-12-05): an alert channel added or replaced from /setup as a `global.notify` person proposal,
its secret stored as `notify-<name>.secret` (0600) and never echoed, logged or put in the ledger
or the proposal."""

from __future__ import annotations

import os
import stat
from html.parser import HTMLParser

import pytest

from autohotfix._secret import read_secret_file
from autohotfix.board import _act_notify, page_setup_notify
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


# --- fix round 1 (ruling P27-3): the reviewer's PoCs as regression tests ---------------------

LIVE = {"name": "ops", "kind": "ntfy", "url": "https://old.example", "topic": "ahf", "auth": True}


@pytest.fixture
def live(tmp_path):
    """A live ntfy channel `ops` with its stored secret."""
    from tests.engine.test_run import APP, _doc, _host

    d = _doc([_host("web1", "192.0.2.10", [APP])])
    d["global"]["notify"] = [dict(LIVE)]
    env = make(tmp_path, d)
    c = app_client(env, tmp_path)
    c.ctx.importer = board_app.ImportCfg(env.keys, env.tmp / "kh")
    f = _file(c)
    f.write_bytes(b"old-dummy-secret")
    f.chmod(0o600)
    return env, c, f


CHANGED = BLANK | {"name": "ops", "kind": "ntfy", "url": "https://new.example", "topic": "ahf",
                   "auth": "yes"}  # fmt: skip


def test_a_secret_with_a_change_of_a_live_channel_is_refused_and_writes_nothing(live):
    """I1: the new secret would go live to the OLD approved receiver before approval; refused,
    nothing written (no proposal, no file change, no row)."""
    env, c, f = live
    st = os.lstat(f)
    msg = _msg(c, _post(c, CHANGED, secret="new-dummy-secret"))
    assert msg.startswith("refused: ") and "approve the change first" in msg
    assert _props(env) == [] and f.read_bytes() == b"old-dummy-secret"
    assert os.lstat(f).st_mtime_ns == st.st_mtime_ns and env.rows(_act_notify.KIND) == []


def test_change_then_reject_leaves_the_live_secret_byte_identical(live):
    """I1: a change of a live channel without a secret keeps the stored one; rejecting the
    proposal leaves the live channel and its secret exactly as they were."""
    env, c, f = live
    msg = _msg(c, _post(c, CHANGED, secret=""))
    assert msg.startswith("done: alert channel ops: proposal #")
    (p,) = _props(env)
    assert f.read_bytes() == b"old-dummy-secret"
    _msg(c, _ppost(c, "proposals_reject", [p.id]))
    assert load_live(env.cfg)[1].global_.notify[0].url == "https://old.example"
    assert f.read_bytes() == b"old-dummy-secret"


def test_rotation_only_of_an_unchanged_live_channel_still_works(live):
    env, c, f = live
    unchanged = CHANGED | {"url": "https://old.example"}
    assert _msg(c, _post(c, unchanged, secret="rotated-dummy")) == (
        "done: alert channel ops: its secret is stored"
    )
    assert f.read_bytes() == b"rotated-dummy" and _props(env) == []


def test_a_stored_secret_is_never_reused_for_a_name_that_is_not_live(live):
    """M1: a rejected channel's file stays on disk; a later receiver under the same name must
    be given its own secret (the old receiver's token never goes to a new one)."""
    env, c, _ = live
    hook = BLANK | {"name": "new1", "kind": "webhook", "url": "https://a.example/h", "auth": "yes"}
    _msg(c, _post(c, hook, secret="dummy-secret-for-a"))
    (p,) = _props(env)
    _msg(c, _ppost(c, "proposals_reject", [p.id]))
    msg = _msg(c, _post(c, hook | {"url": "https://b.example/h"}, secret=""))
    assert msg.startswith("refused: ") and "channel new1 needs a secret" in msg
    assert _props(env) == []
    assert _file(c, "new1").read_bytes() == b"dummy-secret-for-a"  # documented leftover


# --- G4 re-review parked minors (p27 G5 H) -----------------------------------------------------


def test_a_case_only_rename_of_a_live_channel_is_refused(live):
    """N1: `Ops` for the live `ops` would read another file (`notify-Ops.secret`, maybe a
    leftover) after approval; a case-only rename is refused, with or without a secret."""
    env, c, f = live
    leftover = _file(c, "Ops")
    leftover.write_bytes(b"leftover-dummy")
    leftover.chmod(0o600)
    for secret in ("", "new-dummy-secret"):
        msg = _msg(c, _post(c, CHANGED | {"name": "Ops"}, secret=secret))
        assert msg.startswith("refused: ") and _act_notify.CASE_ONLY.format("Ops", "ops") in msg
    assert _props(env) == [] and env.rows(_act_notify.KIND) == []
    assert f.read_bytes() == b"old-dummy-secret" and leftover.read_bytes() == b"leftover-dummy"


def test_a_changed_live_channel_keeping_its_stored_secret_says_so(live):
    """N2: the stored secret stays in use for the new settings after approval: the message says
    to enter the receiver's secret once approved, or to use a new name."""
    _env, c, _f = live
    msg = _msg(c, _post(c, CHANGED, secret=""))
    assert msg.startswith("done: alert channel ops: proposal #")
    assert _act_notify.KEPT_SECRET in msg


class _FormFields(HTMLParser):
    """What a browser submits for the add form untouched: each text input empty, each select
    its first option (a select never submits nothing)."""

    def __init__(self):
        super().__init__()
        self.fields: dict[str, str] = {}
        self._select: str | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "input" and a.get("type") not in ("hidden", "password") and "name" in a:
            self.fields[a["name"]] = ""
        elif tag == "select":
            self._select = a["name"]
        elif tag == "option" and self._select is not None and self._select not in self.fields:
            self.fields[self._select] = a["value"]

    def handle_endtag(self, tag):
        if tag == "select":
            self._select = None


def _as_rendered(**typed):
    p = _FormFields()
    p.feed(page_setup_notify.add_form("x"))
    assert {"kind", "auth", "tls"} <= p.fields.keys()  # the form still has its selects
    return {k: v for k, v in p.fields.items() if k not in ("by", "reason")} | typed


@pytest.mark.parametrize(
    "typed, secret, want",
    [
        ({"name": "ops", "kind": "ntfy", "url": "https://ntfy.example", "topic": "ahf",
          "auth": "yes"}, SECRET, {"name": "ops", "kind": "ntfy", "url": "https://ntfy.example",
                                   "topic": "ahf", "auth": True}),
        ({"name": "hook", "kind": "webhook", "url": "https://h.example/ahf"}, None,
         {"name": "hook", "kind": "webhook", "url": "https://h.example/ahf", "auth": False}),
        ({"name": "mail", "kind": "email", "smtp_host": "mail.example", "user": "alerts",
          "from": "ahf@example.com", "to": "op@example.com"}, SECRET,
         {"name": "mail", "kind": "email", "smtp_host": "mail.example", "tls": "starttls",
          "user": "alerts", "from": "ahf@example.com", "to": ["op@example.com"]}),
    ],
)  # fmt: skip
def test_every_kind_can_be_added_from_the_form_as_a_browser_sends_it(board, typed, secret, want):
    """The 0.1.3 lab bug: the browser always sends the `auth` and `tls` selects, so a channel
    whose kind does not use one of them was refused (400 "tls" / "auth") and no channel could be
    added from a browser at all. A select a kind does not use is ignored, never a 400."""
    env, c = board
    r = _post(c, _as_rendered(**typed), secret=secret)
    assert r["status"] == 303 and "proposal #" in _msg(c, r)
    (p,) = _props(env)
    assert p.value == [want]


def test_a_typed_field_the_kind_does_not_use_is_still_refused(board):
    """Only the selects are forgiven: text a person typed into a field the kind ignores
    (an SMTP host on an ntfy channel) is still a 400 naming it."""
    env, c = board
    r = _post(c, _as_rendered(name="ops", kind="ntfy", url="https://ntfy.example", topic="ahf",
                              smtp_host="mail.example"), secret=None)  # fmt: skip
    assert r["status"] == 400 and "smtp_host" in r["body"] and not _props(env)


def test_a_bad_value_in_an_unused_select_is_still_refused(board):
    """Ignored means a value the form offers: anything else is not what a browser sends."""
    env, c = board
    r = _post(c, BLANK | {"name": "hook", "kind": "webhook", "url": "https://h.example/a",
                          "tls": "bogus"}, secret=None)  # fmt: skip
    assert r["status"] == 400 and "tls" in r["body"] and not _props(env)
