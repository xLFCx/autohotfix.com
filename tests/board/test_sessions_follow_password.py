# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Sessions end when the admin password changes or goes (decisions 0078 r2, 0067 r4)."""

from __future__ import annotations

from autohotfix.board import auth
from tests.board.test_app import PW, authed, client, clock, ctx, hdr, reads  # noqa: F401

NEW_PW = "another-correct-horse-example"


def _still_in(c) -> bool:
    r = c.call("GET", "/")
    return r["status"] == 200


def test_reset_ends_live_sessions(authed, ctx):  # noqa: F811
    assert _still_in(authed)
    path = ctx.secrets_dir / auth.PASSWORD_FILE
    path.write_text(auth.hash_password(NEW_PW) + "\n")
    path.chmod(0o600)
    r = authed.call("GET", "/")
    assert r["status"] == 303 and hdr(r, "Location") == ["/login"]
    # the dropped session stays dropped, even if the old password line returns
    path.write_text(auth.hash_password(PW) + "\n")
    path.chmod(0o600)
    assert authed.call("GET", "/")["status"] == 303


def test_passwd_change_ends_sessions(authed, ctx):  # noqa: F811
    auth.write_password(ctx.secrets_dir, NEW_PW)
    r = authed.call("GET", "/")
    assert r["status"] == 303 and hdr(r, "Location") == ["/login"]


def test_same_password_keeps_sessions(authed, ctx):  # noqa: F811
    path = ctx.secrets_dir / auth.PASSWORD_FILE
    line = path.read_text()
    path.write_text(line)
    path.chmod(0o600)
    assert _still_in(authed)


def test_stamp_is_a_hash_of_the_line_and_never_the_line():
    line = auth.hash_password(PW)
    s = auth.password_stamp(line)
    assert len(s) == 16 and int(s, 16) >= 0
    assert s == auth.password_stamp(line) and line not in s
    assert s != auth.password_stamp(auth.hash_password(PW))  # new salt, new line


def test_sessions_get_with_stamp(clock):  # noqa: F811
    s = auth.Sessions(clock)
    tok = s.login(True, "tunnel", stamp="aaaa")
    assert s.get(tok, "aaaa") is not None
    assert s.get(tok) is not None  # no stamp given: not checked
    assert s.get(tok, "bbbb") is None
    assert s.get(tok) is None  # the mismatch dropped it
