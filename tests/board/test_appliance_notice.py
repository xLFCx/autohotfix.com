# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The appliance notice strip (decision 0078 r8): only when the board was given a status file."""

from __future__ import annotations

import json

from autohotfix.board import app as board_app
from autohotfix.board import auth
from tests.board._pages_env import NOW, PW, Client


def _ctx(tmp_path, status):
    sdir = tmp_path / "secrets"
    sdir.mkdir(mode=0o700)
    auth.write_password(sdir, PW)
    return board_app.BoardCtx(
        tmp_path / "cfg",
        tmp_path / "s.db",
        sdir,
        lambda: NOW,
        auth.Sessions(lambda: NOW),
        appliance_status=status,
    )


def _put(tmp_path, doc):
    p = tmp_path / "patch.json"
    p.write_text(doc if isinstance(doc, str) else json.dumps(doc))
    return p


def _page(ctx):
    c = Client(ctx)
    c.login()
    return c.call("GET", "/hosts")["body"]


def test_notice_shown_when_failed(tmp_path):
    p = _put(tmp_path, {"outcome": "failed", "reason": "nginx -t: bad", "at": "2026-12-04T03:40"})
    body = _page(_ctx(tmp_path, p))
    assert "Appliance OS update failed 2026-12-04T03:40: nginx -t: bad" in body


def test_notice_shown_when_reboot_needed(tmp_path):
    p = _put(tmp_path, {"outcome": "passed", "reboot_needed": True, "at": "x"})
    body = _page(_ctx(tmp_path, p))
    assert (
        "Appliance needs a reboot for a kernel update (use [P] on the console, then start the VM)."
        in body
    )


def test_no_notice_when_all_fine(tmp_path):
    p = _put(tmp_path, {"outcome": "passed", "reboot_needed": False})
    assert "Appliance " not in _page(_ctx(tmp_path, p))


def test_no_notice_without_file(tmp_path):
    assert "Appliance " not in _page(_ctx(tmp_path, tmp_path / "absent.json"))


def test_no_notice_when_not_an_appliance(tmp_path):
    _put(tmp_path, {"outcome": "failed", "reason": "x", "at": "y"})
    assert "Appliance " not in _page(_ctx(tmp_path, None))


def test_malformed_json_no_strip_no_500(tmp_path):
    for junk in ("{not json", "[1,2]", '"s"', '{"outcome": "failed", "reason": 5}'):
        p = _put(tmp_path, junk)
        ctx = _ctx_fresh(tmp_path, p)
        c = Client(ctx)
        c.login()
        r = c.call("GET", "/hosts")
        assert r["status"] in (200, 503)  # no state DB here: the 503 page is the baseline
        assert "Appliance " not in r["body"]
        assert "Traceback" not in r["body"]


def _ctx_fresh(tmp_path, p):
    import shutil

    shutil.rmtree(tmp_path / "secrets", ignore_errors=True)
    return _ctx(tmp_path, p)


def test_notice_text_escaped(tmp_path):
    p = _put(tmp_path, {"outcome": "failed", "reason": "<script>alert(1)</script>", "at": "<b>"})
    body = _page(_ctx(tmp_path, p))
    assert "<script>alert(1)</script>" not in body
    assert "&lt;script&gt;" in body and "&lt;b&gt;" in body


def test_notice_on_login_page_too(tmp_path):
    p = _put(tmp_path, {"outcome": "failed", "reason": "r", "at": "t"})
    c = Client(_ctx(tmp_path, p))
    assert "Appliance OS update failed" in c.call("GET", "/login")["body"]


def test_notice_mentions_later_did_not_run(tmp_path):
    doc = {
        "outcome": "failed",
        "reason": "verify: status 502",
        "at": "T1",
        "last_attempt": {"outcome": "did_not_run", "reason": "engine pass running", "at": "T2"},
    }
    body = _page(_ctx(tmp_path, _put(tmp_path, doc)))
    assert "Appliance OS update failed T1: verify: status 502" in body
    assert "did not run T2: engine pass running" in body


def test_notice_goes_through_redaction(tmp_path):
    secret = str(tmp_path / "secrets" / "board-password")
    p = _put(tmp_path, {"outcome": "failed", "reason": f"cannot read {secret}", "at": "t"})
    body = _page(_ctx(tmp_path, p))
    assert "Appliance OS update failed" in body
    assert secret not in body
