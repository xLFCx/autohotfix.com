# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The front certificate's names follow the certificate file (decision 0078 r3, amends 0077 r3):
re-read when the file changes, no restart; a missing file is a 503 on the front only."""

from __future__ import annotations

import pytest

from autohotfix.board import app as board_app
from autohotfix.board import auth, tls
from autohotfix.localrun import SubprocessRunner
from tests.board._pages_env import NOW, PW, Client
from tests.board.test_front_rules import FrontClient
from tests.board.test_tls import needs_openssl

pytestmark = needs_openssl


def _init(sdir, name, replace=False):
    tls.init(sdir, [name], ["192.0.2.7"], 30, replace, SubprocessRunner(), NOW)


def _setup(tmp_path, front_names=None):
    sdir = tmp_path / "secrets"
    sdir.mkdir(mode=0o700)
    auth.write_password(sdir, PW)
    _init(sdir, "a.lan")
    watch = tls.CertWatch(sdir)
    ctx = board_app.BoardCtx(
        tmp_path / "cfg",
        tmp_path / "s.db",
        sdir,
        lambda: NOW,
        auth.Sessions(lambda: NOW),
        front_names=front_names or watch.names,
    )
    return ctx, sdir, watch


def _status(ctx, host):
    return FrontClient(ctx, host=host).call("GET", "/login")["status"]


def test_names_reread_after_replace(tmp_path):
    ctx, sdir, _ = _setup(tmp_path)
    assert _status(ctx, "a.lan") == 200
    _init(sdir, "b.lan", replace=True)
    assert _status(ctx, "b.lan") == 200
    assert _status(ctx, "a.lan") == 421


def test_unchanged_file_not_reread(tmp_path, monkeypatch):
    _, sdir, watch = _setup(tmp_path)
    calls = []
    real = tls.read_cert
    monkeypatch.setattr(tls, "read_cert", lambda d: calls.append(d) or real(d))
    first = watch.names()
    assert watch.names() == first == ("a.lan", "192.0.2.7")
    assert len(calls) == 1
    _init(sdir, "b.lan", replace=True)
    assert watch.names()[0] == "b.lan"
    assert len(calls) == 2


def test_cert_removed_front_503_tunnel_ok(tmp_path):
    ctx, sdir, _ = _setup(tmp_path)
    assert _status(ctx, "a.lan") == 200
    (sdir / tls.CRT_NAME).unlink()
    out = FrontClient(ctx, host="a.lan").call("GET", "/login")
    assert out["status"] == 503
    assert "the front certificate cannot be read" in out["body"]
    assert Client(ctx).call("GET", "/login")["status"] == 200


def test_names_raises_cert_problem_when_missing(tmp_path):
    with pytest.raises(tls.CertProblem):
        tls.CertWatch(tmp_path).names()


def test_tuple_front_names_still_accepted(tmp_path):
    ctx, _, _ = _setup(tmp_path, front_names=("appliance.lan",))
    assert _status(ctx, "appliance.lan") == 200
    assert _status(ctx, "a.lan") == 421
