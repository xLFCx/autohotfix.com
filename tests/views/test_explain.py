# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`views.explain.explain_data`: the one source of `autohotfix explain` and the board's pages
(decisions 0045, 0068). No host, no network."""

from __future__ import annotations

import json

import pytest

from autohotfix import cli
from autohotfix.config import load_live
from autohotfix.state.controls import KILL_SET, ControlUnreadable
from autohotfix.views.explain import explain_data
from tests.engine.test_run import NOW
from tests.test_cli_explain import ROWS, _env, _row, _summary


@pytest.fixture(autouse=True)
def _now(monkeypatch):
    monkeypatch.setattr(cli, "_now", lambda: NOW)


@pytest.mark.parametrize(
    ("args", "kw"),
    [
        ((), {}),
        (("--host", "web2"), {"host": "web2"}),
        (("--name", "other-pkg"), {"name": "other-pkg"}),
        (("--host", "web1", "--name", "examplepkg"), {"host": "web1", "name": "examplepkg"}),
    ],
)
def test_explain_output_byte_identical(tmp_path, capsys, args, kw):
    """decision 0045: the CLI prints exactly `json.dumps(explain_data(...), sort_keys=True)`."""
    env = _env(tmp_path)
    _summary(env, ROWS)
    code = cli.main(["explain", "--config-dir", str(env.cfg), "--state", str(env.state), *args])
    out = capsys.readouterr().out
    assert code == 0
    cfg = load_live(env.cfg)[1]
    store = env.store()
    try:
        data = explain_data(cfg, store, NOW, **kw)
    finally:
        store.close()
    assert out == json.dumps(data, sort_keys=True) + "\n"
    assert data["rows"]


def test_explain_data_no_run_yet(tmp_path):
    """decision 0045: no run: last_run None and rows []."""
    env = _env(tmp_path)
    store = env.store()
    try:
        data = explain_data(load_live(env.cfg)[1], store, NOW)
    finally:
        store.close()
    assert data["last_run"] is None and data["rows"] == []


def test_explain_data_bad_row_raises(tmp_path):
    """decision 0045: a summary row without a why is cannot-tell, never skipped."""
    env = _env(tmp_path)
    _summary(env, [_row("web1", "examplepkg", "wait", "  ")])
    store = env.store()
    try:
        with pytest.raises(ValueError):
            explain_data(load_live(env.cfg)[1], store, NOW)
    finally:
        store.close()


def test_explain_data_unreadable_control_raises(tmp_path):
    """decision 0045: an unreadable control row raises."""
    env = _env(tmp_path)
    env.append(KILL_SET, None, {"by": 5})
    store = env.store()
    try:
        with pytest.raises(ControlUnreadable):
            explain_data(load_live(env.cfg)[1], store, NOW)
    finally:
        store.close()
