# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""needs-human and breaker subcommands (decisions 0023-0025, 0011)."""

from __future__ import annotations

import json

from autohotfix import cli
from autohotfix.state.store import Store
from tests.test_cli import NOW, _run, env  # noqa: F401 - the shared lane fixture

WHO = ("--by", "op", "--reason", "verified")


def _cmd(env, capsys, *args):  # noqa: F811
    code = cli.main([*args[:2], "--state", str(env.state), *args[2:]])
    out, err = capsys.readouterr()
    return code, out, err


def _seed(env, n=1, host="web1"):  # noqa: F811
    s = Store(env.state)
    try:
        for i in range(n):
            s.ledger_append(
                "change_pip", host,
                {"outcome": "failed", "all_checks_ran": True, "mode": "apply", "tag": f"t{i}"},
            )  # fmt: skip
    finally:
        s.close()


def _kinds(env):  # noqa: F811
    s = Store(env.state)
    try:
        return [r.kind for r in s.ledger()]
    finally:
        s.close()


def test_list_then_ack_then_list_empty(env, capsys):  # noqa: F811
    _seed(env)
    code, out, _ = _cmd(env, capsys, "needs-human", "list")
    assert code == 0 and [x["tag"] for x in json.loads(out)] == ["t0"]
    assert _cmd(env, capsys, "needs-human", "ack", "--host", "web1", "--tag", "t0", *WHO)[0] == 0
    assert json.loads(_cmd(env, capsys, "needs-human", "list")[1]) == []


def test_ack_unknown_tag_is_exit_2_and_writes_nothing(env, capsys):  # noqa: F811
    _seed(env)
    before = _kinds(env)
    code, _, err = _cmd(env, capsys, "needs-human", "ack", "--host", "web1", "--tag", "nope", *WHO)
    assert code == 2 and "no open needs-human" in err
    assert _kinds(env) == before


def test_ack_needs_by_and_reason_before_any_row(env, capsys):  # noqa: F811
    _seed(env)
    before = _kinds(env)
    assert _cmd(env, capsys, "needs-human", "ack", "--host", "web1", "--tag", "t0")[0] == 2
    assert _kinds(env) == before


def test_breaker_resume_when_not_tripped_is_exit_2(env, capsys):  # noqa: F811
    before = _kinds(env)
    assert _cmd(env, capsys, "breaker", "resume", *WHO)[0] == 2
    assert _kinds(env) == before
    assert json.loads(_cmd(env, capsys, "breaker", "status")[1])["set"] is False


def test_breaker_status_and_resume_with_config_window(env, capsys):  # noqa: F811
    _seed(env, n=3)
    cfgd = ("--config-dir", str(env.cfg))
    code, out, _ = _cmd(env, capsys, "breaker", "status", *cfgd)
    st = json.loads(out)
    assert code == 0 and st["set"] is True and st["by"] == "breaker"
    assert json.loads(_cmd(env, capsys, "breaker", "status")[1])["set"] is False  # no thresholds
    assert _cmd(env, capsys, "breaker", "resume", *cfgd, *WHO)[0] == 0
    assert "breaker_resume" in _kinds(env)
    assert json.loads(_cmd(env, capsys, "breaker", "status", *cfgd)[1])["set"] is False
