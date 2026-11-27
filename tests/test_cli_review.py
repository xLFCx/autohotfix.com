# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""needs-human and breaker subcommands (decisions 0023-0025, 0011)."""

from __future__ import annotations

import json

import pytest

from autohotfix import cli
from autohotfix.state.store import Store
from tests.test_cli import NOW, TREE, _run, env  # noqa: F401 - the shared lane fixture

WHO = ("--by", "op", "--reason", "verified")


def _cmd(env, capsys, *args):  # noqa: F811
    code = cli.main([*args[:2], "--state", str(env.state), *args[2:]])
    out, err = capsys.readouterr()
    return code, out, err


def _seed(env, n=1, host="web1"):  # noqa: F811
    s = Store(env.state)
    try:
        for i in range(n):
            s.ledger_append("change_started", host, {"host": host, "tag": f"t{i}", "tree": TREE})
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
    assert code == 0 and [(x["tag"], x["tree"]) for x in json.loads(out)] == [("t0", TREE)]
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


def _b(env, capsys, action, *extra):  # noqa: F811
    return _cmd(env, capsys, "breaker", action, "--config-dir", str(env.cfg), *extra)


def test_breaker_needs_the_thresholds(env, capsys):  # noqa: F811
    _seed(env, n=3)
    before = _kinds(env)
    for args in (("status",), ("resume", *WHO)):
        with pytest.raises(SystemExit) as e:  # the parser refuses: exit 2, before any row
            _cmd(env, capsys, "breaker", *args)
        assert e.value.code == 2
    assert _kinds(env) == before


def test_breaker_bad_config_dir_is_exit_2_and_writes_nothing(env, capsys):  # noqa: F811
    before = _kinds(env)
    bad = ("--config-dir", str(env.tmp / "nope"))
    assert _cmd(env, capsys, "breaker", "status", *bad)[0] == 2
    assert _cmd(env, capsys, "breaker", "resume", *bad, *WHO)[0] == 2
    assert _kinds(env) == before


def test_breaker_resume_when_not_tripped_is_exit_2(env, capsys):  # noqa: F811
    before = _kinds(env)
    assert _b(env, capsys, "resume", *WHO)[0] == 2
    assert _kinds(env) == before
    assert json.loads(_b(env, capsys, "status")[1])["set"] is False


def test_unrecorded_window_trip_shows_and_resumes(env, capsys):  # noqa: F811
    _seed(env, n=3)
    assert "breaker_tripped" not in _kinds(env)
    st = json.loads(_b(env, capsys, "status")[1])
    assert st["set"] is True and st["by"] == "breaker"
    assert _b(env, capsys, "resume", *WHO)[0] == 0
    assert "breaker_resume" in _kinds(env)
    assert json.loads(_b(env, capsys, "status")[1])["set"] is False


def test_real_lane_apply_row_names_its_tree(env, capsys):  # noqa: F811
    assert _run(env, capsys)[0] == 0
    (row,) = env.rows()
    assert row.kind == "change_pip" and row.payload["tree"] == TREE


def test_ack_closes_a_lost_safety_net_row(env, capsys):  # noqa: F811
    """decision 0048 ruling J: `needs-human ack` also accepts the tag of a safety_net_lost
    row (its net cannot be removed by the appliance), so a person can close that row."""
    s = Store(env.state)
    try:
        s.ledger_append("safety_net_lost", "web1", {"host": "web1", "tag": "t7", "ref": "x"})
    finally:
        s.close()
    code, out, _ = _cmd(env, capsys, "needs-human", "ack", "--host", "web1", "--tag", "t7", *WHO)
    assert code == 0
    assert _kinds(env)[-1] == "needs_human_ack"
    # the output says the ack closes more than the lost row: any open needs-human of the tag
    note = json.loads(out)["note"]
    assert "safety_net_lost" in note and "any open needs-human result of tag t7" in note


def test_ack_releases_a_host_parked_by_a_backup_found_nowhere(env, capsys):  # noqa: F811
    """ruling U: a host whose last backup net was incomplete-pruned with found 0 refuses
    backups until `needs-human ack` of that tag; the ack is accepted and says so."""
    s = Store(env.state)
    try:
        s.ledger_append("safety_net", "web1", {"host": "web1", "tag": "t8", "kind": "backup",
                                               "ref": "notes:autohotfix t8", "where": "pbs1"})  # fmt: skip
        s.ledger_append("safety_net_pruned", "web1", {"host": "web1", "tag": "t8",
                                                      "kind": "backup", "reason": "incomplete",
                                                      "found": 0})  # fmt: skip
    finally:
        s.close()
    code, out, _ = _cmd(env, capsys, "needs-human", "ack", "--host", "web1", "--tag", "t8", *WHO)
    assert code == 0 and "backup" in json.loads(out)["note"]
    assert _kinds(env)[-1] == "needs_human_ack"
    code, _, err = _cmd(env, capsys, "needs-human", "ack", "--host", "web1", "--tag", "t9", *WHO)
    assert code == 2 and "no open needs-human" in err
