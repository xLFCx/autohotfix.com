# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""kill / pause subcommands and the lane's use of them (decisions 0033, 0034, 0011)."""

from __future__ import annotations

import json
from datetime import timedelta

import pytest

from autohotfix import cli
from autohotfix.state import controls as c
from autohotfix.state.store import Store
from tests.test_cli import NOW, _run, env  # noqa: F401 - the shared lane fixture

CTRL = ("kill_switch_set", "kill_switch_clear", "host_pause", "host_pause_release")


def _ctl(env, capsys, *args):  # noqa: F811
    extra = ["--config-dir", str(env.cfg)] if args[:1] == ("pause",) else []
    code = cli.main([*args[:2], "--state", str(env.state), *extra, *args[2:]])
    out, err = capsys.readouterr()
    return code, out, err


def _rows(env):  # noqa: F811
    s = Store(env.state)
    try:
        return [r for r in s.ledger() if r.kind in CTRL]
    finally:
        s.close()


WHO = ("--by", "op", "--reason", "maintenance")


def _status(env, capsys):  # noqa: F811
    return json.loads(_ctl(env, capsys, "kill", "status")[1])


def test_kill_set_clear_set_cycle(env, capsys):  # noqa: F811
    assert _status(env, capsys) == {"set": False, "since": None, "by": None, "reason": None}
    assert _ctl(env, capsys, "kill", "set", *WHO)[0] == 0
    st = _status(env, capsys)
    assert st["set"] is True and st["by"] == "op" and st["reason"] == "maintenance"
    assert _ctl(env, capsys, "kill", "clear", *WHO)[0] == 0
    assert _status(env, capsys)["set"] is False
    assert _ctl(env, capsys, "kill", "set", "--by", "op", "--reason", "third")[0] == 0
    ids = [r.id for r in _rows(env)]
    assert _status(env, capsys)["reason"] == "third" and len(ids) == 3


def test_kill_double_set_and_clear_when_clear_refuse(env, capsys):  # noqa: F811
    assert _ctl(env, capsys, "kill", "clear", *WHO)[0] == 2
    assert _rows(env) == []
    _ctl(env, capsys, "kill", "set", *WHO)
    assert _ctl(env, capsys, "kill", "set", *WHO)[0] == 2
    assert len(_rows(env)) == 1


@pytest.mark.parametrize("by", ["", "   ", "x" * 201])
def test_bad_by_is_exit_2_no_row(env, capsys, by):  # noqa: F811
    with pytest.raises(SystemExit) as e:
        cli.main(["kill", "set", "--state", str(env.state), "--by", by, "--reason", "r"])
    assert e.value.code == 2
    assert _rows(env) == []


def test_missing_by_or_reason_is_exit_2(env, capsys):  # noqa: F811
    assert _ctl(env, capsys, "kill", "set", "--by", "op")[0] == 2
    assert _ctl(env, capsys, "pause", "set", "--host", "web1", "--for", "2h")[0] == 2
    assert _rows(env) == []


@pytest.mark.parametrize("dur", ["8d", "0h", "30m", "169h", "x", "-2h", "1.5h"])
def test_pause_bad_for_is_exit_2_no_row(env, capsys, dur):  # noqa: F811
    with pytest.raises(SystemExit) as e:
        cli.main(["pause", "set", "--state", str(env.state), "--host", "web1", "--for", dur, *WHO])
    assert e.value.code == 2
    assert _rows(env) == []


def test_pause_without_for_is_exit_2(env, capsys):  # noqa: F811
    assert _ctl(env, capsys, "pause", "set", "--host", "web1", *WHO)[0] == 2
    assert _rows(env) == []


def test_pause_bad_host_is_exit_2(env, capsys):  # noqa: F811
    with pytest.raises(SystemExit):
        cli.main(["pause", "set", "--state", str(env.state), "--host", "../x", "--for", "2h", *WHO])
    assert _rows(env) == []


def test_pause_seven_days_accepted_list_and_release(env, capsys):  # noqa: F811
    code, out, _ = _ctl(env, capsys, "pause", "set", "--host", "web1", "--for", "7d", *WHO)
    assert code == 0
    until = (NOW + timedelta(days=7)).isoformat()
    assert json.loads(out) == {"host": "web1", "until": until}
    (row,) = _rows(env)
    assert row.host_id == "web1" and row.payload["until"] == until and row.payload["by"] == "op"
    (item,) = json.loads(_ctl(env, capsys, "pause", "list")[1])
    assert item["host"] == "web1" and item["until"] == until
    assert _ctl(env, capsys, "pause", "release", "--host", "web1", *WHO)[0] == 0
    assert json.loads(_ctl(env, capsys, "pause", "list")[1]) == []
    assert _ctl(env, capsys, "pause", "release", "--host", "web1", *WHO)[0] == 2
    assert len(_rows(env)) == 2


def test_controls_refuse_a_state_db_that_is_not_ours(env, capsys, tmp_path):  # noqa: F811
    cfg = ["--config-dir", str(env.cfg)]
    for args in (("kill", "set", *WHO), ("kill", "status"), ("pause", "list", *cfg)):
        code = cli.main([*args[:2], "--state", str(tmp_path / "nope.db"), *args[2:]])
        assert code == 2
    assert not (tmp_path / "nope.db").exists()


def test_unreadable_control_row_refuses_the_write(env, capsys):  # noqa: F811
    s = Store(env.state)
    s.ledger_append(c.PAUSE, "web1", {"by": "op", "reason": "r", "until": "soon"})
    s.close()
    code, _, err = _ctl(env, capsys, "pause", "set", "--host", "web1", "--for", "2h", *WHO)
    assert code == 2 and "ControlUnreadable" in err
    assert len(_rows(env)) == 1


def test_lane_refuses_a_ledger_paused_host(env, capsys):  # noqa: F811
    _ctl(env, capsys, "pause", "set", "--host", "web1", "--for", "2h", *WHO)
    env.use([])  # any runner call would fail the test
    code, out, err = _run(env, capsys)
    doc = json.loads(out)
    assert code == 2 and doc["outcome"] == "did_not_run"
    until = (NOW + timedelta(hours=2)).isoformat()
    assert f"host paused until {until} by op: maintenance" in err
    env.runner.assert_done()


def test_lane_runs_after_pause_release(env, capsys):  # noqa: F811
    _ctl(env, capsys, "pause", "set", "--host", "web1", "--for", "2h", *WHO)
    _ctl(env, capsys, "pause", "release", "--host", "web1", *WHO)
    code, _, _ = _run(env, capsys)
    assert code == 0


def test_lane_with_unreadable_pause_row_does_not_run(env, capsys):  # noqa: F811
    s = Store(env.state)
    s.ledger_append(c.PAUSE, "web1", {"by": "op", "reason": "r", "until": "soon"})
    s.close()
    env.use([])
    code, _, err = _run(env, capsys)
    assert code == 2 and "cannot read host pauses" in err
    env.runner.assert_done()


def test_lane_with_kill_switch_runs_and_row_carries_it(env, capsys):  # noqa: F811
    _ctl(env, capsys, "kill", "set", *WHO)
    code, out, _ = _run(env, capsys)
    assert code == 0 and json.loads(out)["outcome"] == "passed"
    (row,) = env.rows()
    ks = row.payload["kill_switch"]
    assert ks["by"] == "op" and ks["reason"] == "maintenance" and ks["since"]


def test_lane_row_has_no_kill_switch_when_clear(env, capsys):  # noqa: F811
    _run(env, capsys)
    (row,) = env.rows()
    assert "kill_switch" not in row.payload


# ---- final review I5 / M2: pause set needs the config, never shortens, knows its hosts


def test_pause_set_without_config_dir_is_exit_2_no_row(env, capsys):  # noqa: F811
    with pytest.raises(SystemExit) as e:
        cli.main(["pause", "set", "--state", str(env.state), "--host", "web1", "--for", "2h", *WHO])
    assert e.value.code == 2
    assert _rows(env) == []


@pytest.mark.parametrize("action", ["set", "list", "release"])
def test_pause_unknown_host_is_exit_2_no_row(env, capsys, action):  # noqa: F811
    extra = ("--for", "2h") if action == "set" else ()
    code, out, err = _ctl(env, capsys, "pause", action, "--host", "ghost", *extra, *WHO)
    assert code == 2 and "unknown host ghost" in err and out == ""
    assert _rows(env) == []


def test_pause_set_never_shortens_an_open_pause(env, capsys):  # noqa: F811
    assert _ctl(env, capsys, "pause", "set", "--host", "web1", "--for", "2d", *WHO)[0] == 0
    until = (NOW + timedelta(days=2)).isoformat()
    code, _, err = _ctl(env, capsys, "pause", "set", "--host", "web1", "--for", "2h", *WHO)
    assert code == 2
    assert f"host already paused until {until} by op; release it first to shorten" in err
    assert len(_rows(env)) == 1


def test_pause_set_may_extend_an_open_pause(env, capsys):  # noqa: F811
    assert _ctl(env, capsys, "pause", "set", "--host", "web1", "--for", "2h", *WHO)[0] == 0
    code, out, _ = _ctl(env, capsys, "pause", "set", "--host", "web1", "--for", "3d", *WHO)
    assert code == 0 and json.loads(out)["until"] == (NOW + timedelta(days=3)).isoformat()
    assert len(_rows(env)) == 2


def test_host_id_with_a_trailing_newline_is_refused(env, capsys):  # noqa: F811
    with pytest.raises(SystemExit) as e:
        cli.main(
            ["pause", "set", "--state", str(env.state), "--config-dir", str(env.cfg),
             "--host", "web1\n", "--for", "2h", *WHO]
        )  # fmt: skip
    assert e.value.code == 2
    assert _rows(env) == []


def test_host_id_shape_refuses_a_trailing_newline():
    import argparse

    from autohotfix._cli_controls import host_id
    from autohotfix._ids import HOST_ID_RE

    assert HOST_ID_RE.match("web1\n") is None
    with pytest.raises(argparse.ArgumentTypeError):
        host_id("web1\n")
    assert host_id("web1") == "web1"
