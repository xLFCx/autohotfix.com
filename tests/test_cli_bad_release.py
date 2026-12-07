# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`bad-release list|release` and the hand `lane` run (decision 0082)."""

from __future__ import annotations

import json

import pytest

from autohotfix import cli
from autohotfix.engine.change import ChangeResult
from autohotfix.engine.decide import Change, Decision
from autohotfix.lanes.result import LaneResult
from autohotfix.state import bad_releases as br
from autohotfix.state.store import Store
from tests.test_cli import BY_OP, TREE, _run, env  # noqa: F401 - the shared lane fixture

WHO = ("--by", "op", "--reason", "upstream fixed it")


def _set(env, package="examplepkg", version="1.2.3", **kw):  # noqa: F811
    s = Store(env.state)
    try:
        payload = {"kind": "pip", "package": package, "version": version, "old": "1.2.0",
                   "tree": TREE, "tag": "run-1", "cause": "rolled_back", "by": "autohotfix",
                   "reason": "r"} | kw  # fmt: skip
        s.ledger_append(br.SET, "web2", payload)
    finally:
        s.close()


def _rows(env, kind):  # noqa: F811
    s = Store(env.state)
    try:
        return s.ledger(kinds={kind})
    finally:
        s.close()


def _br(env, capsys, action, *args):  # noqa: F811
    code = cli.main(["bad-release", action, "--state", str(env.state), *args])
    out, err = capsys.readouterr()
    return code, out, err


def test_list_and_release_round_trip(env, capsys):  # noqa: F811
    """decision 0082: list prints the open ones; release needs --by and --reason and writes
    one `bad_release_release` row; then nothing is open."""
    _set(env)
    code, out, _ = _br(env, capsys, "list")
    (row,) = json.loads(out)
    assert code == 0 and (row["package"], row["version"], row["host"]) == (
        "examplepkg", "1.2.3", "web2")  # fmt: skip
    code, out, _ = _br(env, capsys, "release", "--kind", "pip", "--package", "ExamplePkg",
                       "--version", "1.2.3", *WHO)  # fmt: skip
    assert code == 0 and json.loads(out)["released"] == "examplepkg==1.2.3"
    assert json.loads(_br(env, capsys, "list")[1]) == []
    (rel,) = _rows(env, br.RELEASE)
    assert rel.payload["by"] == "op" and rel.payload["reason"] == "upstream fixed it"


def test_release_needs_who_and_scope_and_something_open(env, capsys):  # noqa: F811
    _set(env)
    code, _, err = _br(env, capsys, "release", "--kind", "pip", "--package", "examplepkg",
                       "--version", "1.2.3")  # fmt: skip
    assert code == 2 and "--by" in err
    code, _, err = _br(env, capsys, "release", "--kind", "pip", "--package", "examplepkg", *WHO)
    assert code == 2 and "--version" in err
    code, _, err = _br(env, capsys, "release", "--kind", "pip", "--package", "examplepkg",
                       "--version", "1.2.4", *WHO)  # fmt: skip
    assert code == 2 and "no open bad release" in err
    assert _rows(env, br.RELEASE) == []


def test_unreadable_row_refuses_list_and_release(env, capsys):  # noqa: F811
    """decision 0021: a row of the wrong shape is "cannot tell": exit 2, nothing written."""
    _set(env, cause="maybe")
    assert _br(env, capsys, "list")[0] == 2
    code = _br(env, capsys, "release", "--kind", "pip", "--package", "examplepkg",
               "--version", "1.2.3", *WHO)[0]  # fmt: skip
    assert code == 2 and _rows(env, br.RELEASE) == []


def test_lane_refuses_a_bad_release_whatever_the_waivers(env, capsys):  # noqa: F811
    """decision 0082: a hand `lane` apply of exactly the bad version refuses (exit 2, no
    runner), whatever its waivers; the message says to release it."""
    _set(env, package="ExamplePkg")
    code, _, err = _run(env, capsys, "--allow-new", "--allow-major", *BY_OP)
    assert code == 2 and env.runner.calls == []
    assert "examplepkg 1.2.3 is held: bad release: " in err and "release the bad" in err
    assert _rows(env, "change_started") == []


def test_lane_newer_version_is_not_refused_and_gets_the_bad_releases(env, capsys, monkeypatch):  # noqa: F811
    """decision 0082: another version is not held; the change is handed the bad releases."""
    _set(env, version="1.2.2")
    seen = []

    def fake(*a, **k):
        seen.append(k.get("bad_releases"))
        return ChangeResult("passed", True, None, (), "not_needed", (), None, False)

    env.use([])
    monkeypatch.setattr(cli, "run_change", fake)
    code, _, _ = _run(env, capsys)
    assert code == 0 and [set(b) for b in seen] == [{("pip", "examplepkg", "1.2.2")}]


def test_lane_unreadable_bad_releases_exit_2(env, capsys):  # noqa: F811
    _set(env, cause="maybe")
    code, _, err = _run(env, capsys)
    assert code == 2 and env.runner.calls == [] and "cannot read bad releases" in err


@pytest.mark.parametrize(("rollback", "installed_ok", "want", "more"),
                         [("ok", True, ["examplepkg==1.2.3"], ()), ("ok", False, None, ()),
                          ("ok", True, None, (Change("otherpkg", "1.0", "1.1"),))])  # fmt: skip
def test_lane_rollback_records_the_bad_release(env, capsys, monkeypatch, rollback, installed_ok,  # noqa: F811
                                               want, more):  # fmt: skip
    """decision 0082: a hand `lane` change that rolls back records it as `run` does, and its
    change row lists it; a change of several packages records nothing and says so."""

    def fake(*a, **k):
        k["on_write_start"]()
        d = Decision("apply", "ok", None, (Change("examplepkg", "1.2.0", "1.2.3"), *more))
        lane = LaneResult("passed", True, d, (), (), (), install_sent=True)
        return ChangeResult("failed", True, lane, (), rollback, (), None, False,
                            installed_ok=installed_ok, restored=True)  # fmt: skip

    env.use([])
    monkeypatch.setattr(cli, "run_change", fake)
    code, _, _ = _run(env, capsys)
    assert code == 1
    (ch,) = _rows(env, "change_pip")
    assert ch.payload.get("bad_releases") == want
    assert len(_rows(env, br.SET)) == (1 if want else 0)
    assert ch.payload.get("bad_releases_skipped") == (len(more) + 1 if more else None)
