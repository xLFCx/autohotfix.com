# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""CLI for one pip row: exit codes per outcome, ledger rows, plan-only writes nothing."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import UTC, datetime

import pytest

from autohotfix import cli
from autohotfix.approve import bootstrap
from autohotfix.registry import FetchError
from autohotfix.state.store import Store
from tests.lanes.test_pip_lane import (
    UNREACH,
    Cmd,
    FakeFetcher,
    Script,
    good_fetcher,
    ok,
    pypi_body,
    url,
)
from tests.test_minors import _full

_URL = url("examplepkg", "1.2.3")


def _body(**kw):
    return pypi_body("examplepkg", "1.2.3", **kw)


NOW = datetime(2026, 11, 23, 12, 0, tzinfo=UTC)
TREE = "/srv/exampleapp"


def _doc(**host_edits):
    text = json.dumps(_full()).replace("/srv/app", TREE).replace("app-owner", "appowner")
    doc = json.loads(text)
    doc["global"]["min_release_age_h"] = 24
    doc["hosts"][0]["paused_until"] = None
    doc["hosts"][0].update(host_edits)
    return doc


@pytest.fixture
def env(tmp_path, monkeypatch):
    key = tmp_path / "key"
    key.write_text("k")
    key.chmod(0o600)
    kh = tmp_path / "kh"
    kh.write_text("")
    cfg = tmp_path / "cfg"
    state = tmp_path / "state.db"
    s = Store(state)
    bootstrap(cfg, _doc(), "op", s)
    s.close()
    monkeypatch.setattr(cli, "_now", lambda: NOW)

    class E:
        pass

    e = E()
    e.cfg, e.state, e.key, e.kh, e.tmp = cfg, state, key, kh, tmp_path
    e.runner = None
    e.fetcher = good_fetcher()

    def use(script):
        e.runner = script.runner()
        monkeypatch.setattr(cli, "_make_runner", lambda host, k, h: e.runner)
        monkeypatch.setattr(cli, "_make_fetcher", lambda: e.fetcher)

    e.use = use

    def reconfig(doc):
        for p in cfg.glob("v*.json"):
            p.unlink()
        st = Store(state)
        bootstrap(cfg, doc, "op", st)
        st.close()

    e.reconfig = reconfig
    use(Script())

    def argv(*extra, tree=TREE, host="web1", pkg=("examplepkg==1.2.3",)):
        a = ["lane", "pip", "--config-dir", str(cfg), "--state", str(state), "--host", host]
        a += ["--tree", tree, "--key", str(key), "--known-hosts", str(kh)]
        for p in pkg:
            a += ["--pkg", p]
        if "--tag" not in extra:
            a += ["--tag", "run-7"]
        return [*a, *extra]

    e.argv = argv

    def rows():
        s = Store(state)
        try:
            return [r for r in s.ledger() if r.kind.startswith("lane_pip")]
        finally:
            s.close()

    e.rows = rows
    return e


def _run(env, capsys, *extra, **kw):
    code = cli.main(env.argv(*extra, **kw))
    out, err = capsys.readouterr()
    return code, out, err


def test_passed_exits_0_with_one_json_object_and_a_ledger_row(env, capsys):
    """decision 0021: passed is exit 0; decision 0040: the run is kept in the ledger."""
    code, out, _ = _run(env, capsys)
    assert code == 0
    doc = json.loads(out)
    assert out.count("\n") == 1
    assert doc["outcome"] == "passed" and doc["all_checks_ran"] is True
    assert doc["decision"]["verdict"] == "apply"
    assert doc["changes"] == [{"name": "examplepkg", "old": "1.2.0", "new": "1.2.3"}]
    assert doc["backups"] == [f"{TREE}/requirements.txt.bak.20261123-run-7"]
    assert {s["name"] for s in doc["steps"]} >= {"install", "pin_verify"}
    env.runner.assert_done()
    (row,) = env.rows()
    assert row.kind == "lane_pip" and row.host_id == "web1"
    assert row.payload["outcome"] == "passed"


def test_default_tag_is_cli_utc_timestamp(env, capsys):
    """decision 0014: the backup name carries a tag; the default is cli-<UTC stamp>."""
    tag = "cli-20261123120000"
    env.use(Script(Cmd(tag=tag)))
    a = env.argv()
    i = a.index("--tag")
    code = cli.main(a[:i] + a[i + 2 :])
    out = capsys.readouterr().out
    assert code == 0
    assert json.loads(out)["backups"] == [f"{TREE}/requirements.txt.bak.20261123-{tag}"]


def test_failed_exits_1(env, capsys):
    """decision 0021: failed after the backup is exit 1."""
    s = Script().result("install", ok(rc=1)).stop_after("install")
    env.use(s)
    code, out, _ = _run(env, capsys)
    assert code == 1 and json.loads(out)["outcome"] == "failed"
    assert env.rows()[0].payload["outcome"] == "failed"


def test_did_not_run_exits_2_and_is_recorded(env, capsys):
    """decision 0021: a lane that could not run is exit 2, never 1."""
    c = Script().c
    env.use(Script().stop_after("probe").set("probe", (c.probe("venv"), "appowner", UNREACH)))
    code, out, _ = _run(env, capsys)
    assert code == 2 and json.loads(out)["outcome"] == "did_not_run"
    assert env.rows()[0].payload["outcome"] == "did_not_run"


def test_young_release_is_a_refusal_did_not_run(env, capsys):
    """decision 0002: a too-young release waits; the CLI says did_not_run with the decision."""
    s = Script().stop_after("fp_after_plan")
    env.use(s)
    env.fetcher = FakeFetcher(
        {
            "https://pypi.org/pypi/examplepkg/1.2.3/json": {
                "info": {"name": "examplepkg", "version": "1.2.3", "yanked": False},
                "urls": [{"upload_time_iso_8601": "2026-11-23T11:00:00Z", "yanked": False}],
            }
        }
    )
    code, out, _ = _run(env, capsys)
    doc = json.loads(out)
    assert code == 2 and doc["decision"]["verdict"] == "wait"
    assert doc["decision"]["eligible_at"] is not None


def _preview_script():
    return Script().stop_after("fp_after_plan")


def _no_writes(env):
    bad = ("cp", "touch", "tee", "rm")
    assert not any(c.argv[0] in bad or "--no-deps" in c.argv for c in env.runner.calls)


def test_preview_apply_exits_0_writes_nothing_and_records_plan_row(env, capsys):
    """decision 0015: a preview is proven to write nothing; it never backs up or installs."""
    env.use(_preview_script())
    code, out, _ = _run(env, capsys, "--plan-only")
    assert code == 0
    doc = json.loads(out)
    assert doc["mode"] == "preview" and doc["outcome"] == "passed"
    assert doc["decision"]["verdict"] == "apply"
    assert doc["changes"] == [{"name": "examplepkg", "old": "1.2.0", "new": "1.2.3"}]
    env.runner.assert_done()
    _no_writes(env)
    assert env.fetcher.calls != []
    (row,) = env.rows()
    assert row.kind == "lane_pip_plan" and row.payload["mode"] == "preview"


def test_preview_wait_for_young_release_exits_0_with_verdict(env, capsys):
    """decision 0002: preview shows a young release as wait (exit 0), never as passed-to-apply."""
    env.use(_preview_script())
    env.fetcher = FakeFetcher({_URL: _body(uploaded="2026-11-23T11:00:00Z")})
    code, out, _ = _run(env, capsys, "--plan-only")
    doc = json.loads(out)
    assert code == 0 and doc["decision"]["verdict"] == "wait"
    assert doc["decision"]["eligible_at"] is not None and doc["outcome"] != "passed"
    _no_writes(env)


def test_preview_refuse_for_yanked_release_exits_0_with_verdict(env, capsys):
    """decision 0003: a yanked release previews as refuse."""
    env.use(_preview_script())
    env.fetcher = FakeFetcher({_URL: _body(yanked=True)})
    code, out, _ = _run(env, capsys, "--plan-only")
    assert code == 0 and json.loads(out)["decision"]["verdict"] == "refuse"
    _no_writes(env)


def test_preview_lookup_failure_exits_2(env, capsys):
    """decision 0004: a failed registry lookup is did_not_run (exit 2) in a preview too."""
    env.use(_preview_script())
    env.fetcher = FakeFetcher({_URL: FetchError(_URL, "boom")})
    code, out, _ = _run(env, capsys, "--plan-only")
    doc = json.loads(out)
    assert code == 2 and doc["decision"]["verdict"] == "did_not_run"
    _no_writes(env)


def test_main_survives_unserialisable_payload(env, capsys, monkeypatch):
    """decisions 0020/0021 (I1): a JSON error after an apply that may have written is exit 1
    (never 2, never a traceback), with the reason on stderr."""
    monkeypatch.setattr(cli, "_payload", lambda *a, **k: {"outcome": "passed", "x": object()})
    code, out, err = _run(env, capsys)
    assert code == 1 and out == "" and "Traceback" not in err
    assert "cannot serialise the result" in err


def test_preview_unserialisable_payload_is_still_exit_2(env, capsys, monkeypatch):
    """I1: preview mode is unchanged: nothing was written, so a JSON error is did_not_run."""
    monkeypatch.setattr(cli, "_payload", lambda *a, **k: {"outcome": "passed", "x": object()})
    env.use(Script().stop_after("fp_after_plan"))
    code, out, err = _run(env, capsys, "--plan-only")
    assert code == 2 and out == "" and "cannot serialise the result" in err


def test_payload_error_after_passed_apply_exits_1_and_is_recorded(env, capsys, monkeypatch):
    """0021/0040: building the payload failed AFTER apply_pip returned: something may have
    been written, so exit 1 (never 2); the ledger row keeps the lane's outcome + the error."""

    def bad(res):
        raise ValueError("cannot build")

    monkeypatch.setattr(cli, "_payload", bad)
    code, out, err = _run(env, capsys)
    assert code == 1 and "Traceback" not in err
    assert "cannot build" in err
    env.runner.assert_done()
    row = env.rows()[0].payload
    assert row["outcome"] == "passed"
    assert row["mode"] == "apply"
    assert row["payload_error"] == "ValueError: cannot build"
    assert json.loads(out)["payload_error"] == "ValueError: cannot build"


def test_payload_error_keeps_the_lane_outcome_category(env, capsys, monkeypatch):
    """0021: a failed apply stays 1; an apply that did_not_run (nothing written) stays 2."""

    def bad(res):
        raise ValueError("cannot build")

    monkeypatch.setattr(cli, "_payload", bad)
    env.use(Script().result("install", ok(rc=1)).stop_after("install"))
    code, _out, _err = _run(env, capsys)
    assert code == 1 and env.rows()[-1].payload["outcome"] == "failed"
    env.use(
        Script().stop_after("probe").set("probe", (Script().c.probe("venv"), "appowner", UNREACH))
    )
    code, _out, _err = _run(env, capsys)
    assert code == 2 and env.rows()[-1].payload["outcome"] == "did_not_run"
    assert env.rows()[-1].payload["payload_error"] == "ValueError: cannot build"


class _BrokenStore:
    def __init__(self, path):
        pass

    def ledger_append(self, *a, **k):
        raise OSError("disk full")

    def close(self):
        pass


def test_ledger_failure_after_passed_apply_exits_1(env, capsys, monkeypatch):
    """I1 / decisions 0021, 0040: the apply may have written; a lost ledger row is failed (1),
    never did_not_run (2). The JSON still goes to stdout."""
    monkeypatch.setattr(cli, "Store", _BrokenStore)
    code, out, err = _run(env, capsys)
    assert code == 1
    assert json.loads(out)["outcome"] == "passed"
    assert "ledger write failed: OSError: disk full" in err


def test_ledger_failure_after_failed_apply_exits_1(env, capsys, monkeypatch):
    """I1: a failed apply stays exit 1 when the ledger write also fails."""
    monkeypatch.setattr(cli, "Store", _BrokenStore)
    env.use(Script().result("install", ok(rc=1)).stop_after("install"))
    code, out, err = _run(env, capsys)
    assert code == 1 and json.loads(out)["outcome"] == "failed"
    assert "ledger write failed" in err


class _BrokenOut:
    def write(self, text):
        raise OSError("broken pipe")

    def flush(self):
        pass


def test_stdout_failure_after_passed_apply_exits_1(env, capsys, monkeypatch):
    """I1: the result could not be printed after an apply that may have written: exit 1."""
    monkeypatch.setattr(cli.sys, "stdout", _BrokenOut())
    code = cli.main(env.argv())
    err = capsys.readouterr().err
    assert code == 1
    assert "cannot write the result: OSError: broken pipe" in err
    assert env.rows()[0].payload["outcome"] == "passed"


def test_json_carries_rollback_facts(env, capsys):
    """I6: the CLI JSON carries install_sent, before, after, manifest_restored, artifacts."""
    code, out, _ = _run(env, capsys)
    doc = json.loads(out)
    assert code == 0
    assert doc["install_sent"] is True
    assert doc["before"]["examplepkg"] == "1.2.0"
    assert doc["after"]["examplepkg"] == "1.2.3"
    assert doc["manifest_restored"] is None
    assert doc["artifacts"] == {}


def test_refusal_json_carries_empty_rollback_facts(env, capsys):
    """I6: a refusal before the lane ran has the same keys, all empty."""
    code, out, _ = _run(env, capsys, host="nope")
    doc = json.loads(out)
    assert code == 2
    assert (doc["install_sent"], doc["before"], doc["after"]) == (False, {}, None)
    assert (doc["manifest_restored"], doc["artifacts"]) == (None, {})


def test_plan_failure_exits_2(env, capsys):
    """decision 0004: a plan that cannot be trusted is did_not_run."""
    env.use(
        Script().stop_after("probe").set("probe", (Script().c.probe("venv"), "appowner", ok(rc=3)))
    )
    code, out, _ = _run(env, capsys, "--plan-only")
    assert code == 2 and json.loads(out)["outcome"] == "did_not_run"


@pytest.mark.parametrize("kind", ["missing", "corrupt"])
def test_missing_or_corrupt_config_exits_2(env, capsys, kind):
    """decision 0042: config only through the validated loader; a bad newest is did_not_run."""
    if kind == "missing":
        for p in env.cfg.glob("v*.json"):
            p.unlink()
    else:
        (env.cfg / "v2.json").write_text("{not json")
    code, out, err = _run(env, capsys)
    assert code == 2 and out == "" and "config" in err
    assert env.runner.calls == []
    assert env.rows() == []


def test_host_not_approved(env, capsys):
    """decision 0033: a host that is not approved is never touched."""
    env.reconfig(_doc(approved=False))
    code, _out, err = _run(env, capsys)
    assert code == 2 and "host not approved" in err
    assert env.runner.calls == []
    assert env.rows()[0].payload["outcome"] == "did_not_run"


def test_host_paused(env, capsys):
    """decision 0033: a paused host is skipped, with the expiry in the message."""
    env.reconfig(_doc(paused_until="2026-12-01T00:00:00Z"))
    code, _, err = _run(env, capsys)
    assert code == 2 and "host paused until 2026-12-01T00:00:00Z" in err
    assert env.runner.calls == []


@pytest.mark.parametrize(
    ("tree", "host"), [("/srv/nope", "web1"), ("/srv/site", "web1"), (TREE, "ghost")]
)
def test_unknown_or_unusable_tree_or_host(env, capsys, tree, host):
    """decision 0006: only configured, enabled pip trees on known hosts are touched."""
    code, _, err = _run(env, capsys, tree=tree, host=host)
    assert code == 2 and err
    assert env.runner.calls == []


@pytest.mark.parametrize(
    "bad", ["flask", "flask==", "==1.0", "fl ask==1.0", "flask==1.x.y", "flask>=1.0", "a==1==2"]
)
def test_bad_pkg_exits_2_one_line(env, capsys, bad):
    """decision 0001: only exact name==version targets are accepted."""
    with pytest.raises(SystemExit) as ei:
        cli.main(env.argv(pkg=(bad,)))
    assert ei.value.code == 2
    err = capsys.readouterr().err
    assert len(err.strip().splitlines()) == 1
    assert env.runner.calls == []


def test_unexpected_exception_is_exit_2_not_a_traceback(env, capsys, monkeypatch):
    """decision 0020: a crash is did_not_run (2), never reads as failed (1)."""

    def boom(*a, **k):
        raise RuntimeError("kaboom")

    monkeypatch.setattr(cli, "apply_pip", boom)
    code, out, err = _run(env, capsys)
    assert code == 2 and "kaboom" in err and "Traceback" not in err
    assert json.loads(out)["outcome"] == "did_not_run"
    assert env.rows()[0].payload["outcome"] == "did_not_run"


def test_runner_factory_failure_is_exit_2(env, capsys, monkeypatch):
    """decision 0043: a bad key path is rejected before any command is built."""

    def bad(host, k, h):
        raise FileNotFoundError(k)

    monkeypatch.setattr(cli, "_make_runner", bad)
    code, _, err = _run(env, capsys)
    assert code == 2 and "FileNotFoundError" in err


def test_runs_as_the_owner(env, capsys):
    """decision 0012: every command runs as the tree owner (the SSH user only for the uid
    lookup and the drift find)."""
    _run(env, capsys)
    users = [c.as_user for c in env.runner.calls]
    assert users.count(None) == 2 and set(users) - {None} == {"appowner"}


def test_module_entrypoint_exits_2_on_bad_args():
    """python -m autohotfix is wired and a usage error is exit 2 with one line."""
    p = subprocess.run(
        [sys.executable, "-m", "autohotfix", "lane", "pip"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert p.returncode == 2 and p.stdout == ""
    assert len(p.stderr.strip().splitlines()) == 1
