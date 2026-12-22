# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""CLI for one pip row: exit codes per outcome, ledger rows, plan-only writes nothing."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from datetime import UTC, datetime, timedelta

import pytest

from autohotfix import cli
from autohotfix.approve import bootstrap
from autohotfix.registry import FetchError
from autohotfix.state.store import LedgerRow, Store
from autohotfix.target.runner import FakeRunner
from tests.engine.test_change import (
    BASE_INSTALLED,
    HEALTH_TRIES,
    curl,
    dep_fail_lane,
    lane,
    preflight,
    preview,
    probe,
    restart,
    rollback,
    verify_only,
)
from tests.lanes.test_pip_lane import (
    UNREACH,
    Cmd,
    FakeFetcher,
    Script,
    good_fetcher,
    ok,
    pypi_body,
    url,
    wheel_url,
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
    h = doc["hosts"][0]
    h["paused_until"] = None
    h["web"] = []
    h["trees"][0]["units"] = ["exampleapp.service"]
    h["units"] = [
        {
            "name": "exampleapp.service",
            "pickup": "restart",
            "precheck": "/srv/exampleapp/venv/bin/python -c 'import app'",
            "health": [{"url": "http://127.0.0.1:8080/healthz", "expect": 200}],
        },
        {"name": "site.service", "pickup": "reload"},
    ]
    h.update(host_edits)
    return doc


def change(lane_script=None, *, pre=None, tail=None):
    """The whole apply-mode sequence: preflight, unit probe, preview, the lane, the pickup.
    ``pre`` replaces the preview (lane and tail then default to nothing)."""
    if pre is not None:
        return [*preflight(), *probe(), *preview(pre)]
    return [
        *preflight(), *probe(), *preview(), *probe(), *lane(lane_script),
        *(restart() if tail is None else tail),
    ]  # fmt: skip


class Clock:
    def __init__(self):
        self.t = 0.0

    def now(self):
        return self.t

    def sleep(self, s):
        self.t += s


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
    clock = Clock()
    monkeypatch.setattr(cli, "_sleep", clock.sleep)
    monkeypatch.setattr(cli, "_clock", clock.now)

    class E:
        pass

    e = E()
    e.cfg, e.state, e.key, e.kh, e.tmp = cfg, state, key, kh, tmp_path
    e.runner = None
    e.fetcher = good_fetcher()

    def use(script):
        e.runner = script.runner() if isinstance(script, Script) else FakeRunner(script)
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
    use(change())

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
            return [r for r in s.ledger() if r.kind in ("lane_pip_plan", "change_pip")]
        finally:
            s.close()

    e.rows = rows
    return e


def _backup_fails():
    return Script().result("backup", ok(rc=1)).stop_after("backup")


def _venv_unreachable():
    c = Script().c
    return Script().stop_after("probe").set("probe", (c.probe("venv"), "appowner", UNREACH))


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
    assert row.kind == "change_pip" and row.host_id == "web1"
    assert row.payload["outcome"] == "passed"


def test_default_tag_is_cli_utc_timestamp(env, capsys):
    """decision 0014: the backup name carries a tag; the default is cli-<UTC stamp>-<pid>
    (final review M3: two runs in one second never share a tag)."""
    tag = f"cli-20261123120000-{os.getpid()}"
    env.use(change(Script(Cmd(tag=tag))))
    a = env.argv()
    i = a.index("--tag")
    code = cli.main(a[:i] + a[i + 2 :])
    out = capsys.readouterr().out
    assert code == 0
    assert json.loads(out)["backups"] == [f"{TREE}/requirements.txt.bak.20261123-{tag}"]


def test_failed_exits_1(env, capsys):
    """decision 0021: failed after the backup is exit 1."""
    env.use(change(_backup_fails(), tail=[]))
    code, out, _ = _run(env, capsys)
    assert code == 1 and json.loads(out)["outcome"] == "failed"
    assert env.rows()[0].payload["outcome"] == "failed"


def test_did_not_run_exits_2_and_is_recorded(env, capsys):
    """decision 0021: a lane that could not run is exit 2, never 1."""
    env.use(change(pre=_venv_unreachable()))
    code, out, _ = _run(env, capsys)
    assert code == 2 and json.loads(out)["outcome"] == "did_not_run"
    assert env.rows()[0].payload["outcome"] == "did_not_run"


def test_young_release_is_a_refusal_did_not_run(env, capsys):
    """decision 0002: a too-young release waits; the CLI says did_not_run with the decision."""
    env.use(change(pre=Script().stop_after("fp_after_plan")))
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
    return Script().stop_after("pre_read")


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
    env.use(change(_backup_fails(), tail=[]))
    code, _out, _err = _run(env, capsys)
    assert code == 1 and env.rows()[-1].payload["outcome"] == "failed"
    env.use(change(pre=_venv_unreachable()))
    code, _out, _err = _run(env, capsys)
    assert code == 2 and env.rows()[-1].payload["outcome"] == "did_not_run"
    assert env.rows()[-1].payload["payload_error"] == "ValueError: cannot build"


class _BrokenStore:
    def __init__(self, path):
        pass

    def ledger(self, *a, kinds=None, **k):
        row = LedgerRow(1, "2026-11-23T00:00:00+00:00", "config_bootstrap", None, {})
        return [row] if kinds is None or row.kind in kinds else []  # as Store filters kinds

    def ledger_append(self, kind, *a, **k):
        if kind == "change_started":  # these tests are about the change row at the end
            return 1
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
    env.use(change(_backup_fails(), tail=[]))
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
    # the checked PyPI wheel the install named (0002, amended 2026-12-05)
    assert doc["artifacts"] == {"examplepkg": wheel_url("examplepkg", "1.2.3")}
    assert doc["write_sent"] is False  # pip never sets it (final review I1)


def test_refusal_json_carries_empty_rollback_facts(env, capsys):
    """I6: a refusal before the lane ran has the same keys, all empty."""
    code, out, _ = _run(env, capsys, host="nope")
    doc = json.loads(out)
    assert code == 2
    assert (doc["install_sent"], doc["before"], doc["after"]) == (False, {}, None)
    assert (doc["manifest_restored"], doc["artifacts"]) == (None, {})
    assert doc["write_sent"] is False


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

    monkeypatch.setattr(cli, "run_change", boom)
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


_SSH_USER_TOOLS = {"sh", "systemctl", "find", "ss", "id", "curl"}


_PREFLIGHT_SH = ["sh", "-c", 'command -v "$1"', "sh"]


def _check_users(calls, tree=TREE, owner="appowner"):
    for c in calls:
        if c.as_user is None:
            assert c.argv[0] in _SSH_USER_TOOLS, c.argv
            if c.argv[0] == "sh":  # final review M6: only the preflight's exact shape
                assert len(c.argv) == 5 and c.argv[:4] == _PREFLIGHT_SH, c.argv
                assert re.fullmatch(r"[a-z][a-z0-9_-]*", c.argv[4]), c.argv
        touches = any(a == tree or a.startswith(tree + "/") for a in c.argv)
        drift = c.argv[:2] == ["find", tree] and "-user" in c.argv
        if touches and not drift:
            assert c.as_user == owner, c.argv


def test_runs_as_the_owner(env, capsys):
    """decision 0012: only fixed probe/systemd tools run as the SSH user, and every command
    naming the tree (or a path under it) runs as the owner, except the root-drift find."""
    _run(env, capsys)
    _check_users(env.runner.calls)
    assert any(c.as_user is None for c in env.runner.calls)


def test_runs_as_the_owner_check_fires():
    """The owner check is proven to fire: a root touch in the tree, or a tree command as the
    SSH user, fails it."""
    from autohotfix.target.runner import Call

    bad1 = [Call(["touch", "--", f"{TREE}/x"], None, None, 1.0, None)]
    bad2 = [Call(["cat", "--", f"{TREE}/requirements.txt"], "root", None, 1.0, None)]
    for bad in (bad1, bad2):
        with pytest.raises(AssertionError):
            _check_users(bad)


@pytest.mark.parametrize(
    "argv",
    [
        ["sh", "-c", "rm -rf /tmp/x"],
        ["sh", "-c", 'command -v "$1"', "sh", "curl", "extra"],
        ["sh", "-c", 'command -v "$1"', "sh", "curl; reboot"],
        ["sh", "-c", 'command -v "$1"', "bash", "curl"],
        ["sh", "-c", "command -v $1", "sh", "curl"],
        ["sh", "/tmp/script.sh"],
    ],
)
def test_ssh_user_sh_is_only_the_preflight_shape(argv):
    """Final review M6: the only `sh` the SSH user may run is the preflight's
    `sh -c 'command -v "$1"' sh <tool>`; any other shape fails the owner check."""
    from autohotfix.target.runner import Call

    _check_users([Call(["sh", "-c", 'command -v "$1"', "sh", "curl"], None, None, 1.0, None)])
    with pytest.raises(AssertionError):
        _check_users([Call(argv, None, None, 1.0, None)])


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


# --------------------------------------------------------------- change + host hold (Task 8)


def _held_run():
    """A dependency check failure after install whose rollback install fails: host held."""
    bad = {**BASE_INSTALLED, "examplepkg": "1.2.3"}
    return change(
        dep_fail_lane(),
        tail=[*rollback(install_rc=1, manifest=False, installed=bad), *verify_only()],
    )


def _hold(env, capsys, *args):
    code = cli.main(["hold", *args])
    out, err = capsys.readouterr()
    return code, out, err


def _ledger(env, kind):
    s = Store(env.state)
    try:
        return [r for r in s.ledger() if r.kind == kind]
    finally:
        s.close()


def test_apply_json_carries_the_change_keys(env, capsys):
    """decisions 0019, 0021: the apply JSON adds pickups, rollback, rollback_steps, refused,
    host_hold; each pickup names its unit."""
    code, out, _ = _run(env, capsys)
    doc = json.loads(out)
    assert code == 0 and doc["outcome"] == "passed"
    assert doc["rollback"] == "not_needed" and doc["rollback_steps"] == []
    assert doc["refused"] is None and doc["host_hold"] is False
    (p,) = doc["pickups"]
    assert p["unit"] == "exampleapp.service" and p["ok"] and p["acted"]
    assert any(st["name"] == "restart" for st in p["steps"])
    assert _ledger(env, "host_hold") == []


def test_health_failure_rolls_back_and_exits_1(env, capsys):
    """decision 0022: a failed health check after the restart is rolled back; exit 1."""
    bad = restart(health=None) + [curl("503")] * HEALTH_TRIES
    reset = (["systemctl", "reset-failed", "--", "exampleapp.service"], None, ok())
    old = [*probe(pid=200, mono=2000), reset, *restart(pid=300, mono=3000)]
    tail = [*bad, *rollback(), *old]
    env.use(change(tail=tail))
    code, out, _ = _run(env, capsys)
    doc = json.loads(out)
    assert code == 1 and doc["outcome"] == "failed"
    assert doc["rollback"] == "ok" and doc["host_hold"] is False
    env.runner.assert_done()


def test_unit_not_found_is_refused_exit_2(env, capsys):
    """Review Focus 4: an unknown unit is refused before any write; exit 2, reason in JSON."""
    env.use([*preflight(), *probe(active="inactive", load="not-found")])
    code, out, _ = _run(env, capsys)
    doc = json.loads(out)
    assert code == 2 and "not found on host" in doc["refused"]
    env.runner.assert_done()


def test_failed_rollback_holds_the_host_until_released(env, capsys):
    """decision 0026: a failed rollback holds the host; every later run (preview too) is
    refused before any command, until a person releases it with who and why (0011)."""
    env.use(_held_run())
    code, out, _ = _run(env, capsys)
    doc = json.loads(out)
    assert code == 1 and doc["host_hold"] is True and doc["rollback"] == "failed"
    env.runner.assert_done()
    (hold,) = _ledger(env, "host_hold")
    assert hold.host_id == "web1"
    assert hold.payload["host"] == "web1" and hold.payload["tag"] == "run-7"
    assert "rollback_install" in hold.payload["reason"] and "\n" not in hold.payload["reason"]

    for extra in ((), ("--plan-only",)):
        env.use([])
        code, out, err = _run(env, capsys, *extra)
        assert code == 2 and f"host held since {hold.at}" in err
        assert hold.payload["reason"] in err
        assert env.runner.calls == []

    code, out, _ = _hold(env, capsys, "list", "--state", str(env.state))
    assert code == 0
    assert json.loads(out) == [
        {"host": "web1", "since": hold.at, "reason": hold.payload["reason"], "tag": "run-7"}
    ]

    base = ["release", "--state", str(env.state), "--host", "web1"]
    with pytest.raises(SystemExit) as ei:
        cli.main(["hold", *base, "--by", "op"])  # no --reason
    assert ei.value.code == 2
    for by, reason in (("  ", "verified"), ("op", " ")):
        code, _, err = _hold(env, capsys, *base, "--by", by, "--reason", reason)
        assert code == 2 and err
    assert _ledger(env, "host_hold_release") == []

    code, _, _ = _hold(env, capsys, *base, "--by", "op", "--reason", "venv verified by hand")
    assert code == 0
    (rel,) = _ledger(env, "host_hold_release")
    assert rel.host_id == "web1"
    assert rel.payload == {"host": "web1", "by": "op", "reason": "venv verified by hand"}
    code, out, _ = _hold(env, capsys, "list", "--state", str(env.state))
    assert code == 0 and json.loads(out) == []

    env.use(Script().stop_after("pre_read"))
    code, _, _ = _run(env, capsys, "--plan-only")
    assert code == 0


def test_release_without_an_open_hold_exits_2(env, capsys):
    """decision 0026: only an open hold can be released."""
    code, _, err = _hold(
        env, capsys, "release", "--state", str(env.state), "--host", "web1",
        "--by", "op", "--reason", "x",
    )  # fmt: skip
    assert code == 2 and "no open hold" in err
    assert _ledger(env, "host_hold_release") == []


def test_a_hold_after_a_release_is_open_again(env, capsys):
    """The open check compares ledger row ids: a newer hold after a release is open."""
    s = Store(env.state)
    s.ledger_append("host_hold", "web1", {"host": "web1", "tag": "a", "reason": "one"})
    s.ledger_append("host_hold_release", "web1", {"host": "web1", "by": "op", "reason": "ok"})
    s.ledger_append("host_hold", "web1", {"host": "web1", "tag": "b", "reason": "two"})
    s.ledger_append("host_hold", "web2", {"host": "web2", "tag": "c", "reason": "three"})
    s.close()
    code, out, _ = _hold(env, capsys, "list", "--state", str(env.state))
    got = json.loads(out)
    assert code == 0 and [(h["host"], h["reason"]) for h in got] == [
        ("web1", "two"),
        ("web2", "three"),
    ]


def test_payload_error_salvages_rollback_facts_and_still_holds(env, capsys, monkeypatch):
    """Carry-forward (Task 2) + decision 0026: when the result cannot be built, the ledger row
    keeps install_sent, backups, before and host_hold, and the hold row is still written."""

    def bad(res):
        raise ValueError("cannot build")

    monkeypatch.setattr(cli, "_payload", bad)
    env.use(_held_run())
    code, _, err = _run(env, capsys)
    assert code == 1 and "cannot build" in err
    row = env.rows()[-1].payload
    assert row["install_sent"] is True and row["host_hold"] is True
    assert row["backups"] == [f"{TREE}/requirements.txt.bak.20261123-run-7"]
    assert row["before"]["examplepkg"] == "1.2.0"
    assert len(_ledger(env, "host_hold")) == 1


def test_broken_payload_defaults_install_sent_true_when_unreadable():
    """Carry-forward (Task 2): an unreadable install_sent is assumed sent (it may have run)."""

    class Weird:
        outcome = "failed"

        @property
        def lane(self):
            raise RuntimeError("no")

    code, payload, _ = cli._broken_payload(Weird(), "change_pip", "x")
    assert code == 1 and payload["install_sent"] is True
    assert payload["backups"] == [] and payload["before"] == {}


def test_broken_payload_carries_write_sent():
    """Plan 5 task 1: the npm lane's write_sent is salvaged next to install_sent."""
    from types import SimpleNamespace

    res = SimpleNamespace(
        outcome="failed", install_sent=False, write_sent=True, backups=[], before={}
    )
    _, payload, _ = cli._broken_payload(res, "change_npm", "x")
    assert payload["write_sent"] is True and payload["install_sent"] is False


def test_broken_payload_write_sent_defaults_true_when_unreadable():
    class Weird:
        outcome = "failed"

        @property
        def lane(self):
            raise RuntimeError("no")

    _, payload, _ = cli._broken_payload(Weird(), "change_pip", "x")
    assert payload["write_sent"] is True


def test_unreadable_holds_fail_closed(env, capsys, monkeypatch):
    """decision 0026: when the holds cannot be read, the run is refused (exit 2) before any
    runner is created."""

    class NoStore:
        def __init__(self, path):
            raise OSError("locked")

    monkeypatch.setattr(cli, "Store", NoStore)
    env.use([])
    code, _, err = _run(env, capsys)
    assert code == 2 and "OSError: locked" in err
    assert env.runner.calls == []


def test_hold_row_survives_an_unserialisable_result(env, capsys, monkeypatch):
    """decision 0026: the hold row is written on its own, before the result is serialised,
    so a JSON error can never lose it."""
    monkeypatch.setattr(cli, "_payload", lambda *a, **k: {"outcome": "failed", "x": object()})
    env.use(_held_run())
    code, out, err = _run(env, capsys)
    assert code == 1 and out == "" and "cannot serialise the result" in err
    (hold,) = _ledger(env, "host_hold")
    assert hold.payload["host"] == "web1" and "rollback_install" in hold.payload["reason"]


def test_apply_refusal_carries_the_change_keys(env, capsys):
    """decision 0021: a refusal in apply mode has the same keys as a change result."""
    code, out, _ = _run(env, capsys, host="nope")
    doc = json.loads(out)
    assert code == 2 and doc["refused"] == "unknown host 'nope'"
    assert (doc["pickups"], doc["rollback"], doc["host_hold"]) == ([], "not_needed", False)


class _FlakyStore:
    """Store whose host_hold append fails ``fails`` times (OSError), the rest is real."""

    fails = 1

    def __init__(self, path):
        self._s = Store(path)

    def ledger_append(self, kind, host_id, payload):
        if kind == "host_hold" and _FlakyStore.fails > 0:
            _FlakyStore.fails -= 1
            raise OSError("database is locked")
        return self._s.ledger_append(kind, host_id, payload)

    def __getattr__(self, name):
        return getattr(self._s, name)


@pytest.mark.parametrize("fails", [1, 3])
def test_hold_append_failure_still_holds_the_host(env, capsys, monkeypatch, fails):
    """Fix round 1, ruling 1 / decision 0026: one locked-DB failure is retried (0.5 s apart);
    when all 3 tries fail, the change_pip row with host_hold true still holds the host, and
    a release closes it."""
    _FlakyStore.fails = fails
    slept = []
    monkeypatch.setattr(cli, "_sleep", slept.append)
    monkeypatch.setattr(cli, "Store", _FlakyStore)
    env.use(_held_run())
    code, _, err = _run(env, capsys)
    assert code == 1
    assert slept.count(0.5) == min(fails, 2)
    holds = _ledger(env, "host_hold")
    assert len(holds) == (1 if fails < 3 else 0)
    if fails == 3:
        assert "HOST HOLD NOT RECORDED" in err
    monkeypatch.setattr(cli, "Store", Store)
    env.use([])
    code, _, err = _run(env, capsys, "--plan-only")
    assert code == 2 and "host held since" in err and env.runner.calls == []
    code, out, _ = _hold(env, capsys, "list", "--state", str(env.state))
    (h,) = json.loads(out)
    assert h["host"] == "web1" and h["tag"] == "run-7" and "rollback_install" in h["reason"]
    code, _, _ = _hold(
        env, capsys, "release", "--state", str(env.state), "--host", "web1",
        "--by", "op", "--reason", "verified",
    )  # fmt: skip
    assert code == 0
    env.use(Script().stop_after("pre_read"))
    code, _, _ = _run(env, capsys, "--plan-only")
    assert code == 0


@pytest.mark.parametrize("make", ["missing", "empty"])
def test_state_db_without_bootstrap_is_refused(env, capsys, make):
    """Fix round 1, ruling 5: a mistyped --state (no file, or a DB with no config_bootstrap
    row) is refused with one line, exit 2, and a missing file is not created."""
    bad = env.tmp / "typo.db"
    if make == "empty":
        Store(bad).close()
    env.use([])
    a = env.argv()
    a[a.index("--state") + 1] = str(bad)
    for argv in (
        a,
        [*a, "--plan-only"],
        ["hold", "list", "--state", str(bad)],
        ["hold", "release", "--state", str(bad), "--host", "web1", "--by", "op", "--reason", "x"],
    ):
        code = cli.main(argv)
        _out, err = capsys.readouterr()
        assert code == 2 and len(err.strip().splitlines()) == 1, (argv, err)
        assert "config_bootstrap" in err or "state" in err
        assert env.runner.calls == []
    assert bad.exists() == (make == "empty")


@pytest.mark.parametrize("make", ["foreign_sqlite", "not_sqlite"])
def test_foreign_state_file_is_refused_untouched(env, capsys, make):
    """Final review I2: a --state that is not ours (another app's SQLite DB, or not SQLite
    at all) is probed read-only and refused, exit 2: its bytes, its mode and the absence
    of -wal/-shm files are unchanged (no chmod, no tables, no WAL)."""
    import os
    import sqlite3

    bad = env.tmp / "other.db"
    if make == "foreign_sqlite":
        con = sqlite3.connect(bad)
        con.execute("CREATE TABLE things (id INTEGER PRIMARY KEY, name TEXT)")
        con.execute("INSERT INTO things (name) VALUES ('x')")
        con.commit()
        con.close()
    else:
        bad.write_bytes(b"just some text, not a database\n")
    bad.chmod(0o644)
    before = (bad.read_bytes(), os.stat(bad).st_mode)
    env.use([])
    a = env.argv()
    a[a.index("--state") + 1] = str(bad)
    for argv in (
        a,
        [*a, "--plan-only"],
        ["hold", "list", "--state", str(bad)],
        ["hold", "release", "--state", str(bad), "--host", "web1", "--by", "op", "--reason", "x"],
    ):
        code = cli.main(argv)
        _out, err = capsys.readouterr()
        assert code == 2 and len(err.strip().splitlines()) == 1, (argv, err)
        assert env.runner.calls == []
        assert (bad.read_bytes(), os.stat(bad).st_mode) == before
        for suffix in ("-wal", "-shm", "-journal"):
            assert not (env.tmp / f"other.db{suffix}").exists(), suffix


def test_change_started_row_precedes_the_change_row_and_holds_nothing(env, capsys):
    """Final review I5: an apply records `change_started` {host, tag, tree} before the first
    write; the change row closes it, so no hold is left."""
    code, _, _ = _run(env, capsys)
    assert code == 0
    s = Store(env.state)
    try:
        kinds = [(r.kind, r.payload) for r in s.ledger() if r.kind.startswith("change_")]
    finally:
        s.close()
    start = {"host": "web1", "tag": "run-7", "tree": TREE, "lane": "pip", "waivers": NO_WAIVERS}
    assert kinds[0] == ("change_started", start)
    assert [k for k, _ in kinds] == ["change_started", "change_pip"]
    code, out, _ = _hold(env, capsys, "list", "--state", str(env.state))
    assert code == 0 and json.loads(out) == []


def test_process_dying_mid_change_holds_the_host(env, capsys, monkeypatch):
    """Final review I5: the process stops after the start was recorded and before the
    change row: the next run is refused until a person releases the host."""
    real = cli.run_change

    def dies(*a, **k):
        k["on_write_start"]()
        raise KeyboardInterrupt  # SIGINT / the process killed mid-change

    monkeypatch.setattr(cli, "run_change", dies)
    with pytest.raises(KeyboardInterrupt):
        cli.main(env.argv())
    capsys.readouterr()
    assert env.rows() == []
    monkeypatch.setattr(cli, "run_change", real)
    env.use([])
    code, _, err = _run(env, capsys)
    assert code == 2 and "change run-7 started and never finished" in err
    assert env.runner.calls == []
    code, _, _ = _hold(
        env, capsys, "release", "--state", str(env.state), "--host", "web1",
        "--by", "op", "--reason", "venv checked by hand",
    )  # fmt: skip
    assert code == 0
    env.use(change())
    code, _, _ = _run(env, capsys)  # the same tag again: its own change row closes it
    assert code == 0
    code, out, _ = _hold(env, capsys, "list", "--state", str(env.state))
    assert code == 0 and json.loads(out) == []


class _NoStartStore(_FlakyStore):
    def ledger_append(self, kind, host_id, payload):
        if kind == "change_started":
            raise OSError("disk full")
        return self._s.ledger_append(kind, host_id, payload)


def test_change_start_not_recorded_is_did_not_run_and_writes_nothing(env, capsys, monkeypatch):
    """Final review I5: if the start row cannot be appended, nothing is written on the host."""
    monkeypatch.setattr(cli, "Store", _NoStartStore)
    env.use([*preflight(), *probe(), *preview(), *probe()])
    code, out, _err = _run(env, capsys)
    doc = json.loads(out)
    assert code == 2 and doc["outcome"] == "did_not_run"
    assert "could not record the change start" in doc["refused"] and "disk full" in doc["refused"]
    env.runner.assert_done()
    writes = [c for c in env.runner.calls if c.argv[0] in ("cp", "tee", "touch", "rm")]
    assert writes == [] and not any("--no-deps" in c.argv for c in env.runner.calls)
    assert _ledger(env, "change_started") == []


def test_pickup_unit_comes_from_the_pickup_result_not_the_position(env, capsys, monkeypatch):
    """Final review M4: each pickup in the JSON names the unit its PickupResult carries,
    never a name zipped by position from the config."""
    from autohotfix.engine.change import ChangeResult
    from autohotfix.lanes.result import Step
    from autohotfix.pickup.run import PickupResult

    p = PickupResult("site.service", True, True, False, (Step("verify", True, "x"),))
    fake = ChangeResult("passed", True, None, (p,), "not_needed", (), None, False)
    monkeypatch.setattr(cli, "run_change", lambda *a, **k: fake)
    env.use([])
    code, out, _ = _run(env, capsys)
    assert code == 0
    (got,) = json.loads(out)["pickups"]
    assert got["unit"] == "site.service"


def _npm_doc():
    doc = _doc()
    doc["hosts"][0]["trees"][0].update(kind="npm", manifest="package.json")
    return doc


def _npm_argv(env, *extra, pkg=("examplepkg@1.2.3",)):
    argv = env.argv(*extra, pkg=())
    argv[1] = "npm"
    for p in pkg:
        argv += ["--pkg", p]
    return argv


def _npm_change(tail):
    from tests.engine.test_change import npm_change

    return npm_change(tail)


@pytest.fixture
def npm_env(env, monkeypatch):
    from tests.lanes.test_npm_lane import good_fetcher as npm_fetcher

    env.reconfig(_npm_doc())
    env.fetcher = npm_fetcher()
    pip_use = env.use

    def use(script):  # npm passes the fetch cap to _make_fetcher
        pip_use(script)
        monkeypatch.setattr(cli, "_make_fetcher", lambda *cap: env.fetcher)

    env.use = use
    env.use(_npm_change(restart()))
    return env


def test_npm_change_passes_and_is_recorded_as_change_npm(npm_env, capsys):
    """Plan 4 task 9: `lane npm` end to end: same JSON, exit codes and ledger as pip, with
    kind change_npm and a change_started row naming the npm lane."""
    code, out, _ = _run_argv(_npm_argv(npm_env), capsys)
    doc = json.loads(out)
    assert code == 0 and doc["outcome"] == "passed" and doc["mode"] == "apply"
    assert doc["rollback"] == "not_needed" and doc["host_hold"] is False
    npm_env.runner.assert_done()
    (started,) = _ledger(npm_env, "change_started")
    assert started.payload == {
        "host": "web1", "tag": "run-7", "tree": TREE, "lane": "npm", "waivers": NO_WAIVERS
    }  # fmt: skip
    (row,) = _ledger(npm_env, "change_npm")
    assert row.payload["outcome"] == "passed"
    assert _ledger(npm_env, "change_pip") == []


def test_npm_failed_rollback_holds_the_host_and_next_npm_run_exits_2(npm_env, capsys):
    """0026: npm ci on the old lock fails: host_hold; the next `lane npm` on that host is
    refused before any command ("host held")."""
    from tests.engine.test_change import npm_rollback

    tail = [*restart(precheck_rc=1), *npm_rollback(ci_rc=1, installed="1.2.3"), *verify_only()]
    npm_env.use(_npm_change(tail))
    code, out, _ = _run_argv(_npm_argv(npm_env), capsys)
    doc = json.loads(out)
    assert code == 1 and doc["host_hold"] is True and doc["rollback"] == "failed"
    npm_env.runner.assert_done()
    (hold,) = _ledger(npm_env, "host_hold")
    assert "rollback_install" in hold.payload["reason"]
    npm_env.use([])
    code, out, err = _run_argv(_npm_argv(npm_env), capsys)
    assert code == 2 and f"host held since {hold.at}" in err
    assert npm_env.runner.calls == []


def test_npm_scoped_pkg_splits_on_the_last_at(env):
    a = cli._parser().parse_args(_npm_argv(env, pkg=("@s/x@1.2.3", "examplepkg@2.0.0-rc.1")))
    assert a.pkg == [("@s/x", "1.2.3"), ("examplepkg", "2.0.0-rc.1")]
    assert a.allow_new is False and a.allow_major is False


@pytest.mark.parametrize(
    "bad", ["x", "x@", "@s/x", "@1.2.3", "x@1.2", "x==1.2.3", "x@^1.2.3", "a b@1.2.3", "x@1.2.3@4"]
)
def test_npm_bad_pkg_exits_2_one_line(env, capsys, bad):
    with pytest.raises(SystemExit) as ei:
        cli.main(_npm_argv(env, pkg=(bad,)))
    assert ei.value.code == 2
    err = capsys.readouterr().err
    assert len(err.strip().splitlines()) == 1 and "Traceback" not in err
    assert env.runner.calls == []


def test_pip_keeps_pep440_pkg(env, capsys):
    with pytest.raises(SystemExit) as ei:
        cli.main(env.argv(pkg=("examplepkg@1.2.3",)))
    assert ei.value.code == 2
    capsys.readouterr()


# ------------------------------------------- waivers are recorded with who and why (0011)

NO_WAIVERS = {
    "allow_new": False,
    "allow_major": False,
    "waive_age": False,
    "by": None,
    "reason": None,
}
BY_OP = ("--by", "op", "--reason", "changelog reviewed")


def _all_rows(env):
    s = Store(env.state)
    try:
        return [r for r in s.ledger() if r.kind != "config_bootstrap"]
    finally:
        s.close()


@pytest.mark.parametrize("lane", ["pip", "npm"])
@pytest.mark.parametrize(
    "extra",
    [
        ("--allow-major",),
        ("--allow-new",),
        ("--allow-new", "--allow-major", "--by", "op"),
        ("--allow-major", "--reason", "changelog reviewed"),
        ("--allow-major", "--by", "", "--reason", "x"),
        ("--allow-major", "--by", "   ", "--reason", "x"),
        ("--allow-major", "--by", "op", "--reason", "two\nlines"),
        ("--allow-major", "--by", "op", "--reason", "tab\there"),
        ("--allow-major", "--by", "o" * 201, "--reason", "x"),
        ("--allow-major", "--by", "op", "--reason", "r" * 201),
        ("--allow-major", "--plan-only"),
        ("--waive-age",),
        ("--waive-age", "--by", "op"),
    ],
)
def test_waiver_without_a_good_who_and_why_exits_2_before_anything(env, capsys, lane, extra):
    """0011: a waiver needs who and why (non-empty, one line, <= 200 chars). Refused with
    one line before any runner call and before any ledger row."""
    argv = env.argv(*extra) if lane == "pip" else _npm_argv(env, *extra)
    try:
        code = cli.main(argv)
    except SystemExit as e:
        code = e.code
    out, err = capsys.readouterr()
    assert code == 2 and out == ""
    assert len(err.strip().splitlines()) == 1 and "Traceback" not in err
    assert env.runner.calls == [] and _all_rows(env) == []


def test_unwaived_runs_record_no_waivers(env, capsys):
    code, _, _ = _run(env, capsys)
    assert code == 0
    rows = _all_rows(env)
    assert [r.kind for r in rows] == ["change_started", "change_pip"]
    assert all(r.payload["waivers"] == NO_WAIVERS for r in rows)


def test_waived_npm_change_records_who_and_why_in_both_rows(npm_env, capsys):
    want = {
        "allow_new": False,
        "allow_major": True,
        "waive_age": False,
        "by": "op",
        "reason": "changelog reviewed",
    }
    code, out, _ = _run_argv(_npm_argv(npm_env, "--allow-major", *BY_OP), capsys)
    assert code == 0 and json.loads(out)["waivers"] == want
    rows = _all_rows(npm_env)
    assert [r.kind for r in rows] == ["change_started", "change_npm"]
    assert all(r.payload["waivers"] == want for r in rows)


def test_waived_plan_only_records_the_waivers(npm_env, capsys):
    from tests.lanes.test_npm_lane import Script as NpmScript

    npm_env.use([e for _, e in NpmScript().preview_only().items])
    argv = _npm_argv(npm_env, "--plan-only", "--allow-new", *BY_OP)
    code, _, _ = _run_argv(argv, capsys)
    assert code == 0
    (row,) = _all_rows(npm_env)
    assert row.kind == "lane_npm_plan"
    want = {
        "allow_new": True,
        "allow_major": False,
        "waive_age": False,
        "by": "op",
        "reason": "changelog reviewed",
    }
    assert row.payload["waivers"] == want


def test_waived_pip_change_reaches_run_change_and_is_recorded(env, capsys, monkeypatch):
    """The waiver flags are shared by both lanes."""
    from autohotfix.engine.change import ChangeResult
    from autohotfix.engine.decide import Waivers

    seen = {}

    def fake(*a, **k):
        seen["waivers"] = a[8]
        k["on_write_start"]()
        return ChangeResult("passed", True, None, (), "not_needed", (), None, False)

    monkeypatch.setattr(cli, "run_change", fake)
    env.use([])
    code, _, _ = _run(env, capsys, "--allow-new", *BY_OP)
    assert code == 0 and seen["waivers"] == Waivers(allow_new_packages=True)
    want = {
        "allow_new": True,
        "allow_major": False,
        "waive_age": False,
        "by": "op",
        "reason": "changelog reviewed",
    }
    assert [r.payload["waivers"] for r in _all_rows(env)] == [want, want]


def test_who_and_why_without_a_waiver_are_accepted_and_recorded(env, capsys):
    """Choice: --by/--reason with no waiver flag is harmless; it is recorded as given."""
    code, _, _ = _run(env, capsys, *BY_OP)
    assert code == 0
    want = {
        "allow_new": False,
        "allow_major": False,
        "waive_age": False,
        "by": "op",
        "reason": "changelog reviewed",
    }
    assert all(r.payload["waivers"] == want for r in _all_rows(env))


def test_refusal_rows_record_the_waivers_too(env, capsys):
    code, _, _ = _run(env, capsys, "--allow-new", *BY_OP, tree="/srv/nope")
    assert code == 2
    (row,) = _all_rows(env)
    assert row.kind == "change_pip" and row.payload["waivers"]["allow_new"] is True


def test_npm_waivers_and_fetcher_cap_reach_the_change(npm_env, capsys, monkeypatch):
    """Ruling 3: npm builds UrllibFetcher(max_bytes=NPM_FETCH_MAX_BYTES); pip the default.
    --allow-new / --allow-major become the change's Waivers."""
    from autohotfix.engine.change import ChangeResult
    from autohotfix.engine.decide import Waivers
    from autohotfix.lanes.npm import NPM_LANE
    from autohotfix.registry import NPM_FETCH_MAX_BYTES

    made, seen = [], {}

    class Rec:
        def __init__(self, **kw):
            made.append(kw)

    def fake(*a, **k):
        seen["lane"], seen["fetcher"], seen["waivers"] = a[0], a[6], a[8]
        return ChangeResult("passed", True, None, (), "not_needed", (), None, False)

    npm_env.use([])
    monkeypatch.setattr(cli, "UrllibFetcher", Rec)
    monkeypatch.setattr(cli, "_make_fetcher", _real_make_fetcher)  # undo the env's fake
    monkeypatch.setattr(cli, "run_change", fake)
    code, _, _ = _run_argv(_npm_argv(npm_env, "--allow-new", "--allow-major", *BY_OP), capsys)
    assert code == 0
    assert seen["lane"] is NPM_LANE and seen["waivers"] == Waivers(
        allow_new_packages=True, allow_major=True
    )
    assert made == [{"max_bytes": NPM_FETCH_MAX_BYTES}] and isinstance(seen["fetcher"], Rec)
    made.clear()
    _real_make_fetcher()  # what the pip lane calls: the default cap
    assert made == [{}]


_real_make_fetcher = cli._make_fetcher


def _run_argv(argv, capsys):
    code = cli.main(argv)
    out, err = capsys.readouterr()
    return code, out, err


def test_npm_plan_only_records_lane_npm_plan_and_writes_nothing(npm_env, capsys):
    from tests.lanes.test_npm_lane import Script as NpmScript

    npm_env.use([e for _, e in NpmScript().preview_only().items])
    code, out, _ = _run_argv(_npm_argv(npm_env, "--plan-only"), capsys)
    doc = json.loads(out)
    assert code == 0 and doc["mode"] == "preview" and doc["decision"]["verdict"] == "apply"
    npm_env.runner.assert_done()
    assert len(_ledger(npm_env, "lane_npm_plan")) == 1
    assert _ledger(npm_env, "change_started") == []


# ------------------------------------------- --tag is checked like the lanes do (final M3)


@pytest.mark.parametrize("lane", ["pip", "npm"])
@pytest.mark.parametrize("bad", ["bad tag", "-x", "", "a/b", "t" * 42, "x;rm"])
def test_bad_tag_exits_2_before_anything(env, capsys, lane, bad):
    """Final review M3: an unsafe --tag is refused by the argument parser with the lanes'
    own rule, before any runner call or ledger row."""
    extra = ("--tag", bad)
    argv = env.argv(*extra) if lane == "pip" else _npm_argv(env, *extra)
    with pytest.raises(SystemExit) as ei:
        cli.main(argv)
    out, err = capsys.readouterr()
    assert ei.value.code == 2 and out == ""
    assert len(err.strip().splitlines()) == 1 and "Traceback" not in err
    assert env.runner.calls == [] and _all_rows(env) == []


def _take_lock(env):
    from autohotfix.state.lock import host_lock

    return host_lock(env.state, "web1")


def test_busy_host_lock_exits_2_and_sends_nothing(env, capsys):
    """decision 0032: a second writer on the host waits, then refuses; nothing reaches it."""
    env.use([])
    with _take_lock(env):
        code, out, err = _run(env, capsys)
    doc = json.loads(out)
    assert code == 2 and "host lock busy" in doc["refused"] and "host lock busy" in err
    assert env.runner.calls == []
    (row,) = env.rows()[-1:]
    assert row.kind == "change_pip" and "host lock busy" in row.payload["refused"]


def test_busy_host_lock_in_plan_only_uses_the_plan_kind(env, capsys):
    env.use([])
    with _take_lock(env):
        code, out, _ = _run(env, capsys, "--plan-only")
    assert code == 2 and "host lock busy" in json.loads(out)["steps"][0]["detail"]
    assert env.rows()[-1].kind == "lane_pip_plan" and env.runner.calls == []


def test_hold_is_checked_after_the_lock_is_taken(env, capsys, monkeypatch):
    """The other writer holds the lock, records a hold and lets go while we wait: the hold
    check runs only afterwards, so it sees the hold and refuses."""
    env.use([])
    lock = _take_lock(env)
    lock.__enter__()
    real = cli._sleep

    def release_with_hold(s):
        st = Store(env.state)
        st.ledger_append("host_hold", "web1", {"host": "web1", "tag": "x", "reason": "other run"})
        st.close()
        lock.__exit__(None, None, None)
        monkeypatch.setattr(cli, "_sleep", real)

    monkeypatch.setattr(cli, "_sleep", release_with_hold)
    code, _, err = _run(env, capsys)
    assert code == 2 and "host held since" in err and "other run" in err
    assert env.runner.calls == []


def test_bad_host_id_is_exit_2_without_a_row(env, capsys):
    before = len(env.rows())
    code, out, err = _run(env, capsys, host="../x")
    assert code == 2 and out == "" and "host lock" in err and len(env.rows()) == before


def test_lock_is_released_after_the_run(env, capsys):
    code, _, _ = _run(env, capsys)
    assert code == 0
    with _take_lock(env):  # would raise LockTimeout if the run had kept it
        pass


def test_lane_keys_dir_with_missing_host_key_is_did_not_run(env, capsys):
    """decisions 0021, 0053 r5: `--keys-dir` with no key for the host: exit 2, nothing sent."""
    kd = env.tmp / "keys"
    kd.mkdir()
    argv = env.argv()
    i = argv.index("--key")
    argv[i : i + 2] = ["--keys-dir", str(kd)]
    assert cli.main(argv) == 2
    out, err = capsys.readouterr()
    assert f"no key for host web1 in {kd}" in out + err
    assert json.loads(out)["outcome"] == "did_not_run"
    assert env.rows()[-1].payload["outcome"] == "did_not_run"
    assert env.runner.calls == []


def test_cli_waive_age_needs_by_and_reason(env, capsys):
    """decisions 0066, 0011: --waive-age without who and why exits 2 before any runner call
    or ledger row."""
    try:
        code = cli.main(env.argv("--waive-age"))
    except SystemExit as e:
        code = e.code
    out, err = capsys.readouterr()
    assert code == 2 and out == "" and "--waive-age" in err and "0066" in err
    assert env.runner.calls == [] and _all_rows(env) == []


def test_cli_waive_age_recorded_in_every_row(env, capsys, monkeypatch):
    """decisions 0066, 0011: the change runs with waive_age and both ledger rows say so."""
    from autohotfix.engine.change import ChangeResult
    from autohotfix.engine.decide import Waivers

    seen = {}

    def fake(*a, **k):
        seen["waivers"] = a[8]
        k["on_write_start"]()
        return ChangeResult("passed", True, None, (), "not_needed", (), None, False)

    monkeypatch.setattr(cli, "run_change", fake)
    env.use([])
    code, _, _ = _run(env, capsys, "--waive-age", *BY_OP)
    assert code == 0 and seen["waivers"] == Waivers(waive_age=True)
    want = {**NO_WAIVERS, "waive_age": True, "by": "op", "reason": "changelog reviewed"}
    rows = _all_rows(env)
    assert [r.kind for r in rows] == ["change_started", "change_pip"]
    assert [r.payload["waivers"] for r in rows] == [want, want]


# ---- decision 0081 r4 (review r1 #3): no waiver bypasses a package hold


def _set_pkg_hold(env, package="examplepkg", until=None):
    until = until or (NOW + timedelta(days=1)).isoformat()
    s = Store(env.state)
    try:
        payload = {"tree": TREE, "package": package, "by": "op", "reason": "breaks the app",
                   "until": until}  # fmt: skip
        s.ledger_append("pkg_hold_set", "web1", payload)
    finally:
        s.close()


@pytest.mark.parametrize("lane", ["pip", "npm"])
def test_lane_refuses_a_held_package_whatever_the_waivers(request, capsys, lane):
    """decision 0081 r4: `lane` apply refuses a held package (exit 2, no runner) even with
    --allow-major and --allow-new; the message says to release the package hold."""
    e = request.getfixturevalue("npm_env" if lane == "npm" else "env")
    _set_pkg_hold(e, "ExamplePkg")
    waive = ("--allow-new", "--allow-major", *BY_OP)
    argv = _npm_argv(e, *waive) if lane == "npm" else e.argv(*waive)
    code, _, err = _run_argv(argv, capsys)
    assert code == 2 and e.runner.calls == []
    assert "package hold" in err and "examplepkg" in err and "release" in err
    assert _ledger(e, "change_started") == []


def test_lane_unreadable_package_holds_exit_2(env, capsys):
    """decision 0021: package holds that cannot be read refuse the apply before any runner."""
    _set_pkg_hold(env, until="not a time")
    code, _, err = _run(env, capsys)
    assert code == 2 and env.runner.calls == [] and "cannot read package holds" in err


def test_lane_hands_the_package_holds_to_the_change(env, capsys, monkeypatch):
    """review r1 #3: the change gets the package holds, so its pre-write re-preview refuses a
    change set that would pull in a held package."""
    from autohotfix.engine.change import ChangeResult

    _set_pkg_hold(env, "otherpkg")
    seen = []

    def fake(*a, **k):
        seen.append(k.get("pkg_holds"))
        return ChangeResult("passed", True, None, (), "not_needed", (), None, False)

    env.use([])
    monkeypatch.setattr(cli, "run_change", fake)
    code, _, _ = _run(env, capsys)
    assert code == 0 and [set(h) for h in seen] == [{("web1", TREE, "otherpkg")}]
