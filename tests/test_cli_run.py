# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix run`: arguments, one JSON object on stdout, exit codes 0 / 1 / 2 (decision
0021). Fakes for the lane, the change and the runner; no host, no network."""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from autohotfix import _cli_run, cli
from autohotfix.engine.run import RunReport
from autohotfix.engine.schedule import RowPlan
from autohotfix.registry import NPM_FETCH_MAX_BYTES
from autohotfix.state.controls import KILL_SET
from tests.engine.test_run import NOW, Env, _doc, _simple


@pytest.fixture
def env(tmp_path, monkeypatch):
    e = Env(tmp_path, _doc(breaker={"needs_human": 5, "per_h": 24}))
    real = _cli_run._ctx

    def ctx(a):
        c = real(a)
        return replace(
            c,
            make_runner=e._runner,
            fetchers={"pip": e.fetcher, "npm": e.fetcher},
            now=lambda: NOW,
            lanes={"pip": e.lane},
            change=e._change,
            probe=e.ctx().probe,
            apt=e.ctx().apt,
            stale=e.ctx().stale,
            reboot=e.ctx().reboot,
            prune=e.ctx().prune,
            lock_timeout_s=0.0,
        )

    monkeypatch.setattr(_cli_run, "_ctx", ctx)
    return e


def _argv(e):
    return ["run", "--config-dir", str(e.cfg), "--state", str(e.state),
            "--keys-dir", str(e.keys), "--known-hosts", str(e.tmp / "kh")]  # fmt: skip


def _out(capsys):
    text = capsys.readouterr().out
    assert text.count("\n") == 1
    return json.loads(text)


def test_happy_path_exit_0_and_one_json_object(env, capsys):
    """decision 0021: every row reached a status and no change failed is exit 0."""
    _simple(env)
    assert cli.main(_argv(env)) == 0
    out = _out(capsys)
    assert out["outcome"] == "passed" and out["rows"][0]["status"] == "apply_now"
    assert out["changes"][0]["outcome"] == "passed"


def test_failed_change_exit_1(env, capsys):
    """decision 0021: a failed change is exit 1."""
    _simple(env)
    env.outcomes["examplepkg"] = ("failed", True)
    assert cli.main(_argv(env)) == 1
    assert _out(capsys)["outcome"] == "failed"


def test_kill_switch_exit_2_and_no_runner(env, capsys):
    """decision 0034: the kill switch stops `run`; no runner is made."""
    _simple(env)
    env.append(KILL_SET, None, {"by": "op", "reason": "incident"})
    assert cli.main(_argv(env)) == 2
    assert env.made == [] and _out(capsys)["outcome"] == "did_not_run"


def test_missing_argument_is_exit_2(env, capsys):
    with pytest.raises(SystemExit) as ex:
        cli.main(_argv(env)[:-2])
    assert ex.value.code == 2


@pytest.mark.parametrize(("outcome", "code"), [("passed", 0), ("failed", 1), ("did_not_run", 2)])
def test_exit_code_follows_the_report(env, capsys, monkeypatch, outcome, code):
    row = RowPlan("web1", "", "", None, None, "paused", "paused", None)
    monkeypatch.setattr(_cli_run, "run_once", lambda ctx: RunReport(outcome, (row,), "r"))
    assert cli.main(_argv(env)) == code
    assert _out(capsys)["outcome"] == outcome


def test_run_once_raising_is_exit_2_not_a_traceback(env, capsys, monkeypatch):
    def boom(ctx):
        raise RuntimeError("x")

    monkeypatch.setattr(_cli_run, "run_once", boom)
    assert cli.main(_argv(env)) == 2
    assert "RuntimeError" in capsys.readouterr().err


def test_default_fetchers_cap_npm_packuments():
    """The npm release list needs the packument cap, or it reads as LookupFailed."""
    f = _cli_run._make_fetchers()
    assert f["npm"].max_bytes == NPM_FETCH_MAX_BYTES
    assert set(f) == {"pip", "npm"}


def test_secrets_dir_reaches_the_run_context(tmp_path):
    """decision 0050: `run --secrets-dir D` hands D to the run (the hypervisor secrets);
    without it the context has none and risky nets are needs_you."""
    p = cli._parser()
    base = ["run", "--config-dir", "c", "--state", "s", "--keys-dir", "k", "--known-hosts", "f"]
    a = p.parse_args([*base, "--secrets-dir", str(tmp_path)])
    assert _cli_run._ctx(a).secrets_dir == tmp_path
    assert _cli_run._ctx(p.parse_args(base)).secrets_dir is None
