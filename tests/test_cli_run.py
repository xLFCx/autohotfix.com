# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix run`: arguments, one JSON object on stdout, exit codes 0 / 1 / 2 (decision
0021). Fakes for the lane, the change and the runner; no host, no network."""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from autohotfix import _cli_run, cli
from autohotfix.cve import osv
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
            osv_fetcher=None,  # the fake lane lists no packages (test_run_cve.py)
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


def test_run_context_has_the_osv_fetcher_with_its_cap():
    """decision 0064 r3: `run` reads OSV through a fetcher capped at 5 MB per answer."""
    base = ["run", "--config-dir", "c", "--state", "s", "--keys-dir", "k", "--known-hosts", "f"]
    c = _cli_run._ctx(cli._parser().parse_args(base))
    assert c.osv_fetcher.max_bytes == osv.MAX_BYTES and c.osv is None


def test_secrets_dir_reaches_the_run_context(tmp_path):
    """decision 0050: `run --secrets-dir D` hands D to the run (the hypervisor secrets);
    without it the context has none and risky nets are needs_you."""
    p = cli._parser()
    base = ["run", "--config-dir", "c", "--state", "s", "--keys-dir", "k", "--known-hosts", "f"]
    a = p.parse_args([*base, "--secrets-dir", str(tmp_path)])
    assert _cli_run._ctx(a).secrets_dir == tmp_path
    assert _cli_run._ctx(p.parse_args(base)).secrets_dir is None


# ---- --key | --keys-dir (decision 0053 r5) ----


def test_run_keys_dir_resolves_per_host(env, capsys):
    """decision 0053 r5: `--keys-dir K` gives each host its own `K/host-<id>.key`."""
    _simple(env)
    assert cli.main(_argv(env)) == 0
    assert env.keys_used == [env.keys / "host-web1.key"]


def test_run_with_one_key_uses_it_for_every_host(env, capsys, tmp_path):
    _simple(env)
    key = tmp_path / "one.key"
    key.write_text("k")
    key.chmod(0o600)
    argv = [a if a != str(env.keys) else str(key) for a in _argv(env)]
    argv[argv.index("--keys-dir")] = "--key"
    assert cli.main(argv) == 0
    assert env.keys_used == [key]


def test_run_key_and_keys_dir_together_is_usage_error(env, capsys):
    with pytest.raises(SystemExit) as ex:
        cli.main([*_argv(env), "--key", str(env.keys / "host-web1.key")])
    assert ex.value.code == 2 and "not allowed with" in capsys.readouterr().err
    assert env.made == []


def test_run_without_key_or_keys_dir_is_usage_error(env, capsys):
    argv = _argv(env)
    i = argv.index("--keys-dir")
    with pytest.raises(SystemExit) as ex:
        cli.main(argv[:i] + argv[i + 2 :])
    assert ex.value.code == 2 and "--key" in capsys.readouterr().err


def test_missing_host_key_file_is_did_not_run(env, capsys):
    """decision 0021: no key for the host: nothing is sent to it, the row is did_not_run."""
    _simple(env)
    (env.keys / "host-web1.key").unlink()
    assert cli.main(_argv(env)) == 2
    (row,) = _out(capsys)["rows"]
    assert row["status"] == "did_not_run" and env.made == []
    assert row["why"] == f"no key for host web1 in {env.keys}"


@pytest.mark.parametrize(
    "base",
    [
        ["lane", "pip", "--config-dir", "c", "--state", "s", "--host", "web1", "--tree", "/t",
         "--pkg", "x==1", "--known-hosts", "f"],
        ["reboot", "--config-dir", "c", "--state", "s", "--known-hosts", "f", "--host", "web1",
         "--by", "op", "--reason", "r"],
        ["revert", "apply", "--state", "s", "--config-dir", "c", "--host", "web1", "--snapshot",
         "s1", "--secrets-dir", "d", "--known-hosts", "f", "--confirm", "s1", "--by", "op",
         "--reason", "r"],
    ],
)  # fmt: skip
def test_engine_commands_take_key_or_keys_dir(base, capsys):
    """decision 0053 r5: lane, reboot and revert take `--key` or `--keys-dir`, exactly one."""
    p = cli._parser()
    a = p.parse_args([*base, "--keys-dir", "k"])
    assert (str(a.keys_dir), a.key) == ("k", None)
    a = p.parse_args([*base, "--key", "k1"])
    assert (str(a.key), a.keys_dir) == ("k1", None)
    for extra in ([], ["--key", "k1", "--keys-dir", "k"]):
        with pytest.raises(SystemExit) as ex:
            p.parse_args([*base, *extra])
        assert ex.value.code == 2


def test_progress_flag_reaches_the_ctx(env, monkeypatch):
    """0081 r1: `run --progress PATH` is optional; `reboot` does not take it."""
    a = cli._parser().parse_args([*_argv(env), "--progress", str(env.tmp / "p.json")])
    assert _cli_run._ctx(a).progress == env.tmp / "p.json"
    a = cli._parser().parse_args(_argv(env))
    assert _cli_run._ctx(a).progress is None
