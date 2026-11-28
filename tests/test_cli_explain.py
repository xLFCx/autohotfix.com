# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix explain` and the pause views (decisions 0039, 0034, 0045). No host, no network."""

from __future__ import annotations

import json
from datetime import timedelta
from itertools import product

import pytest

from autohotfix import cli
from autohotfix.config import load_live
from autohotfix.engine.run import SUMMARY
from autohotfix.state.controls import KILL_SET, PAUSE, PAUSE_RELEASE, paused
from tests.engine.test_run import APP, NOW, Env, _doc, _host

WHO = ("--by", "op", "--reason", "testing")


def _env(tmp_path, paused_until=None, name="e"):
    doc = _doc([_host("web1", "192.0.2.10", [APP]), _host("web2", "192.0.2.11", [APP])])
    doc["hosts"][0]["paused_until"] = paused_until
    d = tmp_path / name
    d.mkdir()
    return Env(d, doc)


def _row(host, name, status, why, when=None):
    return {"host": host, "tree": APP, "name": name, "installed": "1.0.0", "target": "1.1.0",
            "status": status, "why": why, "when": when}  # fmt: skip


def _summary(env, rows, outcome="passed", reason="ok"):
    env.append(SUMMARY, None, {"outcome": outcome, "reason": reason, "kill_switch": None,
                               "breaker": None, "rows": rows, "changes": []})  # fmt: skip


def _cmd(env, capsys, *args):
    code = cli.main(["explain", "--config-dir", str(env.cfg), "--state", str(env.state), *args])
    out, err = capsys.readouterr()
    return code, (json.loads(out) if out else None), err


@pytest.fixture(autouse=True)
def _now(monkeypatch):
    monkeypatch.setattr(cli, "_now", lambda: NOW)


ROWS = [
    _row("web1", "examplepkg", "wait", "release is 3 h old, needs 24 h", "2026-11-25T09:00:00+00:00"),
    _row("web1", "Other_Pkg", "outside_window", "disruptive; window closed", "2026-11-25T10:00:00+00:00"),
    _row("web2", "examplepkg", "queued", "another pickup runs first on this host", "2026-11-24T13:00:00+00:00"),
    _row("web2", "bigpkg", "major", "major version 2.0.0 needs --allow-major", None),
]  # fmt: skip


def test_explain_lists_every_row_with_why_and_when(tmp_path, capsys):
    """decision 0039: wait, outside_window, queued and major rows each say why, and when."""
    env = _env(tmp_path)
    _summary(env, ROWS, "passed", "2 hosts, 4 rows")
    code, out, _ = _cmd(env, capsys)
    assert code == 0
    assert out["last_run"]["outcome"] == "passed" and out["last_run"]["at"]
    assert [r["status"] for r in out["rows"]] == ["wait", "outside_window", "queued", "major"]
    assert all(r["why"] for r in out["rows"])
    assert all(r["when"] for r in out["rows"] if r["status"] != "major")
    assert out["kill_switch"] is None and out["pauses"] == [] and out["holds"] == []


def test_explain_shows_apt_and_stale_rows_and_their_needs_human(tmp_path, capsys):
    """decision 0039: needs_you, reboot_work and outside_window rows say why (and when); an
    apt and a stale needs-human result come through the run's own reader."""
    env = _env(tmp_path)
    rows = [
        {**_row("web1", "examplelib", "needs_you", "no hypervisor to snapshot from"), "tree": "apt"},
        {**_row("web1", "kernelpkg", "reboot_work", "left for the reboot plan"), "tree": "apt"},
        {**_row("web2", "exampleapp.service", "outside_window", "restart; window closed",
                "2026-11-25T10:00:00+00:00"), "tree": "stale"},
    ]  # fmt: skip
    _summary(env, rows)
    for kind, host, tag in (("change_apt", "web1", "ta"), ("change_restart", "web2", "ts")):
        env.append(kind, host, {"outcome": "failed", "all_checks_ran": True, "tag": tag,
                                "tree": kind[7:] if kind == "change_apt" else "stale"})  # fmt: skip
    code, out, _ = _cmd(env, capsys)
    assert code == 0
    assert [(r["tree"], r["status"]) for r in out["rows"]] == [
        ("apt", "needs_you"), ("apt", "reboot_work"), ("stale", "outside_window")]  # fmt: skip
    assert all(r["why"] for r in out["rows"]) and out["rows"][2]["when"]
    assert sorted(n["tag"] for n in out["needs_human"]) == ["ta", "ts"]


def test_explain_filters_by_host_and_normalized_name(tmp_path, capsys):
    """decision 0039: --host and --name (normalized) narrow the rows."""
    env = _env(tmp_path)
    _summary(env, ROWS)
    _, out, _ = _cmd(env, capsys, "--host", "web2")
    assert [r["name"] for r in out["rows"]] == ["examplepkg", "bigpkg"]
    _, out, _ = _cmd(env, capsys, "--name", "other-pkg")
    assert [r["name"] for r in out["rows"]] == ["Other_Pkg"]
    _, out, _ = _cmd(env, capsys, "--host", "web1", "--name", "bigpkg")
    assert out["rows"] == []


def test_explain_with_no_run_yet(tmp_path, capsys):
    """decision 0039: no run_summary yet is last_run null and no rows, not an error."""
    code, out, _ = _cmd(capsys=capsys, env=_env(tmp_path))
    assert code == 0 and out["last_run"] is None and out["rows"] == []


def test_explain_uses_the_last_run_only(tmp_path, capsys):
    """decision 0039: an older run's rows are not mixed in."""
    env = _env(tmp_path)
    _summary(env, ROWS)
    _summary(env, [_row("web1", "newpkg", "wait", "young", "2026-11-26T00:00:00+00:00")])
    _, out, _ = _cmd(env, capsys)
    assert [r["name"] for r in out["rows"]] == ["newpkg"]


def test_explain_shows_the_kill_switch_while_set(tmp_path, capsys):
    """decision 0034: the switch stays visibly flagged in the explain output."""
    env = _env(tmp_path)
    env.append(KILL_SET, None, {"by": "op", "reason": "freeze"})
    _, out, _ = _cmd(env, capsys)
    assert out["kill_switch"]["by"] == "op" and out["kill_switch"]["reason"] == "freeze"


def test_explain_shows_holds_and_needs_human(tmp_path, capsys):
    """decision 0039: holds and open needs-human results come through the run's readers."""
    env = _env(tmp_path)
    env.append("host_hold", "web2", {"reason": "rollback not proven", "tag": "t1"})
    env.append("change_pip", "web1", {"outcome": "failed", "all_checks_ran": True,
                                      "tag": "t2", "tree": APP})  # fmt: skip
    _, out, _ = _cmd(env, capsys)
    assert [h["host"] for h in out["holds"]] == ["web2"]
    _, out, _ = _cmd(env, capsys, "--host", "web1")
    assert out["holds"] == [] and [n["tag"] for n in out["needs_human"]] == ["t2"]


def test_explain_on_a_corrupt_state_db_is_exit_2(tmp_path, capsys):
    """decision 0045: a state DB that cannot be read is "cannot tell" (exit 2), no output."""
    env = _env(tmp_path)
    env.state.write_bytes(b"this is not sqlite" * 50)
    code, out, err = _cmd(env, capsys)
    assert code == 2 and out is None and err.startswith("autohotfix:")


def test_explain_on_a_malformed_run_row_is_exit_2(tmp_path, capsys):
    """decision 0039: a row with no why is refused, never shown as if it explained itself."""
    env = _env(tmp_path)
    _summary(env, [{**ROWS[0], "why": ""}])
    code, out, err = _cmd(env, capsys)
    assert code == 2 and out is None and "no why" in err


def test_explain_on_an_unreadable_control_is_exit_2(tmp_path, capsys):
    """decision 0045: an unreadable pause row is "cannot tell", never an empty pauses list."""
    env = _env(tmp_path)
    env.append(PAUSE, "web1", {"by": "op", "reason": "x", "until": "garbage"})
    code, out, err = _cmd(env, capsys)
    assert code == 2 and out is None and "cannot tell" in err


# --- decision 0045: the pause views read what the engine reads --------------------------------

CFG_UNTIL = NOW + timedelta(days=2)


def _pause_list(env, capsys, *extra):
    code = cli.main(
        ["pause", "list", "--config-dir", str(env.cfg), "--state", str(env.state), *extra]
    )
    out, err = capsys.readouterr()
    return code, (json.loads(out) if out else None), err


def test_config_only_pause_appears_in_pause_list_and_explain(tmp_path, capsys):
    """decision 0045: a pause that lives only in the config shows in both views, named."""
    env = _env(tmp_path, CFG_UNTIL.isoformat())
    code, listed, _ = _pause_list(env, capsys)
    assert code == 0 and [(p["host"], p["source"]) for p in listed] == [("web1", "config")]
    assert listed[0]["by"] is None and listed[0]["until"] == CFG_UNTIL.isoformat()
    assert _cmd(env, capsys)[1]["pauses"] == listed


def test_ledger_only_and_both_sources_appear_once_per_source(tmp_path, capsys):
    """decision 0045: each live source is listed separately and named."""
    env = _env(tmp_path)
    env.append(PAUSE, "web2", {"by": "op", "reason": "maint", "until": CFG_UNTIL.isoformat()})
    _, listed, _ = _pause_list(env, capsys)
    assert [(p["host"], p["source"], p["by"]) for p in listed] == [("web2", "ledger", "op")]
    both = _env(tmp_path, CFG_UNTIL.isoformat(), name="both")
    both.append(PAUSE, "web1", {"by": "op", "reason": "maint", "until": CFG_UNTIL.isoformat()})
    _, listed, _ = _pause_list(both, capsys)
    assert [(p["host"], p["source"]) for p in listed] == [("web1", "config"), ("web1", "ledger")]
    assert _pause_list(both, capsys, "--host", "web2")[1] == []


def test_pause_list_with_unreadable_config_or_ledger_is_exit_2(tmp_path, capsys):
    """decision 0045: cannot read the config or a ledger pause row is exit 2, never []."""
    env = _env(tmp_path)
    env.append(PAUSE, "web1", {"by": "op", "reason": "x", "until": "garbage"})
    code, out, err = _pause_list(env, capsys)
    assert code == 2 and out is None and err
    bad = _env(tmp_path, name="badcfg")
    for p in bad.cfg.glob("v*.json"):
        p.write_text("{not json")
    code, out, err = _pause_list(bad, capsys)
    assert code == 2 and out is None and err


def _release(env, capsys):
    code = cli.main(["pause", "release", "--config-dir", str(env.cfg), "--state", str(env.state),
                     "--host", "web1", *WHO])  # fmt: skip
    out, err = capsys.readouterr()
    return code, out, err


def test_release_of_a_config_only_pause_refuses_with_the_config_hint(tmp_path, capsys):
    """decision 0045: the ledger command cannot lift a config pause and says where to."""
    env = _env(tmp_path, CFG_UNTIL.isoformat())
    code, out, err = _release(env, capsys)
    assert code == 2 and out == "" and "paused in the config (paused_until" in err
    assert "edit the config to lift it" in err
    assert not [r for r in env.rows() if r.kind == PAUSE_RELEASE]


def test_release_with_both_sources_lifts_the_ledger_one_and_says_config_holds(tmp_path, capsys):
    """decision 0045: the ledger pause is released and the config pause is reported as held."""
    env = _env(tmp_path, CFG_UNTIL.isoformat())
    env.append(PAUSE, "web1", {"by": "op", "reason": "maint", "until": CFG_UNTIL.isoformat()})
    code, out, err = _release(env, capsys)
    assert code == 0 and "config pause still holds" in err
    res = json.loads(out)
    assert res["source"] == "ledger" and res["config_pause_still_holds_until"]
    assert len([r for r in env.rows() if r.kind == PAUSE_RELEASE]) == 1
    _, listed, _ = _pause_list(env, capsys)
    assert [p["source"] for p in listed] == ["config"]


LEDGER = ("none", "open", "released", "expired")
STATES = list(product((False, True), LEDGER, ("before", "after")))


@pytest.mark.parametrize(("cfg_pause", "ledger", "when"), STATES)
def test_engine_pause_list_and_explain_agree_on_every_state(
    tmp_path, capsys, monkeypatch, cfg_pause, ledger, when
):
    """decision 0045: paused(), `pause list` and `explain` agree on a generated table of
    config pause yes/no x ledger pause none/open/released/expired x now before/after."""
    env = _env(tmp_path, CFG_UNTIL.isoformat() if cfg_pause else None)
    now = CFG_UNTIL + timedelta(hours=1 if when == "after" else -1 - 48)
    monkeypatch.setattr(cli, "_now", lambda: now)
    if ledger != "none":
        until = now - timedelta(hours=2) if ledger == "expired" else now + timedelta(hours=5)
        env.append(PAUSE, "web1", {"by": "op", "reason": "maint", "until": until.isoformat()})
    if ledger == "released":
        env.append(PAUSE_RELEASE, "web1", {"by": "op", "reason": "done"})
    store = env.store()
    try:
        cfg = load_live(env.cfg)[1]
        engine = paused(cfg, store, "web1", now)
    finally:
        store.close()
    want = (["config"] if cfg_pause and now < CFG_UNTIL else []) + (
        ["ledger"] if ledger == "open" else []
    )
    _, listed, _ = _pause_list(env, capsys)
    _, explained, _ = _cmd(env, capsys)
    assert [p["source"] for p in listed] == want
    assert explained["pauses"] == listed
    assert bool(engine) == bool(want)


def test_explain_shows_watch_reason(tmp_path, capsys):
    """decisions 0058 r7, 0045: a row of a host under watch shows as `watch` with its why."""
    from tests.engine.test_run import _simple

    doc = _doc([_host("web1", "192.0.2.10", [APP])])
    doc["hosts"][0]["approved"] = False
    doc["hosts"][0]["low_risk_during_watch"] = True
    d = tmp_path / "w"
    d.mkdir()
    env = Env(d, doc)
    _simple(env)
    rep = env.run()
    assert rep.outcome == "passed"
    code, out, _ = _cmd(env, capsys)
    assert code == 0
    assert [(r["name"], r["status"], r["why"]) for r in out["rows"]] == [
        ("examplepkg", "watch", "waits for sign-off: no recent inventory (decision 0058)")]  # fmt: skip


def test_explain_vulnerable_filter(tmp_path, capsys):
    """decisions 0065, 0045: `--vulnerable` keeps only the last run's rows with vulnerability
    ids, together with --host / --name; a row without `vulns` (older runs) is left out."""
    env = _env(tmp_path)
    label = "GHSA-aaaa-bbbb-cccc (CVE-2099-0001)"
    rows = [
        {**_row("web1", "examplecore", "wait", "fixed in 1.1.0, eligible later"), "vulns": [label]},
        {**_row("web1", "examplelib", "apply_now", "minor update"), "vulns": []},
        _row("web2", "examplepkg", "queued", "another pickup runs first"),
        {**_row("web2", "examplecore", "needs_you", "no fixed release"), "vulns": [label]},
    ]
    _summary(env, rows)
    code, out, _ = _cmd(env, capsys, "--vulnerable")
    assert code == 0
    assert [(r["host"], r["name"], r["vulns"]) for r in out["rows"]] == [
        ("web1", "examplecore", [label]), ("web2", "examplecore", [label])]  # fmt: skip
    _, out, _ = _cmd(env, capsys, "--vulnerable", "--host", "web2")
    assert [(r["host"], r["status"]) for r in out["rows"]] == [("web2", "needs_you")]
    _, out, _ = _cmd(env, capsys, "--vulnerable", "--name", "examplelib")
    assert out["rows"] == []
    _, out, _ = _cmd(env, capsys)
    assert len(out["rows"]) == 4  # without the flag nothing is filtered
