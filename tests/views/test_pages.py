# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`views.pages`: the page data of the read-only board (decisions 0045, 0068). Each function
raises on a source it cannot read and never returns an empty answer for it. No host, no
network."""

from __future__ import annotations

import json
from datetime import timedelta

import pytest

from autohotfix import SOURCE_URL, __version__
from autohotfix.config import load_live
from autohotfix.state.controls import KILL_SET, PAUSE, ControlUnreadable
from autohotfix.views import pages
from tests.engine.test_run import APP, NOW, Env, _doc, _host
from tests.test_cli_explain import _row, _summary

STATUSES = (*pages.NEEDS_YOU, *pages.DID_NOT_RUN, *pages.AUTOMATIC, *pages.HELD_UPSTREAM)


def _env(tmp_path, doc=None):
    d = tmp_path / "e"
    d.mkdir()
    return Env(
        d, doc or _doc([_host("web1", "192.0.2.10", [APP]), _host("web2", "192.0.2.11", [APP])])
    )


def _cfg(env):
    return load_live(env.cfg)[1]


def _with_store(env, fn):
    s = env.store()
    try:
        return fn(s)
    finally:
        s.close()


def _all_status_rows():
    return [
        _row("web1" if i % 2 else "web2", f"pkg{i}", st, f"why {st}", None)
        | ({"vulns": ["GHSA-xxxx-0001"]} if st == "refused" else {})
        for i, st in enumerate(STATUSES)
    ]


def test_home_sections_by_status(tmp_path):
    """decision 0068: each Home section lists its statuses and nothing else."""
    env = _env(tmp_path)
    _summary(env, _all_status_rows())
    home = _with_store(env, lambda s: pages.home(_cfg(env), s, NOW))
    assert [r["status"] for r in home["needs_you"]] == list(pages.NEEDS_YOU)
    assert [r["status"] for r in home["did_not_run"]] == list(pages.DID_NOT_RUN)
    assert [r["status"] for r in home["automatic"]] == list(pages.AUTOMATIC)
    assert next(r for r in home["needs_you"] if r["status"] == "refused")["vulns"]
    assert [r["status"] for r in home["held_upstream"]] == list(pages.HELD_UPSTREAM)  # 0081 r3
    assert set(home) == {
        "needs_you", "did_not_run", "automatic", "held_upstream", "applied", "held", "alerts",
        "needs_human", "last_run",
    }  # fmt: skip
    assert set(home["held"]) == {"kill_switch", "breaker", "holds", "pauses"}
    assert home["last_run"]["outcome"] == "passed"


def test_home_no_run_yet(tmp_path):
    """decision 0068: no run yet is last_run None with empty sections (a readable state)."""
    env = _env(tmp_path)
    home = _with_store(env, lambda s: pages.home(_cfg(env), s, NOW))
    assert home["last_run"] is None and home["needs_you"] == [] and home["automatic"] == []


def _change(env, mp, kind, host, at, **payload):
    """Append a row stamped `at` (the ledger is append-only: the store's clock is patched)."""
    stamp = at if isinstance(at, str) else (NOW + at).isoformat(timespec="microseconds")
    mp.setattr("autohotfix.state.store._now", lambda: stamp)
    env.append(kind, host, {"tag": "t1", "outcome": "passed", "all_checks_ran": True} | payload)


def test_applied_last_24h_excludes_started_and_older(tmp_path, monkeypatch):
    """decision 0068: Applied lists change_* rows (not change_started) of the last 24 h,
    newest first."""
    env = _env(tmp_path)
    _change(env, monkeypatch, "change_pip", "web1", -timedelta(hours=2))
    _change(env, monkeypatch, "change_started", "web1", -timedelta(hours=1))
    _change(env, monkeypatch, "change_apt", "web2", -timedelta(hours=25))
    _change(env, monkeypatch, "change_npm", "web2", -timedelta(hours=1), tag="t2")
    _change(
        env,
        monkeypatch,
        "change_reboot",
        "web1",
        -timedelta(minutes=5),
        tag="t3",
        outcome="failed",
        all_checks_ran=False,
    )
    got = _with_store(env, lambda s: pages.applied(s, NOW))
    assert [(r["kind"], r["host"], r["tag"]) for r in got] == [
        ("change_reboot", "web1", "t3"),
        ("change_npm", "web2", "t2"),
        ("change_pip", "web1", "t1"),
    ]
    assert set(got[0]) == {"at", "host", "kind", "tag", "outcome", "all_checks_ran"}
    assert next(r for r in got if r["tag"] == "t3")["all_checks_ran"] is False


@pytest.mark.parametrize(
    "payload",
    [
        {"tag": "t1", "outcome": "passed", "all_checks_ran": None},
        {"tag": "t1", "outcome": "passed"},
        {"tag": "t1", "outcome": "PASSED", "all_checks_ran": True},
        {"tag": "t1", "outcome": "rolled_back", "all_checks_ran": True},
        {"tag": "", "outcome": "passed", "all_checks_ran": True},
        {"tag": 7, "outcome": "passed", "all_checks_ran": True},
        [1, 2],
    ],
)
def test_applied_unshaped_row_raises(tmp_path, monkeypatch, payload):
    """plan 12 I2, M1: a result row not shaped as the engine writes it cannot be told."""
    env = _env(tmp_path)
    _raw(env, monkeypatch, payload)
    with pytest.raises((ValueError, TypeError)):
        _with_store(env, lambda s: pages.applied(s, NOW))


def _raw(env, mp, payload):
    mp.setattr("autohotfix.state.store._now", lambda: (NOW - timedelta(hours=1)).isoformat())
    env.append("change_pip", "web1", payload)


def test_applied_refusal_row_without_tag_is_readable(tmp_path, monkeypatch):
    """The `lane` command records a refusal before any tag exists: tag None, readable."""
    env = _env(tmp_path)
    _raw(env, monkeypatch, {"outcome": "did_not_run", "all_checks_ran": False})
    got = _with_store(env, lambda s: pages.applied(s, NOW))
    assert got[0]["tag"] is None and got[0]["outcome"] == "did_not_run"


def test_home_unknown_row_status_raises(tmp_path):
    """plan 12 M2: a row status the engine does not write is not silently left off Home."""
    env = _env(tmp_path)
    _summary(env, [_row("web1", "a", "needs-you", "w")])
    with pytest.raises(ValueError):
        _with_store(env, lambda s: pages.home(_cfg(env), s, NOW))


def test_applied_unparsable_at_raises(tmp_path, monkeypatch):
    """decision 0045: a change row whose `at` does not parse cannot be placed in time."""
    env = _env(tmp_path)
    _change(env, monkeypatch, "change_pip", "web1", -timedelta(hours=1))
    _change(env, monkeypatch, "change_npm", "web1", "garbage")
    s = env.store()
    try:
        with pytest.raises(ValueError):
            pages.applied(s, NOW)
    finally:
        s.close()


def test_hosts_never_include_addr(tmp_path):
    """decision 0068: Hosts shows the id, never the address."""
    env = _env(tmp_path)
    _summary(env, [_row("web1", "a", "wait", "w"), _row("web1", "b", "did_not_run", "no ssh"),
                   _row("web2", "c", "queued", "q")])  # fmt: skip
    got = _with_store(env, lambda s: pages.hosts(_cfg(env), s, NOW))
    assert [h["id"] for h in got] == ["web1", "web2"]
    assert "192.0.2" not in json.dumps(got)
    w1 = got[0]
    assert w1["counts"] == {"wait": 1, "did_not_run": 1}
    assert w1["did_not_run"] == ["no ssh"]
    assert w1["approved"] is True and w1["watch"] is False and w1["hold"] is None
    assert w1["windows"]["tz"] == "UTC" and w1["windows"]["deploy"] == [["10:00", "14:00"]]
    assert set(w1) == {"id", "approved", "watch", "paused_until", "hold", "windows", "counts",
                       "did_not_run"}  # fmt: skip


def test_hosts_watch_and_pause(tmp_path):
    """decision 0068: watch = not approved with low_risk_during_watch; a pause shows its end."""
    doc = _doc([_host("web1", "192.0.2.10", [APP]), _host("web2", "192.0.2.11", [APP])])
    doc["hosts"][0]["approved"] = False
    doc["hosts"][0]["low_risk_during_watch"] = True
    doc["hosts"][1]["approved"] = False
    doc["hosts"][1]["low_risk_during_watch"] = False
    env = _env(tmp_path, doc)
    until = NOW + timedelta(hours=3)
    env.append(PAUSE, "web2", {"until": until.isoformat(), "by": "op", "reason": "x"})
    got = {h["id"]: h for h in _with_store(env, lambda s: pages.hosts(_cfg(env), s, NOW))}
    assert got["web1"]["watch"] is True and got["web2"]["watch"] is False
    assert got["web2"]["paused_until"] == until.isoformat()
    assert got["web1"]["paused_until"] is None


def test_host_rows(tmp_path):
    """decision 0068: /hosts/<id> lists that host's rows; an unknown id is a KeyError."""
    env = _env(tmp_path)
    _summary(env, [_row("web1", "a", "wait", "w"), _row("web2", "b", "queued", "q")])
    rows = _with_store(env, lambda s: pages.host_rows(_cfg(env), s, NOW, "web2"))
    assert [r["name"] for r in rows] == ["b"]
    with pytest.raises(KeyError):
        _with_store(env, lambda s: pages.host_rows(_cfg(env), s, NOW, "nope"))


def test_runs_newest_first_limit(tmp_path):
    """decision 0068: /runs lists the newest summaries first, up to the limit; did_not_run
    stays did_not_run."""
    env = _env(tmp_path)
    for i in range(4):
        _summary(env, [], outcome="did_not_run" if i == 3 else "passed", reason=f"r{i}")
    got = _with_store(env, lambda s: pages.runs(s, limit=3))
    assert [r["reason"] for r in got] == ["r3", "r2", "r1"]
    assert got[0]["outcome"] == "did_not_run" and set(got[0]) == {"id", "at", "outcome", "reason"}
    assert got[0]["id"] > got[1]["id"]


def test_run_detail_and_unknown_id_keyerror(tmp_path):
    """decision 0068: /runs/<id> shows rows and changes; a non-summary id is a KeyError."""
    env = _env(tmp_path)
    env.append("change_pip", "web1", {"tag": "t"})
    _summary(env, [_row("web1", "a", "wait", "w")])
    ids = _with_store(env, lambda s: [r.id for r in s.ledger()])
    got = _with_store(env, lambda s: pages.run(s, ids[-1]))
    assert got["id"] == ids[-1] and [r["name"] for r in got["rows"]] == ["a"]
    assert got["changes"] == [] and got["outcome"] == "passed"
    for bad in (ids[0], 9999):
        with pytest.raises(KeyError):
            _with_store(env, lambda s, bad=bad: pages.run(s, bad))


def test_about_destinations(tmp_path):
    """decision 0068: OSV only while CVE is enabled; a channel shows its host name only."""
    doc = _doc([_host("web1", "192.0.2.10", [APP])])
    doc["global"]["notify"] = [
        {"name": "n1", "kind": "ntfy", "url": "https://ntfy.example/sub/path", "topic": "sekrit",
         "auth": True},
        {"name": "n2", "kind": "webhook", "url": "https://hooks.example:8443/in/tok"},
        {"name": "n3", "kind": "email", "smtp_host": "mail.example", "port": 25, "tls": "starttls",
         "user": "mailer", "from": "a@mail.example", "to": ["b@mail.example"]},
    ]  # fmt: skip
    doc["global"]["cve"] = {"enabled": False, "osv_url": "https://osv.example/api"}
    env = _env(tmp_path, doc)
    off = pages.about(_cfg(env))
    assert off["version"] == __version__ and off["source_url"] == SOURCE_URL
    dests = off["destinations"]
    assert "https://pypi.org/" in dests and "https://registry.npmjs.org/" in dests
    for want in ("ntfy.example", "hooks.example", "mail.example"):
        assert want in dests
    text = json.dumps(dests)
    for never in ("sekrit", "/sub/path", "tok", "mailer", "osv.example", "8443"):
        assert never not in text
    doc["global"]["cve"]["enabled"] = True
    (tmp_path / "x").mkdir()
    on = pages.about(_cfg(_env(tmp_path / "x", doc)))
    assert "https://osv.example/api" in on["destinations"]


def test_unreadable_control_row_raises(tmp_path):
    """decision 0045: an unreadable control row raises (home, hosts); never an empty page."""
    env = _env(tmp_path)
    env.append(KILL_SET, None, {"by": 5})
    with pytest.raises(ControlUnreadable):
        _with_store(env, lambda s: pages.home(_cfg(env), s, NOW))
    with pytest.raises(ControlUnreadable):
        _with_store(env, lambda s: pages.hosts(_cfg(env), s, NOW))


def test_unreadable_summary_raises(tmp_path):
    """decision 0045: a summary whose rows are not a list raises from every page."""
    env = _env(tmp_path)
    env.append("run_summary", None, {"outcome": "passed", "reason": "ok", "rows": "oops"})
    cfg = _cfg(env)
    for fn in (pages.home, pages.hosts):
        with pytest.raises(TypeError):
            _with_store(env, lambda s, fn=fn: fn(cfg, s, NOW))
    with pytest.raises(TypeError):
        _with_store(env, lambda s: pages.host_rows(cfg, s, NOW, "web1"))
    with pytest.raises(TypeError):
        _with_store(env, lambda s: pages.run(s, s.ledger()[-1].id))


def test_section_exclusivity(tmp_path):
    """decision 0068 test, plan 13 amendment (0021): every engine status lands in exactly the
    one Home section it belongs to; a status in none of the three appears in none."""
    from typing import get_args

    from autohotfix.engine.schedule import Status

    every = get_args(Status)
    env = _env(tmp_path)
    _summary(env, [_row("web1", f"pkg-{st}", st, f"why {st}", None) for st in every])
    home = _with_store(env, lambda s: pages.home(_cfg(env), s, NOW))
    sections = {"needs_you": pages.NEEDS_YOU, "did_not_run": pages.DID_NOT_RUN,
                "automatic": pages.AUTOMATIC}  # fmt: skip
    for key, members in sections.items():
        assert sorted(r["status"] for r in home[key]) == sorted(members), key
    placed = [r["name"] for k in sections for r in home[k]]
    assert len(placed) == len(set(placed))  # no row in two sections
    unplaced = set(every) - {st for m in sections.values() for st in m}
    assert unplaced and not unplaced & {r["status"] for k in sections for r in home[k]}
