# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Soak (launch review B6): a ledger holding many large `run_summary` rows must not make the
readers decode them. A run, the alert derivation, the delivery plan and the board pages each
decode at most the few newest summaries they show; every other summary stays undecoded."""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import timedelta

import pytest

from autohotfix.config import load_live
from autohotfix.engine._run_host import host_row
from autohotfix.engine.run import RUN_SUMMARY_KEEP, SUMMARY
from autohotfix.notify import alerts as al
from autohotfix.notify import deliver
from autohotfix.notify._run_sources import FIRST, PAGE
from autohotfix.state.store import Store
from tests.board._pages_env import NOW, app_client, make
from tests.engine.test_run import _simple

MARK = "soak-marker-b6"
N = 300  # old summaries: far more than any reader may decode
BIG = 200  # rows per summary, the review's measured size


def _old_summary(store: Store, n: int, rows=None) -> int:
    rows = (
        rows
        if rows is not None
        else [asdict(host_row(f"h{i}", "wait", f"{MARK} {n} {i} " + "x" * 120)) for i in range(BIG)]
    )
    p = {"outcome": "passed", "reason": f"{MARK} {n}", "kill_switch": None, "breaker": None}
    return store.ledger_append(SUMMARY, None, p | {"rows": rows, "changes": []})


@pytest.fixture
def decodes(monkeypatch):
    """How many marked summary payloads were json-decoded."""
    seen = {"n": 0}
    real = json.loads

    def counting(s, *a, **k):
        if isinstance(s, str) and MARK in s:
            seen["n"] += 1
        return real(s, *a, **k)

    monkeypatch.setattr(json, "loads", counting)
    return seen


@pytest.fixture
def env(tmp_path):
    e = make(tmp_path)
    s = e.store()
    try:
        for n in range(N):
            _old_summary(s, n)
    finally:
        s.close()
    return e


def test_positive_control_a_full_read_decodes_every_summary(env, decodes):
    s = env.store()
    try:
        s.ledger()
    finally:
        s.close()
    assert decodes["n"] == N  # the counter sees what the old readers did


def test_a_run_decodes_no_old_summary(env, decodes):
    _simple(env)
    rep = env.run()
    assert rep.outcome == "passed", rep.reason
    assert decodes["n"] == 0
    assert len(env.changes) == 1


def test_alert_derivation_reads_only_the_newest_summaries(env, decodes):
    s = env.store()
    try:
        cfg = load_live(env.cfg)[1]
        found = al.derive(s, cfg, NOW)
        assert decodes["n"] <= 6  # did_not_run 2, vulnerability_lookup 2, no_run 1, vuln_unfixed 1
        assert not any(k.startswith("source_failed/") for k in found.alerts)
        decodes["n"] = 0
        deliver.due(s, cfg.global_.notify, found.alerts, NOW, covered=found.covered)
        assert decodes["n"] == 0
    finally:
        s.close()


def test_board_pages_read_only_the_summaries_they_show(env, tmp_path, decodes):
    s = env.store()
    try:
        newest = s.ledger_newest(SUMMARY, 1)[0].id
    finally:
        s.close()
    c = app_client(env, tmp_path)
    decodes["n"] = 0
    budget = {
        "/": 8,
        "/hosts": 8,
        "/setup": 0,
        f"/runs/{newest}": 2,
        "/runs": 50,
    }  # /runs/<id>: 404 check + read
    for page, most in budget.items():
        decodes["n"] = 0
        r = c.call("GET", page)
        assert r["status"] == 200, (page, r["body"][:300])
        assert decodes["n"] <= most, (page, decodes["n"])


def test_a_long_did_not_run_streak_walks_only_the_streak(tmp_path, decodes):
    """The streak's start is found by a newest-first walk that stops at the first summary
    outside it: a streak of S decodes about S summaries (plus one page), never all of them."""
    s = Store(tmp_path / "s.db")
    try:
        for n in range(N):
            _old_summary(s, n, rows=[asdict(host_row("web1", "wait", f"{MARK} ok"))])
        streak = FIRST + PAGE + 3  # crosses two page boundaries
        first = None
        for n in range(streak):
            i = _old_summary(s, N + n, rows=[asdict(host_row("web1", "did_not_run", f"{MARK}"))])
            first = first or i
        from autohotfix.notify._run_sources import did_not_run

        want = s.ledger_row(first).at
        decodes["n"] = 0
        got = did_not_run(s)
        assert decodes["n"] <= FIRST + 2 * PAGE
        assert got["did_not_run/web1"].since == want
    finally:
        s.close()


def test_a_streak_longer_than_the_kept_summaries_starts_at_the_oldest_kept(tmp_path):
    """After the prune the oldest kept summary is the streak's start (decision 0061 amendment)."""
    s = Store(tmp_path / "s.db")
    try:
        row = asdict(host_row("web1", "did_not_run", "unreachable"))
        p = {"outcome": "did_not_run", "reason": "r", "kill_switch": None, "breaker": None}
        for _ in range(5):
            s.append_run_summary(p | {"rows": [row], "changes": []}, 3)
        from autohotfix.notify._run_sources import did_not_run

        kept = s.ledger(kinds=(SUMMARY,))
        assert len(kept) == 3
        assert did_not_run(s)["did_not_run/web1"].since == kept[0].at
    finally:
        s.close()


def test_a_pruned_run_is_404_and_its_row_lookup_falls_back(tmp_path):
    env = make(tmp_path)
    s = env.store()
    try:
        old = s.append_run_summary({"outcome": "passed", "reason": "r", "rows": [],
                                    "changes": []}, 1)  # fmt: skip
        s.append_run_summary({"outcome": "passed", "reason": "r", "rows": [], "changes": []}, 1)
        assert s.ledger_row(old) is None
        assert al._row_at(s, old) == al.UNKNOWN_SINCE
    finally:
        s.close()
    assert app_client(env, tmp_path).call("GET", f"/runs/{old}")["status"] == 404


def test_keep_bounds_a_month_of_runs(tmp_path):
    """30 days of quarter-hour runs leave exactly RUN_SUMMARY_KEEP summaries on disk."""
    s = Store(tmp_path / "s.db")
    try:
        p = {"outcome": "passed", "reason": "r", "rows": [], "changes": []}
        for _ in range(30 * 24 * 4):
            s.append_run_summary(p, RUN_SUMMARY_KEEP)
        assert len(s.ledger(kinds=(SUMMARY,))) == RUN_SUMMARY_KEEP
    finally:
        s.close()
    assert timedelta(minutes=15) * RUN_SUMMARY_KEEP == timedelta(days=7)


def test_apt_security_with_many_hosts_and_a_long_pending_streak(tmp_path, decodes):
    """Ruling R16: 24 hosts, each with weeks of completed plans all leaving a kernel pending,
    among large summaries: one outcome decode per host, no summary decode."""
    from types import SimpleNamespace

    from autohotfix.engine._apt_outcome import record
    from autohotfix.engine.schedule import RowPlan
    from autohotfix.notify._apt_source import apt_security

    hosts = [f"h{i:02d}" for i in range(24)]
    s = Store(tmp_path / "s.db")
    try:
        why = f"security update; {MARK}-outcome"
        for n in range(224):  # 4 weeks of plans every 3 h
            for h in hosts:
                row = RowPlan(h, "apt", f"linux-image-{MARK}", "1", "2", "reboot_work", why, None)
                record(s, h, [row], NOW - timedelta(minutes=224 - n))
            _old_summary(s, n)
        cfg = SimpleNamespace(hosts=tuple(SimpleNamespace(id=h) for h in hosts))
        decodes["n"] = 0
        found, covered = apt_security(s, cfg, NOW)
        assert len(found) == len(hosts) and covered == frozenset()
        assert decodes["n"] == len(hosts)  # the outcome rows carry MARK; no summary decoded
        decodes["n"] = 0
        s.ledger(kinds=("apt_outcome",))  # positive control: a full read decodes them all
        assert decodes["n"] == 224 * len(hosts)
    finally:
        s.close()
