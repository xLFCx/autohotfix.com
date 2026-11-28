# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Window proposals from observation (decision 0057 r5, r6; 0054 r7 for the stale base)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest

from autohotfix import _cli_observe, approve, cli
from autohotfix.config.write import config_lock, load_live, write_version
from autohotfix.observe.propose import propose_host
from autohotfix.state import observe
from autohotfix.state.store import Store
from tests.observe.test_sample import HOST
from tests.observe.test_windows import doc

START = datetime(2026, 11, 20, tzinfo=UTC)
END = START + timedelta(hours=48)
LEVEL = {2: 0.1, 3: 0.1, 4: 0.0, 5: 0.1, 6: 0.1}
VALUE = {"deploy": [["02:30", "06:30"]], "reboot": [["04:00", "05:30"]], "tz": "UTC"}


def seed(store, hid, level=LEVEL, hours=48, start=START):
    observe.start(store, hid, 48, start, "op")
    with store.transaction() as c:
        for i in range(hours):
            at = (start + timedelta(hours=i)).isoformat(timespec="seconds")
            d = json.dumps(doc(level.get(i % 24, 1.0)))
            c.execute("INSERT INTO observe_hours (host_id, hour, doc) VALUES (?, ?, ?)",
                      (hid, at, d))  # fmt: skip


@pytest.fixture
def world(tmp_path):
    s = Store(tmp_path / "state.db")
    d = tmp_path / "cfg"
    approve.bootstrap(d, {"schema": 1, "hosts": [HOST]}, "op", s)
    yield s, d, tmp_path / "state.db"
    s.close()


def _go(store, d, now=END):
    v, cfg = load_live(d)
    return propose_host(store, cfg, v, cfg.hosts[0], now)


def _hand_edit(d, edit) -> int:
    n, _ = load_live(d)
    doc_ = json.loads((d / f"v{n}.json").read_text())
    doc_ |= {"version": n + 1, "approved_by": "op", "approved_at": "2026-11-27T10:00:00Z"}
    edit(doc_)
    with config_lock(d):
        write_version(d, doc_)
    return n + 1


def _rows(store, hid):
    return [r.payload for r in store.ledger(hid) if r.kind == "observe_propose"]


def test_period_not_ended_refused(world):
    """decision 0057 r5: before the period ends nothing is proposed; the refusal is ledgered."""
    store, d, _ = world
    seed(store, HOST["id"])
    r = _go(store, d, END - timedelta(minutes=1))
    assert (r.outcome, r.proposal_id) == ("refused", None)
    assert "not ended" in r.why
    assert store.open_proposals() == []
    assert _rows(store, HOST["id"]) == [{"host": "web1", "outcome": "refused", "why": r.why}]
    assert _go(store, d, END).outcome == "proposed"  # now >= period end


def test_no_observation_yet_refused(world):
    """decision 0057 r5: a host with no observe row is refused."""
    store, d, _ = world
    r = _go(store, d)
    assert (r.outcome, r.why) == ("refused", "no observation yet")


def test_short_coverage_refused_naming_buckets(world):
    """decision 0057 r5: too little data -> no proposal, the uncovered buckets are named."""
    store, d, _ = world
    seed(store, HOST["id"], hours=4)  # 4 hours of data: buckets 0-3 covered, 4-23 empty
    r = _go(store, d)
    assert r.outcome == "refused" and "04 under 12 samples; 05 under 12 samples" in r.why
    assert store.open_proposals() == []


def test_only_rows_since_period_start_are_used(world):
    """decision 0057 r1: older rows (a previous period) do not count."""
    store, d, _ = world
    seed(store, HOST["id"])
    old = START - timedelta(hours=3)
    with store.transaction() as c:
        c.execute("INSERT INTO observe_hours VALUES (?, ?, ?)",
                  (HOST["id"], old.isoformat(timespec="seconds"), json.dumps(doc(0.0, 500))))  # fmt: skip
    assert _go(store, d).outcome == "proposed"
    (p,) = store.open_proposals()
    assert p.evidence["samples"][21] == 24  # hour 21 would hold 524 with the old row


def test_proposal_records_base_version_scores_block(world):
    """decision 0057 r6: path, value, source and the evidence."""
    store, d, _ = world
    seed(store, HOST["id"])
    r = _go(store, d)
    assert r.outcome == "proposed"
    p = store.get_proposal(r.proposal_id)
    assert (p.source, p.path, p.value) == ("observe", "hosts[web1].windows", VALUE)
    ev = p.evidence
    assert ev["base_version"] == 1
    assert ev["block"] == {"start": 2, "hours": [2, 3, 4, 5, 6]}
    assert ev["period"]["hours"] == 48 and ev["period"]["start"].startswith("2026-11-20")
    assert ev["samples"] == [24] * 24 and len(ev["scores"]) == 24
    assert ev["scores"][4] == 0.0 and ev["scores"][10] == 1.0
    assert _rows(store, "web1") == [
        {"host": "web1", "outcome": "proposed", "why": r.why, "proposal_id": r.proposal_id}
    ]


def test_uncovered_buckets_are_null_in_evidence(world):
    """decision 0057 r6: an uncovered bucket's score is null."""
    store, d, _ = world
    seed(store, HOST["id"], hours=15)  # buckets 0-14 hold 12 samples, 15-23 none
    assert _go(store, d).outcome == "proposed"
    (p,) = store.open_proposals()
    assert p.evidence["scores"][14] is not None
    assert p.evidence["scores"][15:] == [None] * 9
    assert p.evidence["samples"][15:] == [0] * 9


def test_equal_value_not_proposed_and_supersedes(world):
    """decision 0057 r6: a value config already holds is not proposed and supersedes the
    open observe proposal at that path."""
    store, d, _ = world
    seed(store, HOST["id"])
    first = _go(store, d)
    other = store.add_proposal("person", "web1", "hosts[web1].os", "debian-13", {})
    assert _hand_edit(d, lambda x: x["hosts"][0].__setitem__("windows", VALUE)) == 2
    r = _go(store, d)
    assert (r.outcome, r.proposal_id) == ("equal", None)
    assert store.get_proposal(first.proposal_id).status == "superseded"
    assert store.get_proposal(other).status == "open"  # another source is untouched
    assert [p["outcome"] for p in _rows(store, "web1")] == ["proposed", "equal"]


def test_approve_refuses_stale_observe_proposal(world, capsys):
    """decision 0057 r6, 0054 r7: made against v1, then the config moved on -> exit 5."""
    store, d, state = world
    seed(store, HOST["id"])
    pid = _go(store, d).proposal_id
    _hand_edit(d, lambda x: x["hosts"][0].__setitem__("low_risk_during_watch", True))
    argv = ["proposals", "approve", "--state", str(state), "--config-dir", str(d),
            "--base-version", "2", "--by", "op", str(pid)]  # fmt: skip
    assert cli.main(argv) == 5
    assert "re-run observe propose" in capsys.readouterr().err
    assert store.get_proposal(pid).status == "open"
    again = _go(store, d).proposal_id  # re-run against v2 supersedes and approves
    argv[-1] = str(again)
    assert cli.main(argv) == 0
    assert load_live(d)[1].hosts[0].windows.deploy == (("02:30", "06:30"),)


def test_cli_propose_and_status(world, monkeypatch, capsys):
    """decision 0057 r5, 0056: `observe propose` exit codes, one line per host, and the
    refusal shows in `observe status`."""
    store, d, state = world
    base = ["--state", str(state), "--config-dir", str(d)]
    clock = {"now": END - timedelta(hours=1)}
    monkeypatch.setattr(_cli_observe, "_now", lambda: clock["now"])
    seed(store, HOST["id"])
    assert cli.main(["observe", "propose", *base]) == 2
    out = capsys.readouterr().out
    assert out.startswith("web1 refused: observation period has not ended")
    assert cli.main(["observe", "status", *base]) == 0
    assert "last propose refusal: observation period has not ended" in capsys.readouterr().out
    clock["now"] = END
    assert cli.main(["observe", "propose", *base, "--host", "web1"]) == 0
    assert capsys.readouterr().out.startswith("web1 proposed (proposal 1): deploy 02:30-06:30")
    assert cli.main(["observe", "propose", *base, "--host", "nope"]) == 2
