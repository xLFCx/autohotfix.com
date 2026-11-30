# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The observation view (decision 0071 r2-r5): the strip agrees with `observe propose`."""

from __future__ import annotations

import pytest

from autohotfix.config.write import load_live
from autohotfix.observe.propose import propose_host
from autohotfix.state.store import Store
from autohotfix.views import observation
from tests.views._observe_data import END, seed, world


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "state.db")
    yield s
    s.close()


def _proposed(store, tmp_path, host):
    v, cfg = load_live(tmp_path / "cfg")
    assert propose_host(store, cfg, v, host, END).outcome == "proposed"
    return store.open_proposals()[0]


def test_strip_matches_propose(store, tmp_path):
    host = world(store, tmp_path / "cfg")
    seed(store)
    s = observation.strip(store, host)
    p = _proposed(store, tmp_path, host)
    assert s["preview"] == {"deploy": p.value["deploy"][0], "reboot": p.value["reboot"][0]}
    assert [c["hour"] for c in s["cells"] if c["in_block"]] == p.evidence["block"]["hours"]
    assert [c["hour"] for c in s["cells"]] == list(range(24))
    assert s["tz"] == "UTC" and s["refusal"] is None
    assert [c["hour"] for c in s["cells"] if c["reboot"]] == [3]
    assert all(c["score"] < 1 for c in s["cells"] if c["in_block"])


def test_strip_uses_host_tz(store, tmp_path):
    host = world(store, tmp_path / "cfg", tz="America/Los_Angeles")
    seed(store)
    s = observation.strip(store, host)
    p = _proposed(store, tmp_path, host)
    assert s["tz"] == "America/Los_Angeles"
    assert s["preview"] == {"deploy": p.value["deploy"][0], "reboot": p.value["reboot"][0]}
    blk = [c["hour"] for c in s["cells"] if c["in_block"]]
    assert blk == p.evidence["block"]["hours"] == [18, 19, 20, 21, 22]  # 02-06 UTC = 18-22 PST


def test_uncovered_cell_has_reason(store, tmp_path):
    host = world(store, tmp_path / "cfg")
    seed(store, hours=24, samples={9: 11})  # one day: hour 9 holds 11 samples
    c = observation.strip(store, host)["cells"][9]
    assert c["score"] is None and c["why"] == "under 12 samples"


def test_refusal_when_no_block(store, tmp_path):
    host = world(store, tmp_path / "cfg")
    seed(store, hours=4)
    s = observation.strip(store, host)
    assert s["preview"] is None and s["refusal"].startswith("not enough data: ")
    assert not any(c["in_block"] or c["reboot"] for c in s["cells"])


def test_not_observed_is_none(store, tmp_path):
    host = world(store, tmp_path / "cfg")
    assert observation.strip(store, host) is None


GOOD = {"samples": 12, "load_per_core_sum": 1.5, "conns_sum": 0, "sessions_sum": 0,
        "requests_total": 0, "requests_samples": 12, "job_seconds": 0.0}  # fmt: skip
BAD = [
    {},
    GOOD | {"samples": "3"},
    GOOD | {"samples": -1},
    GOOD | {"samples": True},
    GOOD | {"missing": {"conns": "x"}},
    GOOD | {"missing": []},
    GOOD | {"jobs_samples": 1.5},
    "nope",
]


def test_good_doc_passes():
    observation.check_hour_doc(GOOD)
    observation.check_hour_doc(GOOD | {"jobs_samples": 12, "missing": {"conns": 2}})


@pytest.mark.parametrize("bad", BAD)
def test_bad_hour_doc_is_cannot_tell(store, tmp_path, bad):
    with pytest.raises((TypeError, ValueError)):
        observation.check_hour_doc(bad)
    host = world(store, tmp_path / "cfg")
    seed(store, hours=0)
    import json

    with store.transaction() as c:
        c.execute("INSERT INTO observe_hours (host_id, hour, doc) VALUES (?, ?, ?)",
                  ("web1", "2026-11-20T00:00:00+00:00", json.dumps(bad)))  # fmt: skip
    with pytest.raises((TypeError, ValueError)):
        observation.strip(store, host)


def test_quiet_block_wrapping_midnight(store, tmp_path):
    host = world(store, tmp_path / "cfg")
    seed(store, level={h: 0.0 for h in (22, 23, 0, 1, 2)})
    cells = observation.strip(store, host)["cells"]
    block = [c["hour"] for c in cells if c["in_block"]]
    assert sorted(block) == [0, 1, 2, 22, 23]
    (r,) = [c["hour"] for c in cells if c["reboot"]]
    assert r in block
