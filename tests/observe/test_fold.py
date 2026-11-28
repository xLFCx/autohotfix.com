# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The hourly fold (decision 0056 r6)."""

from datetime import UTC, datetime

from autohotfix.observe import Sample
from autohotfix.observe.fold import add

AT = datetime(2026, 11, 27, 12, 4, tzinfo=UTC)


def _s(**kw):
    base = {
        "host_id": "web1.example",
        "at": AT,
        "load_per_core": None,
        "conns": None,
        "sessions": None,
        "requests": None,
        "job_starts": None,
        "job_seconds": None,
        "missing": (),
    }
    base.update(kw)
    return Sample(**base)


def test_fold_sums_and_maxes():
    """decision 0056: two samples fold into exact sums and maxes."""
    a = _s(
        load_per_core=0.5,
        conns={"80": 3, "443": 1},
        sessions=2,
        requests={"access.log": 10},
        job_starts=1,
        job_seconds=2.5,
    )
    b = _s(
        load_per_core=1.5,
        conns={"80": 4},
        sessions=1,
        requests={"access.log": 5, "other.log": 2},
        job_starts=2,
        job_seconds=0.5,
    )
    doc = add(add(None, a), b)
    assert doc == {
        "samples": 2,
        "missing": {},
        "load_per_core_sum": 2.0,
        "load_per_core_max": 1.5,
        "conns": {"80": 7, "443": 1},
        "conns_sum": 8,
        "sessions_sum": 3,
        "sessions_max": 2,
        "requests": {"access.log": 15, "other.log": 2},
        "requests_total": 17,
        "requests_samples": 2,
        "job_starts": 3,
        "job_seconds": 3.0,
        "jobs_samples": 2,
    }


def test_fold_missing_counts_sections():
    """decision 0056: a failed section is counted; the others still fold."""
    doc = add(add(None, _s(missing=("who", "load"))), _s(load_per_core=1.0, missing=("who",)))
    assert doc["missing"] == {"who": 2, "load": 1}
    assert doc["samples"] == 2 and doc["load_per_core_sum"] == 1.0


def test_fold_requests_samples_only_when_counted():
    """decision 0056: requests_samples counts samples that had counts."""
    doc = add(None, _s(requests=None))
    assert doc["requests_samples"] == 0 and doc["requests_total"] == 0
    doc = add(doc, _s(requests={}))
    assert doc["requests_samples"] == 1


def test_fold_does_not_mutate_input():
    """decision 0056: the fold is pure."""
    d = add(None, _s(conns={"80": 1}))
    snap = repr(d)
    add(d, _s(conns={"80": 1}))
    assert repr(d) == snap


def test_fold_jobs_samples_counts_only_job_reads():
    """decision 0057 r2: a sample with no jobs read (first, or after a gap) is not a good one."""
    d = add(add(None, _s()), _s(job_seconds=0.0))
    assert d["jobs_samples"] == 1
