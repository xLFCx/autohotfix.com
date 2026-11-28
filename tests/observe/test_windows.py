# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Quietest-hours choice (decision 0057 r1-r4): buckets, scores, the block and its windows."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from autohotfix.observe.windows import Choice, Refusal, buckets, choose, scores, uncovered

D0 = datetime(2026, 11, 20, tzinfo=UTC)


def doc(load: float = 1.0, samples: int = 12, **kw) -> dict:
    d = {"samples": samples, "load_per_core_sum": load * samples, "conns_sum": 0,
         "sessions_sum": 0, "requests_total": 0, "requests_samples": samples,
         "job_seconds": 0.0, "jobs_samples": samples}  # fmt: skip
    return d | kw


def series(level: dict[int, float], *, samples=None, days=2, default=1.0, tz_start=D0):
    """`days` days of UTC hours; hour h has load level.get(h, default); `samples` maps h->n."""
    rows = []
    for i in range(24 * days):
        h = i % 24
        n = (samples or {}).get(h, 12)
        rows.append((tz_start + timedelta(hours=i), doc(level.get(h, default), n)))
    return rows


def test_fixed_48h_gives_exact_windows():
    """decision 0057 r3, r4: quiet 02-06 with 04 quietest -> deploy 02:30-06:30, reboot 04:00."""
    level = {2: 0.1, 3: 0.1, 4: 0.0, 5: 0.1, 6: 0.1}
    c = choose(scores(buckets(series(level), "UTC")))
    assert c == Choice(("02:30", "06:30"), ("04:00", "05:30"), 2)


def test_uncovered_quiet_bucket_never_chosen():
    """decision 0057 r1: hours 10-14 are all zero but hold 6 samples each: not covered."""
    n = {h: 6 for h in range(10, 15)}
    bks = buckets(series({h: 0.0 for h in range(10, 15)}, samples=n, days=1), "UTC")
    sc = scores(bks)
    assert all(sc[h] is None for h in range(10, 15))
    c = choose(sc)
    assert isinstance(c, Choice)
    assert not {(c.block_start + i) % 24 for i in range(5)} & set(range(10, 15))


def test_a_bucket_of_exactly_12_samples_is_covered():
    """decision 0057 r1: 12 covers, 11 does not."""
    sc = scores(buckets(series({}, samples={3: 11}, days=1), "UTC"))
    assert sc[3] is None and sc[4] is not None


def test_short_coverage_proposes_nothing():
    """decision 0057 r5: only 4 covered buckets: refused, naming the uncovered ones."""
    n = {h: 1 for h in range(4, 24)}
    r = choose(scores(buckets(series({}, samples=n), "UTC")))
    assert r == Refusal(
        "not enough data: " + "; ".join(f"{h:02d} under 12 samples" for h in range(4, 24))
    )  # fmt: skip


def test_block_wraps_midnight():
    """decision 0057 r3: quiet hours 22-02 give deploy 22:30-02:30, reboot at the quietest of 23-01."""
    level = {22: 0.2, 23: 0.2, 0: 0.0, 1: 0.2, 2: 0.2}
    c = choose(scores(buckets(series(level), "UTC")))
    assert c == Choice(("22:30", "02:30"), ("00:00", "01:30"), 22)


def test_dst_buckets_by_local_time():
    """decision 0057 r1: on 2026-11-01 (America/Los_Angeles fall-back) UTC 08:00 and 09:00
    are both local 01:00, so bucket 1 holds two hourly rows."""
    day = datetime(2026, 11, 1, 7, tzinfo=UTC)  # 00:00 PDT
    rows = [(day + timedelta(hours=i), doc(samples=12)) for i in range(25)]
    b = buckets(rows, "America/Los_Angeles")
    assert b[1]["hours"] == 2 and b[1]["samples"] == 24
    assert b[0]["hours"] == 1 and b[2]["hours"] == 1
    assert sum(x["hours"] for x in b if x) == 25


def test_ties_take_earliest_start():
    """decision 0057 r3: equal blocks at 03-07 and 12-16: the earlier start wins."""
    level = {h: 0.0 for h in [*range(3, 8), *range(12, 17)]}
    c = choose(scores(buckets(series(level), "UTC")))
    assert isinstance(c, Choice) and c.block_start == 3


def test_reboot_tie_takes_earliest_in_block():
    """decision 0057 r4: buckets 1-3 of the block equal -> the first of them."""
    c = choose(scores(buckets(series({h: 0.0 for h in range(5, 10)}), "UTC")))
    assert c == Choice(("05:30", "09:30"), ("06:00", "07:30"), 5)


def test_zero_traffic_everywhere_still_proposes():
    """decision 0057 r2: every metric 0 -> every score 0 -> block at 00."""
    sc = scores(buckets(series({}, default=0.0), "UTC"))
    assert sc == [0.0] * 24
    assert choose(sc) == Choice(("00:30", "04:30"), ("01:00", "02:30"), 0)


def test_score_uses_five_normalised_means():
    """decision 0057 r2: each mean over its max across covered buckets; job seconds are per merged hour row."""
    rows = [
        (D0, doc(0.0, requests_total=240, requests_samples=12, conns_sum=24,
                 sessions_sum=12, job_seconds=60.0)),
        (D0 + timedelta(hours=1), doc(0.5)),
        (D0 + timedelta(hours=24), doc(0.0, requests_total=0, requests_samples=12,
                                       conns_sum=0, sessions_sum=0, job_seconds=0.0)),
    ]  # fmt: skip
    sc = scores(buckets(rows, "UTC"))
    # bucket 0 merges rows 0 and 24: requests 240/24=10 (max), conns 24/24, sessions 12/24,
    # load 0, job 60/2=30 (max) -> 1 + 1 + 1 + 0 + 1 (conns and sessions are the only maxima)
    assert sc[0] == 1 + 1 + 1 + 0 + 1
    # bucket 1: requests counted in every sample, all zero; only load (the maximum) counts
    assert sc[1] == 1.0
    assert sc[2] is None


def test_a_section_missing_in_busy_hours_is_not_read_as_quiet():
    """plan 9 final review (0057 r2): hours 10-14 are the busiest (load 2.0, 20 connections a
    sample) but their connections section failed in 11 of 12 samples; dividing conns_sum by
    every sample would make them read quietest. Each mean divides by its good samples."""
    level = {h: 2.0 for h in range(10, 15)}
    rows = []
    for t, d in series({}, default=1.0):
        if t.hour in level:  # busy: one good conns sample of 20, eleven missing
            d = doc(2.0, conns_sum=20, sessions_sum=0, missing={"conns": 11})
        else:  # every other hour: 5 connections per sample
            d = d | {"conns_sum": 60}
        rows.append((t, d))
    sc = scores(buckets(rows, "UTC"))
    assert all(sc[h] > sc[3] for h in range(10, 15)), sc
    c = choose(sc)
    assert isinstance(c, Choice)
    assert not {(c.block_start + i) % 24 for i in range(5)} & set(range(10, 15))


def test_a_section_with_no_good_sample_leaves_the_bucket_uncovered():
    """plan 9 final review: every sample of the bucket missed a section: score None."""
    for section in ("conns", "load", "sessions", "requests"):
        rows = [(t, d | ({"missing": {section: 12}} if t.hour == 4 else {}))
                for t, d in series({}, days=1)]  # fmt: skip
        sc = scores(buckets(rows, "UTC"))
        assert sc[4] is None and sc[5] is not None, section


def test_refusal_names_failed_section():
    """decision 0057 r5: a bucket of 12 samples whose conns all failed says so by name; every
    fourth hour fails, so no block of 5 exists and the refusal lists each reason."""
    rows = [(t, d | ({"missing": {"conns": 12}} if t.hour % 4 == 0 else {}))
            for t, d in series({}, days=1)]  # fmt: skip
    bks = buckets(rows, "UTC")
    assert uncovered(bks)[4] == "no good conns sample"
    r = choose(scores(bks), uncovered(bks))
    assert r == Refusal(
        "not enough data: " + "; ".join(f"{h:02d} no good conns sample" for h in range(0, 24, 4))
    )


def test_jobs_mean_scaled_by_good_jobs_samples():
    """decision 0057 r2: half the jobs samples missing doubles the jobs mean."""
    rows = [(D0, doc(job_seconds=60.0, jobs_samples=6, missing={"jobs": 6})),
            (D0 + timedelta(hours=1), doc(job_seconds=60.0))]  # fmt: skip
    sc = scores(buckets(rows, "UTC"))
    # bucket 0: 60 * 12 / 6 / 1 = 120; bucket 1: 60: normalised 1 and 0.5 (load, requests tie)
    assert sc[0] - sc[1] == 0.5


def test_no_good_jobs_sample_uncovered():
    """decision 0057 r2: every jobs sample missing: the bucket is uncovered."""
    bks = buckets([(D0, doc(jobs_samples=0, missing={"jobs": 12}))], "UTC")
    assert uncovered(bks)[0] == "no good jobs sample"
    assert scores(bks)[0] is None


def test_no_request_counted_uncovered():
    """decision 0057 r2, r5: requests_samples == 0 is uncovered, not a zero requests mean."""
    rows = [(D0, doc(requests_samples=0))]
    assert uncovered(buckets(rows, "UTC"))[0] == "no request counted"
    assert scores(buckets(rows, "UTC"))[0] is None


def test_fixed_48h_dataset_windows_unchanged():
    """decision 0057 r2: the plan 9 dataset still gives the same windows."""
    level = {2: 0.1, 3: 0.1, 4: 0.0, 5: 0.1, 6: 0.1}
    c = choose(scores(buckets(series(level), "UTC")))
    assert c == Choice(("02:30", "06:30"), ("04:00", "05:30"), 2)


def test_unread_job_intervals_are_not_good_jobs_samples():
    """decision 0057 r2: 6 of 12 samples had no jobs read (gap): scaled by the 6 good ones."""
    rows = [(D0, doc(job_seconds=60.0, jobs_samples=6)),
            (D0 + timedelta(hours=1), doc(job_seconds=60.0))]  # fmt: skip
    sc = scores(buckets(rows, "UTC"))
    assert sc[0] - sc[1] == 0.5  # 60*12/6 = 120 against 60


def test_legacy_hour_doc_without_jobs_samples_uses_missing():
    """decision 0057 r2: rows folded before jobs_samples existed use samples - missing."""
    old = doc(job_seconds=60.0, missing={"jobs": 6})
    del old["jobs_samples"]
    rows = [(D0, old), (D0 + timedelta(hours=1), doc(job_seconds=60.0))]
    sc = scores(buckets(rows, "UTC"))
    assert sc[0] - sc[1] == 0.5
