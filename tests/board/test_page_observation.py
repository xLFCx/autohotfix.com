# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Observation page (decision 0071): status, hour strip, preview, open proposal, redaction."""

from __future__ import annotations

import os
import re

import pytest

from autohotfix.board import page_observation
from autohotfix.config import load_live
from autohotfix.observe.propose import propose_host
from autohotfix.views import observation
from tests.board._pages_env import NOW, app_client, make, render
from tests.views._observe_data import BUSY, END, START, seed


def _seeded(tmp_path):
    env = make(tmp_path)
    s = env.store()
    try:
        seed(s, "web1")
    finally:
        s.close()
    return env


def _page(env):
    status, body = render(env, page_observation.render)
    assert status == 200
    return body


def test_page_lists_hosts_sorted(tmp_path):
    body = _page(make(tmp_path))
    assert "<title>Observation - autohotfix</title>" in body
    assert body.index("<h2>web1</h2>") < body.index("<h2>web2</h2>")


def test_strip_cells(tmp_path):
    env = _seeded(tmp_path)
    body = _page(env)
    assert len(re.findall(r"<th>\d\d</th>", body)) == 24
    assert body.count("▪") == 5 and body.count(" R<") == 1
    assert 'class="s0' in body and 'class="strip"' in body
    s = env.store()
    try:
        host = load_live(env.cfg)[1].hosts[0]
        p = observation.strip(s, host)["preview"]
    finally:
        s.close()
    a, b = p["deploy"]
    c, d = p["reboot"]
    assert f"preview, not a proposal): deploy {a}-{b}, reboot {c}-{d}" in body
    assert "Hours are local time in UTC." in body


def test_uncovered_reason_listed(tmp_path):
    env = make(tmp_path)
    s = env.store()
    try:
        seed(s, "web1", hours=24, samples={3: 11})
    finally:
        s.close()
    body = _page(env)
    assert "<li>03: under 12 samples</li>" in body and 'class="uncovered"' in body


def test_not_observed_host(tmp_path):
    body = _page(_seeded(tmp_path))
    assert "not observed" in body
    assert "autohotfix observe start" not in body  # 0076 r4: a form, not a command
    web2 = body[body.index("<h2>web2</h2>") :]
    assert 'action="/act/observe_start"' in web2 and 'name="host" value="web2"' in web2


def test_open_observe_proposal_linked(tmp_path):
    env = _seeded(tmp_path)
    s = env.store()
    try:
        v, cfg = load_live(env.cfg)
        r = propose_host(s, cfg, v, cfg.hosts[0], END)
        assert r.outcome == "proposed"
        s.add_proposal("person", "web1", "hosts[web1].approved", True, {})
    finally:
        s.close()
    body = _page(env)
    assert f"Open proposal {r.proposal_id}" in body and 'href="/hosts/web1"' in body
    assert body.count("Open proposal") == 1


def test_free_text_is_redacted(tmp_path):
    env = _seeded(tmp_path)
    s = env.store()
    try:
        from autohotfix.state import observe

        observe.record_error(s, "web1", NOW, "ssh to 192.0.2.10 failed")
    finally:
        s.close()
    body = _page(env)
    assert "&lt;address of web1&gt;" in body and "192.0.2." not in body


def test_bad_hour_row_is_503(tmp_path):
    env = _seeded(tmp_path)
    s = env.store()
    try:
        with s.transaction() as c:
            c.execute(
                "UPDATE observe_hours SET doc = ? WHERE host_id = 'web1' AND hour = ?",
                ('{"samples": "x"}', START.isoformat(timespec="seconds")),
            )
    finally:
        s.close()
    r = app_client(env, tmp_path).call("GET", "/observation")
    assert r["status"] == 503 and "cannot tell: " in r["body"]
    assert "TypeError" in r["body"] or "ValueError" in r["body"]


def test_db_unchanged(tmp_path):
    env = _seeded(tmp_path)
    c = app_client(env, tmp_path)
    before = os.stat(env.state)
    r = c.call("GET", "/observation")
    after = os.stat(env.state)
    assert r["status"] == 200
    assert (before.st_size, before.st_mtime_ns) == (after.st_size, after.st_mtime_ns)


def test_nav_has_observation(tmp_path):
    body = _page(make(tmp_path))
    assert 'href="/observation"' in body


def _add(env, source, value):
    s = env.store()
    try:
        s.add_proposal(source, "web1", "hosts[web1].windows", value, {})
    finally:
        s.close()


def test_hostile_proposal_value_is_escaped(tmp_path):
    env = _seeded(tmp_path)
    _add(env, "observe", {"deploy": [["<script>x", "02:00"]], "reboot": [["03:00", "04:00"]]})
    body = _page(env)
    assert "<script>" not in body and "&lt;script&gt;x-02:00" in body


@pytest.mark.parametrize(
    "bad",
    [{"deploy": [1], "reboot": []}, {"deploy": 5}, {"deploy": [["a", "b", "c"]]},
     {"deploy": "ab"}, "str", {"deploy": []}, {"reboot": []}],
)  # fmt: skip
def test_malformed_proposal_value_is_503(tmp_path, bad):
    env = _seeded(tmp_path)
    _add(env, "observe", bad)
    r = app_client(env, tmp_path).call("GET", "/observation")
    assert r["status"] == 503 and "cannot tell: " in r["body"]
    assert "TypeError" in r["body"] or "ValueError" in r["body"]


def test_person_proposal_at_windows_path_not_shown(tmp_path):
    env = _seeded(tmp_path)
    _add(env, "person", {"deploy": [["01:00", "02:00"]], "reboot": []})
    assert "Open proposal" not in _page(env)


def test_shade_is_floor_of_score(tmp_path):
    env = make(tmp_path)
    s = env.store()
    try:
        seed(s, "web1", extra=BUSY)
        host = load_live(env.cfg)[1].hosts[0]
        cells = observation.strip(s, host)["cells"]
    finally:
        s.close()
    assert cells[11]["score"] == pytest.approx(2.5) and cells[10]["score"] == pytest.approx(4.0)
    body = _page(env)
    assert '<td class="s2">2.5</td>' in body and '<td class="s4">4.0</td>' in body


def _set_doc(env, doc_json):
    s = env.store()
    try:
        with s.transaction() as c:
            c.execute(
                "UPDATE observe_hours SET doc = ? WHERE host_id = 'web1' AND hour = ?",
                (doc_json, START.isoformat(timespec="seconds")),
            )
    finally:
        s.close()


def _doc_with(**kw):
    import json

    from tests.observe.test_windows import doc

    return json.dumps(doc(1.0, 12, **kw))


@pytest.mark.parametrize(
    "raw",
    [
        (
            '{"samples": 12, "load_per_core_sum": Infinity, "conns_sum": 0, "sessions_sum": 0,'
            ' "requests_total": 0, "requests_samples": 12, "job_seconds": 0.0,'
            ' "jobs_samples": 12}'
        ),
        _doc_with(job_seconds=1e308),
        _doc_with(conns_sum=10**400),
        _doc_with(requests_total=10**400),
    ],
    ids=["inf-load", "huge-job-seconds", "huge-conns", "huge-requests"],
)
def test_non_finite_or_huge_hour_is_503(tmp_path, raw):
    env = _seeded(tmp_path)
    _set_doc(env, raw)
    r = app_client(env, tmp_path).call("GET", "/observation")
    assert r["status"] == 503 and "cannot tell: " in r["body"]


@pytest.mark.parametrize("hours", [10**12, 0, 721])
def test_bad_period_hours_is_503(tmp_path, hours):
    env = _seeded(tmp_path)
    s = env.store()
    try:
        with s.transaction() as c:
            c.execute("UPDATE observe_hosts SET period_hours = ? WHERE host_id = 'web1'", (hours,))
    finally:
        s.close()
    r = app_client(env, tmp_path).call("GET", "/observation")
    assert r["status"] == 503 and "cannot tell: " in r["body"]


def test_unobserved_host_shows_its_last_error(tmp_path):
    env = make(tmp_path)
    s = env.store()
    try:
        from autohotfix.state import observe

        observe.record_error(s, "web1", NOW, "ssh to 192.0.2.10 failed")
        assert observe.host_state(s, "web1").period_start is None
    finally:
        s.close()
    body = _page(env)
    assert "not observed" in body and 'action="/act/observe_start"' in body  # 0076 r4
    assert "last error" in body and "&lt;address of web1&gt;" in body and "192.0.2." not in body


def test_status_formats_like_the_cli(tmp_path):
    body = _page(_seeded(tmp_path))
    assert "<td>no</td>" in body or "<td>yes</td>" in body
    assert re.search(r"<td>\d+%</td>", body)
    assert "True" not in body and "False" not in body
