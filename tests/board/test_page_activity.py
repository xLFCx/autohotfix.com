# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Activity page (decision 0081 r1): Now, source and line choices, the merged redacted log,
follow, and "cannot read <source>" (0021). No script anywhere (0068)."""

from __future__ import annotations

import re
from urllib.parse import parse_qs, urlsplit

from autohotfix.appliance import joblog, layout
from autohotfix.board import app as board_app
from autohotfix.board import auth, html
from autohotfix.views import activity
from tests.board._pages_env import NOW, PW, Client, make

T0 = "2026-11-28T11:50:00.000000+00:00"


def _client(env, tmp_path, L=None):
    sdir = tmp_path / "secrets"
    sdir.mkdir(mode=0o700)
    auth.write_password(sdir, PW)
    ctx = board_app.BoardCtx(env.cfg, env.state, sdir, lambda: NOW, auth.Sessions(lambda: NOW),
                             appliance_status=None if L is None else L.PATCH_STATUS)  # fmt: skip
    c = Client(ctx)
    assert c.login()["status"] == 303
    return c


def _L(tmp_path):
    L = layout.under(tmp_path / "root")
    for d in (L.STATUS_DIR, L.ROOT_STATUS):
        d.mkdir(parents=True)
    return L


def _sample_lines(L, k, text=b"line"):
    for i in range(k):
        at = f"2026-11-28T11:{i // 60:02d}:{i % 60:02d}.000000+00:00"
        joblog.append(L.JOB_LOG_DIR / "sample.log", "sample", at, at, 0, "passed", text, b"")


def _get(c, query=""):
    r = c.call("GET", "/activity", headers={"QUERY_STRING": query})
    assert r["status"] == 200, r["body"]
    return r["body"]


def _log_items(body):
    ol = body.split('<ol class="log">', 1)[1].split("</ol>", 1)[0]
    return re.findall(r"<li>(.*?)</li>", ol)


def test_nav_order():
    assert [label for _, label in html.NAV] == ["Home", "Setup", "Hosts", "Workers",
                                                "Observation", "Activity", "Runs", "Proposals",
                                                "About"]  # fmt: skip
    assert ("/activity", "Activity") in html.NAV


def test_lines_param(tmp_path):
    env = make(tmp_path)
    L = _L(tmp_path)
    _sample_lines(L, 150)  # 300 lines: a header and one output line each
    c = _client(env, tmp_path, L)
    assert len(_log_items(_get(c))) == 25
    assert len(_log_items(_get(c, "lines=7"))) == 25
    assert len(_log_items(_get(c, "lines=abc&lines=5"))) == 25
    assert len(_log_items(_get(c, "lines=200"))) == 200
    assert len(_log_items(_get(c, "lines=5"))) == 5
    body = _get(c, "lines=50")
    assert 'aria-current="true">50<' in body
    for n in activity.LINES:
        assert f">{n}</a>" in body


def test_sources_filter(tmp_path):
    env = make(tmp_path)
    L = _L(tmp_path)
    _sample_lines(L, 2)
    env.append("host_pause", "web1", {"by": "op", "reason": "maint"})
    c = _client(env, tmp_path, L)
    body = _get(c, "src=events&src=nonsense")
    items = _log_items(body)
    assert items and all('class="src">events<' in i for i in items)
    # a chip toggles its source: from events only, the sample chip adds sample
    chips = dict(re.findall(r'<a class="chip[^"]*" href="([^"]*)"[^>]*>([a-z]+)</a>', body))
    chips = {v: k for k, v in chips.items()}
    assert set(chips) == set(activity.SOURCES)
    q = parse_qs(urlsplit(chips["sample"].replace("&amp;", "&")).query)
    assert sorted(q["src"]) == ["events", "sample"]
    # every source on by default
    all_items = _log_items(_get(c))
    assert {re.search(r'class="src">([a-z]+)<', i)[1] for i in all_items} == {"sample", "events"}


def test_newest_first_merge(tmp_path):
    env = make(tmp_path)
    L = _L(tmp_path)
    joblog.append(L.JOB_LOG_DIR / "run.log", "run", T0, T0, 0, "passed", b"stderr one\n",
                  b"summary outcome=passed rows=0\n")  # fmt: skip
    env.append("host_pause", "web1", {"by": "op", "reason": "maint"})  # written now: newer
    c = _client(env, tmp_path, L)
    items = _log_items(_get(c))
    times = [re.search(r"<time>([^<]*)</time>", i)[1] for i in items]
    assert times == sorted(times, reverse=True)
    assert "events" in items[0]
    run = [i for i in items if 'class="src">run<' in i]
    assert "passed rc=0" in run[0] and "stderr one" in run[1] and "summary" in run[2]


def test_log_line_redacted(tmp_path):
    """0081 r1, 0068 r7: an address or an appliance path in a log line or an event is redacted."""
    env = make(tmp_path)
    L = _L(tmp_path)
    line = f"ssh 192.0.2.10 refused; state {env.state}\n".encode()
    joblog.append(L.JOB_LOG_DIR / "sample.log", "sample", T0, T0, 1, "failed", line, b"")
    env.append("host_pause", "web2", {"by": "op", "reason": "moved from 192.0.2.11"})
    c = _client(env, tmp_path, L)
    body = _get(c)
    assert "192.0.2.10" not in body and "192.0.2.11" not in body
    assert str(env.state) not in body
    assert "&lt;address of web1&gt;" in body and "&lt;address of web2&gt;" in body


def test_progress_lane_path_redacted(tmp_path):
    env = make(tmp_path)
    L = _L(tmp_path)
    joblog.mark_running(L.STATUS_DIR / "running-run.json", "run", __import__("os").getpid(), T0)
    joblog.progress_write(L.RUN_PROGRESS, "web1", f"{env.state}", T0)
    c = _client(env, tmp_path, L)
    body = _get(c)
    assert "running" in body and str(env.state) not in body


def test_unreadable_source_named(tmp_path):
    """0081 r1, 0021: 200, the source named above the log, the others still shown."""
    env = make(tmp_path)
    L = _L(tmp_path)
    (L.JOB_LOG_DIR / "notify.log").mkdir(parents=True)
    _sample_lines(L, 1)
    c = _client(env, tmp_path, L)
    body = _get(c)
    assert '<p class="cannot-tell">cannot read notify: OSError</p>' in body
    assert body.index("cannot read notify") < body.index('<ol class="log">')
    assert any('class="src">sample<' in i for i in _log_items(body))


def test_stale_marker_reads_ended(tmp_path):
    import subprocess

    env = make(tmp_path)
    L = _L(tmp_path)
    p = subprocess.Popen(["true"])
    p.wait()
    joblog.mark_running(L.STATUS_DIR / "running-sample.json", "sample", p.pid, T0)
    c = _client(env, tmp_path, L)
    now = _get(c).split("<h2>Now</h2>", 1)[1].split("</table>", 1)[0]
    row = re.search(r"<tr><td>sample</td>(.*?)</tr>", now)[1]
    assert "ended without a result" in row and ">running<" not in row


def test_waiting_before_config(tmp_path):
    env = make(tmp_path)
    L = _L(tmp_path)
    (L.STATUS_DIR / "job-run.json").write_text('{"outcome": "waiting", "reason": "not set up yet"}')
    c = _client(env, tmp_path, L)
    now = _get(c).split("<h2>Now</h2>", 1)[1].split("</table>", 1)[0]
    row = re.search(r"<tr><td>run</td>(.*?)</tr>", now)[1]
    assert "waiting" in row and "not set up yet" in row


def test_follow_adds_meta_refresh_only_when_on(tmp_path):
    env = make(tmp_path)
    L = _L(tmp_path)
    c = _client(env, tmp_path, L)
    meta = '<meta http-equiv="refresh" content="10">'
    on = _get(c, "follow=1&lines=10")
    assert meta in on and on.index(meta) < on.index("</head>")
    assert ">Stop</a>" in on
    for q in ("", "follow=0", "follow=yes", "follow=11", "follow="):
        off = _get(c, q)
        assert meta not in off and "http-equiv" not in off
        assert ">Refresh every 10 s</a>" in off
    stop = re.search(r'href="([^"]*)">Stop</a>', on)[1].replace("&amp;", "&")
    assert "follow" not in stop and "lines=10" in stop
    # the other pages never refresh
    assert "http-equiv" not in c.call("GET", "/runs")["body"]


def test_no_script_tags(tmp_path):
    env = make(tmp_path)
    L = _L(tmp_path)
    joblog.append(L.JOB_LOG_DIR / "sample.log", "sample", T0, T0, 1, "failed",
                  b'<script>alert(1)</script> onload="x"\n', b"")  # fmt: skip
    env.append("host_pause", "web1", {"by": "<script>", "reason": "<img src=x onerror=y>"})
    c = _client(env, tmp_path, L)
    for q in ("", "follow=1", "src=sample&lines=5"):
        r = c.call("GET", "/activity", headers={"QUERY_STRING": q})
        body = r["body"]
        assert "<script" not in body.lower() and "<img" not in body
        assert re.search(r"\son[a-z]+=[\"']", body) is None  # escaped text has no quote
        assert dict(r["headers"])["Content-Security-Policy"] == board_app.CSP


def test_links_only_runs_and_hosts(tmp_path):
    env = make(tmp_path)
    L = _L(tmp_path)
    s = env.store()
    try:
        rid = s.append_run_summary({"outcome": "passed", "reason": "", "rows": []}, keep=10)
    finally:
        s.close()
    env.append("host_pause", "web1", {"by": "op", "reason": "maint"})
    c = _client(env, tmp_path, L)
    items = _log_items(_get(c))
    hrefs = [h for i in items for h in re.findall(r'href="([^"]*)"', i)]
    assert f"/runs/{rid}" in hrefs and "/hosts/web1" in hrefs
    assert all(re.fullmatch(r"/runs/[0-9]+|/hosts/[A-Za-z0-9._-]+", h) for h in hrefs)


def test_not_the_appliance_image(tmp_path):
    env = make(tmp_path)
    env.append("host_pause", "web1", {"by": "op", "reason": "maint"})
    c = _client(env, tmp_path)
    body = _get(c)
    assert "appliance image" in body
    assert any('class="src">events<' in i for i in _log_items(body))


def test_home_last_run_links_activity(tmp_path):
    env = make(tmp_path)
    c = _client(env, tmp_path)
    body = c.call("GET", "/")["body"]
    assert '<a href="/activity">Activity</a>' in body.split("<h2>", 1)[0]


def _raw_ledger(env, kind, payload_json, host=None):
    s = env.store()
    try:
        s._conn.execute(
            "INSERT INTO ledger (at, kind, host_id, payload) VALUES (?, ?, ?, ?)",
            (T0, kind, host, payload_json),
        )
    finally:
        s.close()


def test_malformed_ledger_payload_page_still_200(tmp_path):
    """Fix round 1, Important 1: a list, null or string payload is its kind's line; the page
    is 200 and every other line is still there."""
    env = make(tmp_path)
    L = _L(tmp_path)
    _sample_lines(L, 1)
    for bad in ("[1]", "null", '"s"'):
        _raw_ledger(env, "host_pause", bad)
        _raw_ledger(env, "run_summary", bad)
    env.append("host_pause", "web1", {"by": "op", "reason": "maint"})
    c = _client(env, tmp_path, L)
    items = _log_items(_get(c))
    texts = " | ".join(items)
    assert texts.count(">host paused</span>") == 3
    assert texts.count("no outcome recorded") == 3
    assert "maint" in texts and any('class="src">sample<' in i for i in items)


def test_times_are_free_text_redacted(tmp_path):
    """Ruling (fix round 1): a log line's time and a marker's start are free text: a
    single-label host address in either is redacted."""
    from tests.engine.test_run import APP as _APP
    from tests.engine.test_run import _doc, _host

    env = make(tmp_path, _doc([_host("web1", "192.0.2.10", [_APP]),
                               _host("web2", "dbbox", [_APP])]))  # fmt: skip
    L = _L(tmp_path)
    (L.JOB_LOG_DIR).mkdir(parents=True)
    (L.JOB_LOG_DIR / "sample.log").write_text("dbbox sample odd line\n")
    joblog.mark_running(L.STATUS_DIR / "running-notify.json", "notify",
                        __import__("os").getpid(), "dbbox")  # fmt: skip
    c = _client(env, tmp_path, L)
    body = _get(c)
    assert "dbbox" not in body
    assert body.count("&lt;address of web2&gt;") >= 2
