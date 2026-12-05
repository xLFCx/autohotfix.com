# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Workers page and each host's Workers table (decision 0079 r2, r3, r4, r7, r8)."""

from __future__ import annotations

import html as _html
import re
import sqlite3
from datetime import timedelta

import pytest

from autohotfix.board import html, page_hosts, page_workers
from autohotfix.observe import hoststat as parser
from autohotfix.state import hoststat
from autohotfix.views import workers
from tests.board._pages_env import APP, NOW, app_client, make, render
from tests.board.test_page_hosts import _fail, _stat, _unit
from tests.engine.test_run import _doc, _host
from tests.observe.test_hoststat import _svc, _text, _timer

T1 = NOW - timedelta(minutes=10)
T2 = NOW - timedelta(minutes=5)


def _env(tmp_path):
    return make(tmp_path, _doc([_host("web-01", "192.0.2.10", [APP]),
                                _host("app-01", "192.0.2.12", [APP])]))  # fmt: skip


def _record(env, host, units, at=T2, **kw):
    s = env.store()
    try:
        hoststat.record(s, host, at, _stat(units=tuple(units), **kw))
    finally:
        s.close()


def _mixed(env):
    """web-01: one worker of each judged state (restarts need a previous sample)."""
    first = [_unit("shop.service"), _unit("bad.service", restarts=0),
             _unit("busy.service", restarts=0),
             _unit("idle.service", active="inactive", sub="dead")]  # fmt: skip
    _record(env, "web-01", first, at=T1)
    second = [_unit("shop.service", memory=64 * 1024**2, since_mono_us=None),
              _unit("bad.service", active="failed", sub="failed", result="exit-code", restarts=0),
              _unit("busy.service", restarts=3),
              _unit("idle.service", active="inactive", sub="dead")]  # fmt: skip
    _record(env, "web-01", second, at=T2)


def _page(env, query=""):
    return render(env, page_workers.render, {"query": query})


def _groups(body: str) -> dict[str, str]:
    """Per host id (the start of its <summary>), the raw HTML of its group (one top-level
    <details class="wgroup">), in page order."""
    out = {}
    for m in re.finditer(r'<details class="wgroup[^"]*"[^>]*><summary>([^<]*?) · .*?</details>'
                         r"(?=<details class=\"wgroup|<p class=\"empty|</section>)",
                         body, re.DOTALL):  # fmt: skip
        out[_html.unescape(m.group(1))] = m.group(0)
    return out


def _tiles(body: str) -> dict[str, str]:
    return {
        _html.unescape(m.group(2)): m.group(0)
        for m in re.finditer(
            r'<a class="tile st-([\w-]+)"[^>]*><span class="tname">([^<]*)</span>.*?</a>',
            body,
            re.DOTALL,
        )
    }


def _banner(body: str) -> re.Match:
    m = re.search(r'<p class="wbanner st-([\w-]+)" role="status">([^<]*)</p>', body)
    assert m is not None, body
    return m


def test_banner_counts_class_and_collected_at(tmp_path):
    """0079 r7: `N ok, N warning, N failed, N idle, N not sampled`, coloured by the worst
    state, with the newest collected-at time; app-01 (never sampled, no units) counts once as
    not sampled."""
    env = _env(tmp_path)
    _mixed(env)
    status, body = _page(env)
    assert status == 200
    m = _banner(body)
    assert m.group(1) == "failed"
    assert m.group(2).startswith("1 ok, 1 warning, 1 failed, 1 idle, 1 not sampled")
    assert f"collected {T2.isoformat(timespec='seconds')}" in m.group(2)


def test_banner_not_sampled_counts_per_unit_and_beats_warning(tmp_path):
    """0079 r4: a stale host's kept units count as not sampled, one per unit, never their kept
    state; not sampled is worse than warning, so it colours the banner."""
    env = _env(tmp_path)
    old = NOW - timedelta(minutes=20)
    _record(env, "web-01", [_unit("shop.service"),
                            _unit("bad.service", active="failed", result="exit-code")], at=old)  # fmt: skip
    _record(env, "app-01", [_unit("api.service")])
    m = _banner(_page(env)[1])
    assert m.group(1) == "not_sampled"
    assert m.group(2).startswith("1 ok, 0 warning, 0 failed, 0 idle, 2 not sampled")


def test_banner_without_any_sample_has_no_time(tmp_path):
    env = _env(tmp_path)
    m = _banner(_page(env)[1])
    assert m.group(2) == "0 ok, 0 warning, 0 failed, 0 idle, 2 not sampled"


def test_banner_collected_time_counts_good_samples_only(tmp_path):
    """Fix wave 4: a newer failed try is not a collection; with no good sample, no time."""
    env = _env(tmp_path)
    _record(env, "web-01", [_unit("shop.service")], at=T1)
    _fail(env, "app-01", "unreachable", at=NOW - timedelta(minutes=1))
    m = _banner(_page(env)[1])
    assert m.group(2).endswith(f" · collected {T1.isoformat(timespec='seconds')}")
    _fail(env, "web-01", "unreachable", at=NOW - timedelta(minutes=1))
    assert "collected" not in _banner(_page(env)[1]).group(2)


def test_groups_sorted_by_host_id(tmp_path):
    """Fix wave 5: groups follow host id order, like /hosts, not the config order; a group
    carries no test-only attribute (fix wave 7)."""
    env = make(tmp_path, _doc([_host("web-01", "192.0.2.10", [APP]),
                               _host("app-01", "192.0.2.12", [APP]),
                               _host("db-01", "192.0.2.11", [APP])]))  # fmt: skip
    for h in ("web-01", "app-01", "db-01"):
        _record(env, h, [_unit("shop.service")])
    _, body = _page(env)
    assert list(_groups(body)) == ["app-01", "db-01", "web-01"]
    assert "data-host" not in body


def test_units_unknown_in_last_sample_is_said(tmp_path):
    """Fix wave 3: when the units or show section was missing, the kept units are from an
    older sample, and both the host page and the host's group say so."""
    for section in ("units", "show"):
        (tmp_path / section).mkdir()
        env = _env(tmp_path / section)
        _record(env, "web-01", [_unit("shop.service")], at=T1)
        _record(env, "web-01", [], at=T2, missing=(section,))
        _, body = _page(env)
        assert "units: unknown in the last sample" in _groups(body)["web-01"]
        _, one = render(env, page_hosts.render_one, {"id": "web-01"})
        assert "units: unknown in the last sample" in one[one.index('id="workers"') :]
        assert "shop.service" in one[one.index('id="workers"') :]
    (tmp_path / "os").mkdir()
    env = _env(tmp_path / "os")
    _record(env, "web-01", [_unit("shop.service")], missing=("os",))
    assert "unknown in the last sample" not in _page(env)[1]


def test_get_form_and_echoed_query(tmp_path):
    """0079 r7, r8: one GET form with `q` and `problems`; q is echoed back attribute-escaped;
    it is the only form besides the layout's log-out."""
    env = _env(tmp_path)
    _, body = _page(env, "q=%22%3E%3Cb%3Ex&problems=1")
    assert re.search(r'<form class="wfilter" method="get" action="/workers"', body)
    assert 'name="q" value="&quot;&gt;&lt;b&gt;x"' in body
    assert re.search(r'name="problems" value="1" checked', body)
    assert body.count("<form") == 2 and body.count('method="post"') == 1  # + log out
    assert "/act/" not in body


def test_q_filters_by_unit_or_host(tmp_path):
    """0079 r7: `?q=shop` shows only web-01 and shop.service; `?q=WEB-01` all of web-01."""
    env = _env(tmp_path)
    _mixed(env)
    _record(env, "app-01", [_unit("api.service")])
    _, body = _page(env, "q=shop")
    assert list(_groups(body)) == ["web-01"] and list(_tiles(body)) == ["shop.service"]
    _, body = _page(env, "q=WEB-01")
    assert list(_groups(body)) == ["web-01"]
    assert sorted(_tiles(body)) == ["bad.service", "busy.service", "idle.service", "shop.service"]
    _, body = _page(env, "q=SHOP&zzz=1&problems=0")  # unknown params ignored
    assert list(_tiles(body)) == ["shop.service"]


def test_problems_keeps_failed_warning_not_sampled(tmp_path):
    """0079 r7: `?problems=1` keeps failed, warning and not sampled; combined with q by AND;
    a filter that matches nothing says so."""
    env = _env(tmp_path)
    _mixed(env)
    _, body = _page(env, "problems=1")
    assert sorted(_tiles(body)) == ["bad.service", "busy.service"]
    assert sorted(_groups(body)) == ["app-01", "web-01"]  # app-01: never sampled
    _, body = _page(env, "q=shop&problems=1")
    assert _tiles(body) == {} and _groups(body) == {}
    assert '<p class="empty">' in body


def test_long_or_bad_query_ignored(tmp_path):
    env = _env(tmp_path)
    _mixed(env)
    _, body = _page(env, "q=" + "s" * 101)
    assert len(_tiles(body)) == 4 and 'name="q" value=""' in body
    _, body = _page(env, "q=%ZZ&" + "&".join(f"x{i}=1" for i in range(50)))
    assert len(_tiles(body)) == 4


def test_one_group_per_host_open_on_problem(tmp_path):
    """0079 r7: one collapsible group per host, open iff it holds a problem; the header names
    the host and its workers by state."""
    env = make(tmp_path, _doc([_host("web-01", "192.0.2.10", [APP]),
                               _host("db-01", "192.0.2.11", [APP])]))  # fmt: skip
    _mixed(env)
    _record(env, "db-01", [_unit("pg.service")])
    groups = _groups(_page(env)[1])
    assert sorted(groups) == ["db-01", "web-01"]
    assert re.match(r'<details class="wgroup[^"]*" open', groups["web-01"])
    assert not re.match(r'<details class="wgroup[^"]*" open', groups["db-01"])
    assert "web-01 · 4 workers: 1 failed, 1 warning, 1 idle, 1 ok" in groups["web-01"]
    assert "db-01 · 1 worker: 1 ok" in groups["db-01"]


def test_tiles_sorted_worst_first_with_detail_and_restarts(tmp_path):
    """0079 r7: name, state word, detail(), "N restarts in 24 h" when more than 0; worst first."""
    env = _env(tmp_path)
    _mixed(env)
    _, body = _page(env)
    tiles = _tiles(body)
    assert list(tiles) == ["bad.service", "busy.service", "idle.service", "shop.service"]
    assert 'class="tstate">Failed<' in tiles["bad.service"]
    assert 'class="tstate">Warning<' in tiles["busy.service"]
    assert "3 restarts in 24 h" in tiles["busy.service"]
    assert "restart" not in tiles["shop.service"]
    s = env.store()
    try:
        shop = next(u for u in hoststat.latest(s)[1]["web-01"] if u.name == "shop.service")
    finally:
        s.close()
    assert html.esc(workers.detail(shop, NOW)) in tiles["shop.service"]
    assert "64.0 MiB" in tiles["shop.service"]


def test_template_tile_shows_count(tmp_path):
    """0079 r2: instances collapse into one tile `vpn@….service ×3`."""
    env = _env(tmp_path)
    text = _text([_svc("vpn@a.service"), _svc("vpn@b.service"), _svc("vpn@c.service")])
    s = env.store()
    try:
        hoststat.record(s, "web-01", T2, parser.parse(text))
    finally:
        s.close()
    _, body = _page(env)
    assert "vpn@….service ×3" in _html.unescape(body)


def test_one_instance_template_has_no_count(tmp_path):
    """Fix wave 11: "×N" only when N > 1; one instance shows `vpn@….service` alone."""
    env = _env(tmp_path)
    _record(env, "web-01", [_unit("vpn@….service", count=1)])
    _, body = _page(env)
    _, one = render(env, page_hosts.render_one, {"id": "web-01"})
    for page in (body, one):
        text = _html.unescape(page)
        assert "vpn@….service" in text and "×" not in text
    assert "systemctl list-units 'vpn@*'" in _html.unescape(one)


def test_system_group_closed_unless_problem(tmp_path):
    """0079 r3: cron.service is in a nested "System (1)", closed while ok, open when failed."""
    env = _env(tmp_path)
    _record(env, "web-01", [_unit("shop.service"), _unit("cron.service")])
    g = _groups(_page(env)[1])["web-01"]
    assert '<details class="system"><summary>System (1)</summary>' in g
    assert g.index("shop.service") < g.index("System (1)") < g.index("cron.service")
    _record(env, "web-01", [_unit("shop.service"),
                            _unit("cron.service", active="failed", result="exit-code")])  # fmt: skip
    g = _groups(_page(env)[1])["web-01"]
    assert '<details class="system" open><summary>System (1)</summary>' in g


def test_tiles_link_to_host_workers_table(tmp_path):
    """0079 r7: every tile links to /hosts/<id>#workers; the host page has that table with the
    read command for each kind."""
    env = _env(tmp_path)
    _record(env, "web-01", [
        _unit("shop.service"),
        _unit("vpn@….service", count=2),
        _unit("tun@….service", count=2, active="failed", result="exit-code"),
        _unit("report.timer", kind="timer", sub="waiting"),
    ])  # fmt: skip
    _, body = _page(env)
    hrefs = re.findall(r'<a class="tile[^"]*" href="([^"]+)"', body)
    assert hrefs and set(hrefs) == {"/hosts/web-01#workers"}
    status, one = render(env, page_hosts.render_one, {"id": "web-01"})
    assert status == 200 and '<h2 id="workers">Workers</h2>' in one
    text = _html.unescape(one)
    for cmd in ("journalctl -u shop.service", "systemctl list-units 'vpn@*'",
                "systemctl --failed 'tun@*'", "systemctl list-timers report.timer"):  # fmt: skip
        assert f"<code>{cmd}</code>" in text, cmd
    assert "vpn@….service ×2" in text
    table = one[one.index('id="workers"') :]
    for head in ("unit", "state", "active", "since", "restarts 24 h", "memory", "last result",
                 "last run", "next run", "read with"):  # fmt: skip
        assert f"<th>{head}</th>" in table, head


def test_host_page_not_sampled_and_truncated(tmp_path):
    """0079 r1, r4: a not-sampled host's table says so and shows no kept state; a truncated
    sample says "units: truncated"."""
    env = _env(tmp_path)
    _record(env, "web-01", [_unit("bad.service", active="failed", result="exit-code")])
    _fail(env, "web-01", "unreachable")
    _, one = render(env, page_hosts.render_one, {"id": "web-01"})
    table = one[one.index('id="workers"') :]
    assert "not sampled: unreachable" in table and "Not sampled" in table
    assert "Failed" not in table and "exit-code" not in table
    assert "journalctl -u bad.service" in table
    _record(env, "app-01", [_unit("api.service")], truncated=True)
    _, two = render(env, page_hosts.render_one, {"id": "app-01"})
    assert "units: truncated" in two[two.index('id="workers"') :]


def test_not_sampled_group_never_shows_kept_states(tmp_path):
    """Review focus 1: a 20-minute-old host with a failed kept unit shows grey "Not sampled"
    tiles and its reason, never "Failed"; `ok=0, why=unreachable` likewise."""
    env = _env(tmp_path)
    old = NOW - timedelta(minutes=20)
    _record(env, "web-01", [_unit("bad.service", active="failed", result="exit-code")], at=old)
    _record(env, "app-01", [_unit("api.service")])
    _fail(env, "app-01", "unreachable")
    _, body = _page(env)
    g = _groups(body)
    assert "not sampled: stale (last sample 20m ago)" in g["web-01"]
    assert "not sampled: unreachable" in g["app-01"]
    tiles = _tiles(body)
    for name in ("bad.service", "api.service"):
        assert 'class="tile st-not_sampled"' in tiles[name]
        assert 'class="tstate">Not sampled<' in tiles[name]
        assert "Failed" not in tiles[name] and "running" not in tiles[name]
    assert re.match(r'<details class="wgroup[^"]*" open', g["app-01"])


def test_sentinels_and_hostile_names_never_reach_either_page(tmp_path):
    """Review focus 2: instance names cut at parse never reach a page; a stored name with
    markup is escaped, never raw."""
    env = _env(tmp_path)
    text = _text([
        _svc("vpn@192.0.2.7.service"),
        _svc("bar@alice@example.com.service"),
        _svc("x@-dev-disk-by\\x2duuid-1234.service"),
        _timer("t@192.0.2.7.timer", "t@192.0.2.7.service"),
    ], units=("vpn@192.0.2.7.service loaded active running V\n"
              "bar@alice@example.com.service loaded active running B\n"
              "x@-dev-disk-by\\x2duuid-1234.service loaded active running X"))  # fmt: skip
    s = env.store()
    try:
        hoststat.record(s, "web-01", T1, parser.parse(text))
        hoststat.record(s, "web-01", T2, parser.parse(text))
    finally:
        s.close()
    _record(env, "app-01", [_unit("<script>x</script>.service")])
    _, body = _page(env)
    _, one = render(env, page_hosts.render_one, {"id": "web-01"})
    _, two = render(env, page_hosts.render_one, {"id": "app-01"})
    assert "vpn@….service" in _html.unescape(body)  # the premise
    for page in (body, one, two):
        for sentinel in ("192.0.2", "alice", "example.com", "x2duuid", "1234"):
            assert sentinel not in page, sentinel
        assert "<script" not in page.lower()
    assert "&lt;script&gt;x&lt;/script&gt;.service" in body
    assert "&lt;script&gt;x&lt;/script&gt;.service" in two


def test_nav_and_no_style_or_address(tmp_path):
    """0079 r7, r8: Workers sits between Hosts and Observation; no inline style or script; no
    host address."""
    env = _env(tmp_path)
    _mixed(env)
    _, body = _page(env)
    assert '<a href="/hosts">Hosts</a><a href="/workers">Workers</a>' \
           '<a href="/observation">Observation</a>' in body  # fmt: skip
    assert "style=" not in body and "<script" not in body.lower() and "192.0.2" not in body


def test_route_passes_the_query(tmp_path):
    """The app routes `/workers` and hands it the raw query string."""
    env = _env(tmp_path)
    _mixed(env)
    r = app_client(env, tmp_path).call("GET", "/workers", headers={"QUERY_STRING": "q=shop"})
    assert r["status"] == 200 and "shop.service" in r["body"]
    assert "bad.service" not in r["body"] and "192.0.2" not in r["body"]


@pytest.mark.parametrize("err", [sqlite3.OperationalError("no such table"), ValueError("x")])
def test_unreadable_host_status_cannot_tell(tmp_path, monkeypatch, err):
    """0068 r6, ruling R18: an unreadable host-status store is a 503 "cannot tell" on /workers
    and on the host page, never hosts that only look not sampled."""
    env = _env(tmp_path)
    _mixed(env)

    def boom(store):
        raise err

    monkeypatch.setattr(hoststat, "latest", boom)
    c = app_client(env, tmp_path)
    for path in ("/workers", "/hosts/web-01"):
        r = c.call("GET", path)
        assert r["status"] == 503 and "cannot tell" in r["body"], path
        assert "no such table" not in r["body"]
