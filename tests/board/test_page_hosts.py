# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Hosts pages (decisions 0068 r3, r7 and 0079 r6): the overview by id, never an address;
one host's rows, windows and whys; 404."""

from __future__ import annotations

import re
import sqlite3
from datetime import timedelta
from html.parser import HTMLParser
from typing import get_args

import pytest

from autohotfix.board import page_apt, page_hosts
from autohotfix.engine.schedule import Status
from autohotfix.observe.hoststat import HostStat, UnitStat
from autohotfix.state import hoststat
from autohotfix.state.controls import PAUSE
from autohotfix.state.holds import HOLD
from autohotfix.views import pages, workers
from tests.board._pages_env import APP, NOW, app_client, make, render
from tests.engine.test_run import _doc, _host
from tests.test_cli_explain import _row, _summary


def test_hosts_lists_ids_not_addresses(tmp_path):
    """decisions 0068 r3, r7 and 0079 r6: one overview row per host with its state, pause and
    hold badges and its counts, no address; the windows (with their time zone), the hold reason
    and the did_not_run whys are on the host page."""
    env = make(tmp_path)
    env.append(PAUSE, "web1", {"until": "2026-11-29T00:00:00+00:00", "by": "op", "reason": "x"})
    env.append(HOLD, "web2", {"reason": "hold-why"})
    _summary(env, [_row("web1", "examplelib", "wait", "w"),
                   _row("web1", "examplecore", "did_not_run", "no ssh")])  # fmt: skip
    status, body = render(env, page_hosts.render_list)
    assert status == 200 and "192.0.2" not in body
    _, rows = _overview(body)
    assert rows["web1"]["did_not_run"] == "1" and rows["web1"]["other"] == "1"
    assert rows["web1"]["total"] == "2" and rows["web2"]["total"] == "–"
    assert "approved" in rows["web1"]["badges"] and "held" in rows["web2"]["badges"]
    assert "paused until 2026-11-29T00:00:00+00:00" in rows["web1"]["badges"]
    status, one = render(env, page_hosts.render_one, {"id": "web1"})
    assert status == 200 and "192.0.2" not in one
    for s in ("approved", "2026-11-29T00:00:00+00:00", "UTC", "10:00-14:00", "no ssh"):
        assert s in one
    _, two = render(env, page_hosts.render_one, {"id": "web2"})
    assert "hold-why" in two and "192.0.2" not in two


def test_host_page_unknown_id_404(tmp_path):
    """decision 0068 r3: an id not in the config is a 404, not an empty list."""
    env = make(tmp_path)
    status, body = render(env, page_hosts.render_one, {"id": "nope"})
    assert status == 404 and "<table" not in body


def test_host_page_rows_only_that_host(tmp_path):
    """decision 0068 r3: /hosts/<id> lists that host's rows only."""
    env = make(tmp_path)
    _summary(
        env, [_row("web1", "examplelib", "wait", "w1"), _row("web2", "examplecore", "queued", "w2")]
    )
    status, body = render(env, page_hosts.render_one, {"id": "web2"})
    assert status == 200 and "examplecore" in body and "examplelib" not in body
    assert "192.0.2" not in body


@pytest.mark.parametrize(
    "row, outcome",
    [(_row("web1", "examplelib", "made_up_status", "w"), "passed"),
     (_row("web1", "examplelib", "wait", "w"), 5)],
)  # fmt: skip
def test_hosts_list_cannot_tell_on_bad_summary(tmp_path, row, outcome):
    """decisions 0068 r6, 0021: an unknown status or a non-str run outcome is a 503 on /hosts
    and /hosts/<id>, the same as on /, never a page that counts it."""
    env = make(tmp_path)
    _summary(env, [row], outcome=outcome)
    c = app_client(env, tmp_path)
    for path in ("/", "/hosts", "/hosts/web1"):
        r = c.call("GET", path)
        assert r["status"] == 503 and "cannot tell" in r["body"], path


# --- The Hosts overview (decision 0079 r6, amending 0068 r3) ---------------------------------

HEAD = ["host", "kind", *map(workers.header, workers.COLUMNS), "total", "load/cores", "CPU",
        "RAM", "uptime", "kernel", "badges"]  # fmt: skip
METRICS = ("load/cores", "CPU", "RAM", "uptime", "kernel")
GIB = 1024**3


class _Table(HTMLParser):
    """The overview table: header texts, and per body row its cells' text and raw HTML."""

    def __init__(self) -> None:
        super().__init__()
        self.head: list[str] = []
        self.rows: list[list[str]] = []
        self._cell: list[str] | None = None
        self._in_body = False

    def handle_starttag(self, tag, attrs):
        if tag == "tbody":
            self._in_body = True
        elif tag == "tr" and self._in_body:
            self.rows.append([])
        elif tag in ("td", "th"):
            self._cell = []

    def handle_endtag(self, tag):
        if tag in ("td", "th") and self._cell is not None:
            text = " ".join("".join(self._cell).split())
            (self.rows[-1] if self._in_body else self.head).append(text)
            self._cell = None
        elif tag == "tbody":
            self._in_body = False

    def handle_data(self, data):
        if self._cell is not None:
            self._cell.append(data)


def _overview(body: str) -> tuple[list[str], dict[str, dict[str, str]]]:
    t = _Table()
    t.feed(body)
    ids = re.findall(r'<tr><td class="host">.*?href="/hosts/([^"]+)"', body)
    assert len(ids) == len(t.rows)
    return t.head, {i: dict(zip(t.head, r, strict=True)) for i, r in zip(ids, t.rows, strict=True)}


def _row_html(body: str, host: str) -> str:
    """The raw HTML of one host's overview row."""
    for tr in re.findall(r"<tr>.*?</tr>", body, re.DOTALL):
        if f'href="/hosts/{host}"' in tr:
            return tr
    raise AssertionError(f"no row for {host}")


def _stat(**kw) -> HostStat:
    base = {"cpu_busy": 100, "cpu_total": 1000, "mem_total": 4 * GIB, "mem_available": 3 * GIB,
            "load1": 1.0, "cores": 4, "uptime_s": 3 * 86400 + 7200.0, "kernel": "6.1.0-28-amd64",
            "distro": "debian 12", "virt": "lxc", "reboot_required": False, "units": (),
            "missing": ()}  # fmt: skip
    base.update(kw)
    return HostStat(**base)


def _unit(name="shop.service", **kw) -> UnitStat:
    base = {"name": name, "kind": "service", "active": "active", "sub": "running",
            "result": "success", "unit_file": "enabled", "restarts": 0, "memory": None,
            "since_mono_us": None, "triggered": False, "last_us": None, "next_us": None}  # fmt: skip
    base.update(kw)
    return UnitStat(**base)


def _sample(env, host, at=NOW - timedelta(minutes=5), cpu=None, **kw):
    """One good sample of `host` at `at`; with `cpu` (a %), a previous one first so the CPU %
    is known (0079 r5)."""
    s = env.store()
    try:
        if cpu is not None:
            hoststat.record(s, host, at - timedelta(minutes=5), _stat(cpu_busy=0, cpu_total=0))
            kw.update(cpu_busy=round(cpu * 10), cpu_total=1000)
        hoststat.record(s, host, at, _stat(**kw))
    finally:
        s.close()


def _fail(env, host, why, at=NOW - timedelta(minutes=1)):
    s = env.store()
    try:
        hoststat.record_failure(s, host, at, why)
    finally:
        s.close()


def test_overview_header_in_order(tmp_path):
    """0079 r6: host, kind, the 10 status columns (held_upstream since 0081 r3), total,
    load/cores, CPU, RAM, uptime, kernel, badges."""
    env = make(tmp_path)
    _, body = render(env, page_hosts.render_list)
    assert _overview(body)[0] == HEAD


def test_overview_header_breaks_after_underscore_and_slash(tmp_path):
    """The long column names may wrap after `_` and `/` (a <wbr>), so the table fits a
    1440 px screen; the text read out stays the plain column name."""
    env = make(tmp_path)
    _, body = render(env, page_hosts.render_list)
    head = re.search(r"<thead>(.*?)</thead>", body).group(1)
    assert '<th scope="col" class="num">needs_<wbr>human</th>' in head
    assert '<th scope="col" class="num">did_<wbr>not_<wbr>run</th>' in head
    assert '<th scope="col">load/<wbr>cores</th>' in head
    assert '<th scope="col">kernel</th>' in head
    assert _overview(body)[0] == HEAD


def test_overview_counts_each_status_in_one_column(tmp_path):
    """0079 r6: every engine status counts in exactly one column, zero is `–`, total is all
    rows of that host."""
    env = make(tmp_path)
    statuses = list(get_args(Status))
    _summary(env, [_row("web1", f"lib{i}", s, "w") for i, s in enumerate(statuses)]
             + [_row("web1", "libx", "apply_now", "w")])  # fmt: skip
    _, body = render(env, page_hosts.render_list)
    _, rows = _overview(body)
    web1, web2 = rows["web1"], rows["web2"]
    expect = {c: 0 for c in workers.COLUMNS}
    for s in statuses + ["apply_now"]:
        expect[workers.column_of(s)] += 1
    for c in workers.COLUMNS:
        assert web1[workers.header(c)] == str(expect[c]), c
        assert web2[workers.header(c)] == "–", c
    assert sum(expect.values()) == len(statuses) + 1
    assert web1["total"] == str(len(statuses) + 1) and web2["total"] == "–"


def test_overview_metrics_and_bars(tmp_path):
    """0079 r6: CPU and RAM are `<meter>` bars, plain below 80 %, amber from 80 %, red from
    95 %, with the rounded % beside them; load/cores, uptime, kernel and distro; binary units."""
    env = make(tmp_path)
    _sample(env, "web1", cpu=79.9, mem_total=4 * GIB, mem_available=round(0.8 * GIB))  # 80 %
    _sample(env, "web2", cpu=95, mem_total=4 * GIB, mem_available=3 * GIB, virt="vm")  # 25 %
    _, body = render(env, page_hosts.render_list)
    _, rows = _overview(body)
    one, two = _row_html(body, "web1"), _row_html(body, "web2")
    meters = re.findall(r'<meter class="lvl-(\w+)" min="0" max="100" value="(\d+)">', one)
    assert meters == [("ok", "80"), ("amber", "80")]
    meters = re.findall(r'<meter class="lvl-(\w+)" min="0" max="100" value="(\d+)">', two)
    assert meters == [("red", "95"), ("ok", "25")]
    assert rows["web1"]["CPU"].startswith("80%") and rows["web2"]["CPU"].startswith("95%")
    assert rows["web1"]["RAM"] == "80% 3.2/4.0 GiB"
    assert rows["web1"]["load/cores"] == "0.25" and rows["web1"]["uptime"] == "3d 2h"
    assert rows["web1"]["kernel"] == "6.1.0-28-amd64 debian 12"
    assert rows["web1"]["kind"] == "LXC" and rows["web2"]["kind"] == "VM"
    assert "style=" not in body and "<script" not in body.lower()


def test_first_sample_cpu_is_a_dash(tmp_path):
    """0079 r5: no previous /proc/stat: CPU is `–`, never 0 %; MemTotal 0 shows RAM `–`."""
    env = make(tmp_path)
    _sample(env, "web1", mem_total=0)
    _, body = render(env, page_hosts.render_list)
    _, rows = _overview(body)
    assert rows["web1"]["CPU"] == "–" and rows["web1"]["RAM"] == "–"
    assert "<meter" not in _row_html(body, "web1")
    assert rows["web1"]["uptime"] == "3d 2h"  # the rest of the sample is shown


@pytest.mark.parametrize(
    "case, dot, label",
    [("row_red", "red", "needs_human"),
     ("grey", "grey", "not sampled: never sampled"),
     ("worker_failed", "red", "1 failed worker"),
     ("worker_warning", "amber", "1 warning worker"),
     ("row_amber", "amber", "needs_you"),
     ("reboot", "amber", "reboot needed"),
     ("green", "green", "ok")],
)  # fmt: skip
def test_dot_each_branch(tmp_path, case, dot, label):
    """0079 r6: the dot class per branch of `host_dot`, with its reason as text (visually
    hidden) for a screen reader."""
    env = make(tmp_path)
    for h in ("web1", "web2"):
        if not (case == "grey" and h == "web1"):
            _sample(env, h)
    if case == "row_red":
        _summary(env, [_row("web1", "lib", "needs_human", "w")])
    elif case == "row_amber":
        _summary(env, [_row("web1", "lib", "needs_you", "w")])
    elif case == "worker_failed":
        _sample(env, "web1", units=(_unit(active="failed", result="exit-code"),))
    elif case == "worker_warning":
        _sample(env, "web1", units=(_unit(active="activating"),))
        _sample(env, "web1", at=NOW - timedelta(minutes=4), units=(_unit(active="activating"),))
        _sample(env, "web1", at=NOW - timedelta(minutes=3), units=(_unit(active="activating"),))
    elif case == "reboot":
        _sample(env, "web1", reboot_required=True)
    _, body = render(env, page_hosts.render_list)
    row = _row_html(body, "web1")
    m = re.search(
        r'<span class="dot dot-(\w+)" title="([^"]*)"><span class="vh">([^<]*)</span>', row
    )
    assert m is not None, row
    assert m.group(1) == dot and label in m.group(3) and m.group(2) == m.group(3)


def test_dot_label_names_pause_and_hold(tmp_path):
    """0079 r6: the dot's text includes a pause or a hold."""
    env = make(tmp_path)
    env.append(PAUSE, "web1", {"until": "2026-11-29T00:00:00+00:00", "by": "op", "reason": "x"})
    env.append(HOLD, "web2", {"reason": "hold-why"})
    _, body = render(env, page_hosts.render_list)
    assert "paused until 2026-11-29T00:00:00+00:00" in re.search(
        r'class="vh">([^<]*)<', _row_html(body, "web1")).group(1)  # fmt: skip
    assert "held" in re.search(r'class="vh">([^<]*)<', _row_html(body, "web2")).group(1)


@pytest.mark.parametrize(
    "setup, reason",
    [(lambda env: None, "not sampled: never sampled"),
     (lambda env: _sample(env, "web1", at=NOW - timedelta(minutes=20), cpu=50),
      "not sampled: stale (last sample 20m ago)"),
     (lambda env: (_sample(env, "web1", cpu=50), _fail(env, "web1", "unreachable")),
      "not sampled: unreachable"),
     (lambda env: (_sample(env, "web1", cpu=50), _fail(env, "web1", "paused")),
      "not sampled: paused"),
     (lambda env: (_sample(env, "web1", cpu=50, reboot_required=True),
                   _fail(env, "web1", "ssh: connect to 192.0.2.10 port 22: refused")),
      "not sampled: sample failed: ssh: connect to <address of web1> port 22: refused")],
)  # fmt: skip
def test_not_sampled_shows_dashes_never_old_numbers(tmp_path, setup, reason):
    """0079 r4, r6 (review focus 1): a host never sampled, 20 minutes stale or whose last try
    failed is grey with its reason; every metric cell is `–`, never the kept old numbers; a why
    outside the fixed words is `sample failed: <why>`, address-redacted."""
    env = make(tmp_path)
    setup(env)
    _, body = render(env, page_hosts.render_list)
    _, rows = _overview(body)
    row = _row_html(body, "web1")
    assert 'class="dot dot-grey"' in row and reason in rows["web1"]["host"]
    for c in METRICS:
        assert rows["web1"][c] == "–", c
    assert "<meter" not in row and "reboot needed" not in row
    assert "192.0.2" not in body


def test_badges(tmp_path):
    """0079 r6: approved or watch, `paused until <time>`, held, reboot needed (from the sample)
    and the stale-library services of the newest run."""
    watch = _host("web2", "192.0.2.11", [APP])
    watch.update(approved=False, low_risk_during_watch=True)
    env = make(tmp_path, _doc([_host("web1", "192.0.2.10", [APP]), watch]))
    env.append(PAUSE, "web1", {"until": "2026-11-29T00:00:00+00:00", "by": "op", "reason": "x"})
    env.append(HOLD, "web2", {"reason": "hold-why"})
    _sample(env, "web1", reboot_required=True)
    _sample(env, "web2")
    stale = [{**_row("web1", f"svc{i}.service", "wait", "w"), "tree": "stale"} for i in range(2)]
    _summary(env, [*stale, {**_row("web2", "svc.service", "wait", "w"), "tree": "stale"},
                   _row("web1", "examplelib", "wait", "w")])  # fmt: skip
    _, body = render(env, page_hosts.render_list)
    _, rows = _overview(body)
    b1, b2 = rows["web1"]["badges"], rows["web2"]["badges"]
    assert "approved" in b1 and "paused until 2026-11-29T00:00:00+00:00" in b1
    assert "reboot needed" in b1 and "stale libraries: 2" in b1 and "held" not in b1
    assert "watch" in b2 and "held" in b2 and "stale libraries: 1" in b2
    assert "approved" not in b2 and "reboot needed" not in b2 and "hold-why" not in body


def test_overview_only_configured_hosts(tmp_path):
    """R15: a stored snapshot of a host gone from the config has no row; every configured
    host has one, with or without a snapshot."""
    env = make(tmp_path)
    _sample(env, "gone1")
    _, body = render(env, page_hosts.render_list)
    _, rows = _overview(body)
    assert sorted(rows) == ["web1", "web2"] and "gone1" not in body


def test_hosts_list_has_no_forms_host_page_does(tmp_path):
    """0079 r6, r8: the overview has no action form, one link per host; the pause form is on
    /hosts/<id>."""
    env = make(tmp_path)
    _, body = render(env, page_hosts.render_list)
    assert "/act/" not in body and 'method="post" action="/act' not in body
    assert body.count('href="/hosts/web1"') == 1 and body.count('href="/hosts/web2"') == 1
    _, one = render(env, page_hosts.render_one, {"id": "web1"})
    assert 'action="/act/pause_set"' in one


@pytest.mark.parametrize("err", [sqlite3.OperationalError("no such table"), ValueError("x")])
def test_unreadable_host_status_cannot_tell(tmp_path, monkeypatch, err):
    """0068 r6 (fix round 1, I1): a host-status read that fails is a 503 "cannot tell" on
    /hosts, never a page of hosts that only look not sampled."""
    env = make(tmp_path)
    _sample(env, "web1", cpu=50)

    def boom(store):
        raise err

    monkeypatch.setattr(hoststat, "latest", boom)
    r = app_client(env, tmp_path).call("GET", "/hosts")
    assert r["status"] == 503 and "cannot tell" in r["body"]
    assert "no such table" not in r["body"]


def test_newest_rows_read_once_per_render(tmp_path, monkeypatch):
    """Fix round 1, M2: /hosts reads the newest run's rows once, so the rows it counts are
    the rows it shape-checked."""
    env = make(tmp_path)
    _summary(env, [_row("web1", "examplelib", "apply_now", "w")])
    calls = []
    real = pages.last_rows
    monkeypatch.setattr(pages, "last_rows", lambda store: calls.append(1) or real(store))
    status, body = render(env, page_hosts.render_list)
    assert status == 200 and _overview(body)[1]["web1"]["apply_now"] == "1"
    assert len(calls) == 1


def test_kind_kept_when_not_sampled(tmp_path):
    """Fix round 1, M3: the kind is static, so a host whose last try failed keeps it."""
    env = make(tmp_path)
    _sample(env, "web1", virt="vm")
    _fail(env, "web1", "unreachable")
    _, rows = _overview(render(env, page_hosts.render_list)[1])
    assert rows["web1"]["kind"] == "VM" and rows["web1"]["CPU"] == "–"


def test_hostile_kernel_and_distro_escaped_and_redacted(tmp_path):
    """0068 r7, 0079 r8 (fix round 1, M4): a kernel or distro string from the host is escaped
    and address-redacted like every value."""
    env = make(tmp_path)
    _sample(env, "web1", kernel="<script>x</script> 192.0.2.10", distro="<b>os</b> 192.0.2.10")
    _, body = render(env, page_hosts.render_list)
    row = _row_html(body, "web1")
    assert "<script" not in body.lower() and "<b>" not in row and "192.0.2" not in body
    assert "&lt;script&gt;x&lt;/script&gt; &lt;address of web1&gt;" in row
    assert "&lt;b&gt;os&lt;/b&gt; &lt;address of web1&gt;" in row


# --- the apt section and badge (decision 0080 r6, ruling R28) --------------------------------


def _outcome(env, host="web1", mode=None, counts=(2, 3), unfixed=None, **extra):
    payload = {"host": host, "at": "x", "pending": []}
    if mode is not False:
        payload["mode"] = {"watch": True, "why": "unattended-upgrades is on",
                           "last_run": None, "next_run": "2026-11-29T06:30:00+00:00"} | (mode or {})  # fmt: skip
    if counts is not None:
        payload["counts"] = {"security": counts[0], "regular": counts[1]}
    if unfixed is not None:
        payload["unfixed"] = unfixed
    env.append("apt_outcome", host, payload | extra)


def _apt_text(body: str) -> str:
    return body.split("<h2>apt</h2>", 1)[1].split("<h2>", 1)[0]


def test_apt_section_without_outcome(tmp_path):
    env = make(tmp_path)
    _, body = render(env, page_hosts.render_one, {"id": "web1"})
    assert "apt not checked yet" in _apt_text(body)
    _, lst = render(env, page_hosts.render_list)
    assert "u-u" not in lst and "apt auto" not in lst and "apt off" not in lst


def test_apt_mode_on_with_next_run_and_counts(tmp_path):
    env = make(tmp_path)
    _outcome(env, unfixed={"a": 2, "b": 1})
    _, body = render(env, page_hosts.render_one, {"id": "web1"})
    t = _apt_text(body)
    assert "unattended-upgrades: on (next run 2026-11-29T06:30:00+00:00)" in t
    assert "security 2 · regular 3 · unfixed advisories 3" in t
    assert "last checked" not in t
    _, lst = render(env, page_hosts.render_list)
    assert "u-u" in _overview(lst)[1]["web1"]["badges"]
    assert "u-u" not in _overview(lst)[1]["web2"]["badges"]


def test_apt_mode_on_without_next_run_and_missing_unfixed(tmp_path):
    env = make(tmp_path)
    _outcome(env, mode={"next_run": None}, counts=(0, 0))
    t = _apt_text(render(env, page_hosts.render_one, {"id": "web1"})[1])
    assert "unattended-upgrades: on</p>" in t and "next run" not in t
    assert "security 0 · regular 0 · unfixed advisories 0" in t


def test_apt_mode_off_and_config_off(tmp_path):
    env = make(tmp_path)
    _outcome(env, mode={"watch": False, "why": "unattended-upgrades is off"})
    _outcome(env, "web2", mode={"watch": True, "why": "apt installs off in config"})
    t1 = _apt_text(render(env, page_hosts.render_one, {"id": "web1"})[1])
    t2 = _apt_text(render(env, page_hosts.render_one, {"id": "web2"})[1])
    assert "unattended-upgrades: off; autohotfix installs apt updates" in t1
    assert "<p>apt installs off in config</p>" in t2 and "unattended-upgrades" not in t2
    rows = _overview(render(env, page_hosts.render_list)[1])[1]
    assert "apt auto" in rows["web1"]["badges"] and "apt off" in rows["web2"]["badges"]


def test_apt_stale_outcome_adds_last_checked(tmp_path):
    env = make(tmp_path)
    _outcome(env)  # the ledger stamps the real time; judge it from a later page clock
    s = env.store()
    try:
        v = page_apt.view(s, "web1")
    finally:
        s.close()
    assert "last checked" not in page_apt.section(v, v.at + timedelta(days=7))
    t = page_apt.section(v, v.at + timedelta(days=7, minutes=1))
    assert f"(last checked {v.at.date().isoformat()})" in t


def test_apt_hostile_why_escaped_and_csp_clean(tmp_path):
    """Ruling R2: a mode why with markup is escaped; no inline style or script on the page."""
    env = make(tmp_path)
    _outcome(env, mode={"why": "<script>alert(1)</script>"})
    _, body = render(env, page_hosts.render_one, {"id": "web1"})
    assert "<script" not in body.lower() and "&lt;script&gt;" in _apt_text(body)
    assert "style=" not in _apt_text(body) and "onclick" not in body.lower()


def test_apt_outcome_of_the_wrong_shape_cannot_tell(tmp_path):
    env = make(tmp_path)
    _outcome(env, counts=None, mode=False, unfixed={"a": "many"})
    c = app_client(env, tmp_path)
    r = c.call("GET", "/hosts/web1")
    assert r["status"] == 503 and "cannot tell" in r["body"]


def test_apt_statuses_stay_out_of_red_and_amber():
    assert "apt_watch" not in workers._RED_ROWS | workers._AMBER_ROWS
    assert "apt_busy" not in workers._RED_ROWS | workers._AMBER_ROWS
    assert workers.column_of("apt_watch") == "watch" and workers.column_of("apt_busy") == "other"


def test_overview_one_unreadable_apt_outcome_marks_only_that_host(tmp_path):
    env = make(tmp_path)
    _outcome(env, "web1", counts=None, mode=False, unfixed={"a": "many"})
    _outcome(env, "web2")
    env2 = app_client(env, tmp_path)
    r = env2.call("GET", "/hosts")
    assert r["status"] == 200
    rows = _overview(r["body"])[1]
    assert "?" in rows["web1"]["badges"] and "u-u" not in rows["web1"]["badges"]
    assert "u-u" in rows["web2"]["badges"] and "?" not in rows["web2"]["badges"]
    assert 'title="apt state unreadable"' in _row_html(r["body"], "web1")
    assert env2.call("GET", "/hosts/web1")["status"] == 503


def test_apt_stale_outcome_shows_no_next_run(tmp_path):
    env = make(tmp_path)
    _outcome(env)
    s = env.store()
    try:
        v = page_apt.view(s, "web1")
    finally:
        s.close()
    t = page_apt.section(v, v.at + timedelta(days=8))
    assert "<p>unattended-upgrades: on</p>" in t and "next run" not in t
    assert "(last checked" in t


def test_overview_held_upstream_column_and_amber_dot(tmp_path):
    """Task 5 ruling 3 (0081 r3): the overview counts held_upstream rows under "Held upstream"
    (never in needs_you); the dot is amber only for one carrying a known vulnerability, here a
    FIXABLE one a pin keeps out (final review I1: the same test as the Held upstream mark)."""
    env = make(tmp_path)
    _sample(env, "web1")
    _sample(env, "web2")
    _summary(env, [
        _row("web1", "pinned", "held_upstream", "blocked by x 1 requires pinned<2")
        | {"unfixed": [], "vulns": []},
        _row("web2", "vuln", "held_upstream", "blocked by x 1 requires vuln<2; 2.0 fixes CVE-2099-1")
        | {"unfixed": [], "vulns": ["CVE-2099-1"]},
    ])  # fmt: skip
    _, body = render(env, page_hosts.render_list)
    head, rows = _overview(body)
    assert "Held upstream" in head
    assert rows["web1"]["Held upstream"] == "1" and rows["web1"]["needs_you"] == "–"
    assert "dot-green" in _row_html(body, "web1")
    assert "dot-amber" in _row_html(body, "web2")
    assert "held_upstream with a known vulnerability" in _row_html(body, "web2")
