# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""No host address and no appliance path on any page (decision 0068 r7), also where the engine
itself recorded one: an ssh error quotes the address, a missing key names the keys directory.
The summary is written by the real engine (the fakes of tests/engine/test_run.py)."""

from __future__ import annotations

from types import SimpleNamespace

from autohotfix.board import _redact
from autohotfix.board import html as board_html
from autohotfix.target.runner import TargetUnreachable
from tests.board._pages_env import APP, Env, app_client
from tests.engine.test_run import FakeLane, _doc, _host

A1, A2, A3, A4 = "192.0.2.10", "192.0.2.1", "192.0.2.12", "192.0.2.13"
SSH = f"ssh: connect to host {A1} port 22: Connection refused"


class UnreachableLane(FakeLane):
    def direct_installed(self, runner, tree):
        if runner.host == "web1":
            raise TargetUnreachable("web1", SSH)
        return super().direct_installed(runner, tree)


def _engine_env(tmp_path):
    doc = _doc([_host("web1", A1, [APP]), _host("web2", A2, [APP]), _host("web3", A3, [APP]),
                _host("web4", A4, [APP])])  # fmt: skip
    d = tmp_path / "e"
    d.mkdir()
    env = Env(d, doc)
    env.lane = UnreachableLane({("web2", APP): {"examplepkg": "1.0.0"}})
    (env.keys / "host-web3.key").unlink()  # no key for web3
    (env.keys / "host-web4.key").chmod(0o644)  # a key file with the wrong mode
    return env


def _pages(env):
    rep = env.run()
    assert rep.outcome == "did_not_run"
    return rep


def test_engine_summary_names_address_and_dirs_but_no_page_does(tmp_path):
    """plan 12 I1: the recorded whys really carry the address and the paths; none reaches a page."""
    env = _engine_env(tmp_path)
    rep = _pages(env)
    whys = " | ".join(r.why for r in rep.rows)
    assert A1 in whys and str(env.keys) in whys, whys  # the premise: the engine wrote them
    c = app_client(env, tmp_path)
    forbidden = [A1, A2, A3, A4, str(tmp_path), str(env.keys), str(env.state), str(env.cfg)]
    run_id = max(r.id for r in env.rows("run_summary"))
    seen = 0
    for path in ("/", "/hosts", "/hosts/web1", "/hosts/web3", "/hosts/web4", "/runs",
                 f"/runs/{run_id}", "/about"):  # fmt: skip
        r = c.call("GET", path)
        assert r["status"] == 200, path
        for bad in forbidden:
            assert bad not in r["body"], (path, bad)
        seen += 1
    assert seen == 8
    page = c.call("GET", "/hosts/web1")["body"]
    assert "&lt;address of web1&gt;" in page and "Connection refused" in page
    assert "&lt;keys-dir&gt;" in c.call("GET", "/hosts/web3")["body"]
    assert "&lt;keys-dir&gt;/host-web4.key" in c.call("GET", "/hosts/web4")["body"]


def _cfg(*pairs, hyp=()):
    hosts = tuple(SimpleNamespace(id=i, addr=a) for i, a in pairs)
    return SimpleNamespace(hosts=hosts, hypervisors=tuple(hyp))


def _ctx(tmp_path):
    return SimpleNamespace(
        config_dir=tmp_path / "etc" / "ahf", secrets_dir=tmp_path / "etc" / "ahf" / "secrets",
        state=tmp_path / "var" / "state.db",
    )  # fmt: skip


def test_longer_address_first_and_boundaries(tmp_path):
    """192.0.2.1 never half-replaces inside 192.0.2.10 or 192.0.2.100; a sentence dot is a boundary."""
    f = _redact.build(_cfg(("web1", "192.0.2.10"), ("web2", "192.0.2.1")), _ctx(tmp_path))
    assert f("a 192.0.2.10 b") == "a <address of web1> b"
    assert f("a 192.0.2.1. b 192.0.2.1:22") == "a <address of web2>. b <address of web2>:22"
    assert (
        f("192.0.2.100 and 192.0.2.1.5 and x192.0.2.1")
        == "192.0.2.100 and 192.0.2.1.5 and x192.0.2.1"
    )
    assert f("192.0.2.10,192.0.2.1") == "<address of web1>,<address of web2>"


def test_hypervisor_address_and_url_and_paths(tmp_path):
    hyp = SimpleNamespace(id="pve1", addr="198.51.100.7", url="https://198.51.100.8:8006/api2")
    cfg = _cfg(("web1", "192.0.2.10"), hyp=[hyp])
    ctx = _ctx(tmp_path)
    f = _redact.build(cfg, ctx)
    assert f("198.51.100.7 https://198.51.100.8:8006/api2 198.51.100.8") == (
        "<address of pve1> <address of pve1> <address of pve1>"
    )
    p = str(ctx.config_dir)
    assert f(f"{p}/hosts.json and {ctx.secrets_dir}/x and {ctx.state} in {ctx.state.parent}") == (
        "<config-dir>/hosts.json and <secrets-dir>/x and <state> in <state-dir>"
    )
    assert f(f"{p}x/keep") == f"{p}x/keep"  # not a prefix match inside a longer name


def test_esc_redacts_only_inside_a_request(tmp_path):
    """The redactor rides html.esc, so every page value passes it; outside a request nothing is set."""
    f = _redact.build(_cfg(("web1", "192.0.2.10")), _ctx(tmp_path))
    assert board_html.esc("192.0.2.10") == "192.0.2.10"
    with board_html.redacting(f):
        assert board_html.esc("x 192.0.2.10 <b>") == "x &lt;address of web1&gt; &lt;b&gt;"
        assert "192.0.2.10" not in board_html.table(["h"], [["192.0.2.10"]])
        assert "192.0.2.10" not in board_html.page("192.0.2.10", "", None)
    assert board_html.esc("192.0.2.10") == "192.0.2.10"


def test_cannot_tell_and_500_pages_redact_paths(tmp_path, monkeypatch):
    """A cannot-tell or error page is rendered under the paths-only redactor of the request."""
    from autohotfix.board import app as board_app

    env = _engine_env(tmp_path)
    c = app_client(env, tmp_path)

    def route(ctx, store, cfg, p):
        raise board_app.CannotTell(f"unreadable {ctx.state} and {ctx.config_dir}")

    monkeypatch.setitem(board_app.ROUTES, "/", route)
    r = c.call("GET", "/")
    assert r["status"] == 503 and str(env.state) not in r["body"]
    assert "&lt;state&gt;" in r["body"] and "&lt;config-dir&gt;" in r["body"]
