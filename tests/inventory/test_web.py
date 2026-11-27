# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Web server and vhost inventory (decision 0054 r1, r4, r9)."""

import json
from pathlib import Path

import pytest

from autohotfix.approve import bootstrap
from autohotfix.config.write import load_live
from autohotfix.inventory import web
from autohotfix.inventory._apache_s import parse as apache_parse
from autohotfix.inventory._nginx_t import parse as nginx_parse
from autohotfix.inventory.propose import host_values, write
from autohotfix.inventory.trees import FoundTree
from autohotfix.inventory.units import Listeners
from autohotfix.state.store import Store
from autohotfix.target.runner import FakeRunner, Result, TargetUnreachable

FIX = Path(__file__).parent / "fixtures"
APACHE = (FIX / "apache_S.txt").read_text()
NGINX = (FIX / "nginx_T.txt").read_text()
CFG = Path(__file__).parents[1] / "config" / "fixtures" / "valid_full.json"
TREES = (
    FoundTree("/srv/site", "npm", "site-owner", "package.json", True, ""),
    FoundTree("/srv/root", "pip", "root", "requirements.txt", False, "not managed: root-owned"),
)


def _ok(out="", rc=0):
    return Result(rc, out.encode(), b"", False, False)


def _present(name, there=True):
    return (
        ["command", "-v", name],
        None,
        _ok(f"/usr/sbin/{name}\n" if there else "", 0 if there else 1),
    )


_NOLS = Listeners({})


def _run(script, listeners=_NOLS, trees=TREES):
    r = FakeRunner(script)
    return web.read(r, trees, listeners), r


def test_apache_s_vhosts_with_docroot_tree():
    p = apache_parse(APACHE)
    assert p.main_root == "/srv/html"
    assert sorted(p.vhosts) == [
        ("*.wild.example.net", 443), ("shop.example.net", 80), ("shop.example.net", 443),
        ("www.example.com", 80),
    ]  # fmt: skip
    s, r = _run([
        _present("apachectl"), (["apachectl", "-S"], None, _ok(APACHE)), _present("nginx", False),
    ])  # fmt: skip
    assert s.ok
    (a,) = s.data.servers
    assert (a.server, a.configtest, a.reload) == (
        "apache",
        "apachectl configtest",
        "apachectl graceful",
    )
    byname = {v.name: v for v in a.vhosts}
    assert sorted(byname) == ["shop.example.net", "www.example.com"]
    shop = byname["shop.example.net"]
    # -S shows no per-vhost DocumentRoot: root and tree stay None, never the main one
    assert (shop.port, shop.root, shop.tree) == (443, None, None)
    assert shop.health == "https://shop.example.net/"
    assert byname["www.example.com"].health == "http://www.example.com/"
    assert "*.wild.example.net" in " ".join(s.data.skipped)
    r.assert_done()


def test_nginx_proxy_pass_links_unit_health():
    ls = Listeners({"shop.service": (8000,), "api.service": (9100, 9101)})
    s, r = _run(
        [_present("apachectl", False), _present("nginx"), (["nginx", "-T"], None, _ok(NGINX))], ls
    )
    assert s.ok
    (n,) = s.data.servers
    assert (n.server, n.configtest, n.reload) == ("nginx", "nginx -t", "systemctl reload nginx")
    by = {v.name: v for v in n.vhosts}
    assert sorted(by) == ["shop.example", "static.example.net", "www.shop.example"]
    assert by["shop.example"].health == "https://shop.example/"
    assert by["shop.example"].proxy_port == 8000
    assert by["www.shop.example"].health == "http://www.shop.example/"
    assert s.data.unit_health["shop.service"] == "https://shop.example/"
    assert s.data.unit_health["api.service"] == "http://static.example.net/"
    # root under the managed tree links it; the root-owned tree never could
    assert by["static.example.net"].root == "/srv/site/public"
    assert by["static.example.net"].tree == "/srv/site"
    r.assert_done()


def test_nginx_t_keeps_only_listed_directives():
    servers = nginx_parse(NGINX)
    assert len(servers) == 3  # the stream server is not a web vhost
    blob = repr(servers)
    for secret in ("SENTINEL", "ssl_certificate", "auth_basic", "Bearer", "return 301"):
        assert secret not in blob
    s, _ = _run(
        [_present("apachectl", False), _present("nginx"), (["nginx", "-T"], None, _ok(NGINX))]
    )
    assert s.ok
    text = repr(s.data) + s.why + repr(web.evidence(s.data))
    for secret in ("SENTINEL", "ssl_certificate", "auth_basic", "Bearer", "mime.types"):
        assert secret not in text


def test_secret_lines_never_reach_a_proposal(tmp_path):
    s, _ = _run(
        [_present("apachectl", False), _present("nginx"), (["nginx", "-T"], None, _ok(NGINX))]
    )
    store = Store(tmp_path / "s.db")
    try:
        v = host_values((), {}, web=web.proposal(s.data))
        write(store, None, "new1", v, {"web": web.evidence(s.data)})
        (p,) = store.open_proposals("new1")
        assert "SENTINEL" not in json.dumps([p.value, p.evidence])
        assert p.path == "hosts[new1].web" and p.value[0]["server"] == "nginx"
    finally:
        store.close()


def test_no_web_server_is_empty_ok_section():
    s, r = _run([_present("apachectl", False), _present("nginx", False)])
    assert s.ok and s.data.servers == () and s.data.unit_health == {}
    assert web.proposal(s.data) == []
    r.assert_done()


@pytest.mark.parametrize("which", ["apache", "nginx"])
def test_present_but_failing_probe_is_not_empty(which):
    bad = Result(1, b"", b"permission denied", False, False)
    if which == "apache":
        script = [_present("apachectl"), (["apachectl", "-S"], None, bad)]
    else:
        script = [_present("apachectl", False), _present("nginx"), (["nginx", "-T"], None, bad)]
    s, _ = _run(script)
    assert not s.ok and s.data is None and "rc 1" in s.why


def test_unreachable_and_unparseable_fail():
    s, _ = _run([(["command", "-v", "apachectl"], None, TargetUnreachable("x", ""))])
    assert not s.ok
    s, _ = _run([_present("apachectl"), (["apachectl", "-S"], None, _ok("garbage\n"))])
    assert not s.ok
    s, _ = _run(
        [_present("apachectl", False), _present("nginx"), (["nginx", "-T"], None, _ok("http {\n"))]
    )
    assert not s.ok
    s, _ = _run([(["command", "-v", "apachectl"], None, _ok("", 127))])
    assert not s.ok and "127" in s.why


def test_configtest_and_reload_are_never_run():
    _, r = _run([
        _present("apachectl"), (["apachectl", "-S"], None, _ok(APACHE)),
        _present("nginx"), (["nginx", "-T"], None, _ok(NGINX)),
    ])  # fmt: skip
    assert [c.argv for c in r.calls] == [
        ["command", "-v", "apachectl"], ["apachectl", "-S"],
        ["command", "-v", "nginx"], ["nginx", "-T"],
    ]  # fmt: skip


def test_bad_names_are_skipped_and_noted():
    text = "http { server { listen 80; server_name _ ~^a$ a_b.example 'x y' ok.example; } }"
    s, _ = _run(
        [_present("apachectl", False), _present("nginx"), (["nginx", "-T"], None, _ok(text))]
    )
    (n,) = s.data.servers
    assert [v.name for v in n.vhosts] == ["ok.example"]
    assert len(s.data.skipped) == 4 and "http://_/" not in repr(s.data)


def test_proxy_without_owner_or_unattributed_adds_no_link():
    text = (
        "http { server { listen 80; server_name a.example; proxy_pass http://127.0.0.1:7000; }"
        " server { listen 80; server_name b.example; proxy_pass http://localhost:7001; }"
        " server { listen 80; server_name c.example; proxy_pass http://backend; }"
        " server { listen 80; server_name d.example; proxy_pass http://127.0.0.1:7002; } }"
    )
    ls = Listeners({"x.service": (7001, 7002), "y.service": (7002,)}, ("port 7001 pid 9",))
    s, _ = _run(
        [_present("apachectl", False), _present("nginx"), (["nginx", "-T"], None, _ok(text))], ls
    )
    assert s.data.unit_health == {}
    notes = " ".join(s.data.notes)
    assert "a.example" in notes and "b.example" in notes and "d.example" in notes
    assert "c.example" not in notes  # an upstream name is not a local port
    by = {v.name: v for v in s.data.servers[0].vhosts}
    assert by["a.example"].proxy_port == 7000 and by["c.example"].proxy_port is None


def test_web_values_have_the_config_shape():
    ls = Listeners({"shop.service": (8000,)})
    s, _ = _run(
        [_present("apachectl", False), _present("nginx"), (["nginx", "-T"], None, _ok(NGINX))], ls
    )
    (w,) = web.proposal(s.data)
    assert set(w) == {"server", "configtest", "reload", "vhosts"}
    assert {
        "name": "static.example.net",
        "health": "http://static.example.net/",
        "tree": "/srv/site",
    } in w["vhosts"]
    assert {"name": "shop.example", "health": "https://shop.example/"} in w["vhosts"]


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "state.db")
    yield s
    s.close()


def _cfg(tmp_path, store):
    d = tmp_path / "cfg"
    d.mkdir()
    bootstrap(d, json.loads(CFG.read_text()), "op", store)
    return load_live(d)[1]


def test_web_merge_by_server_then_vhost_and_fills_only_absent_tree(store, tmp_path):
    cfg = _cfg(tmp_path, store)
    found = [{
        "server": "apache", "configtest": "X", "reload": "Y",
        "vhosts": [
            {"name": "app.example.lan", "health": "https://other.example/", "tree": "/srv/site"},
            {"name": "site.example.lan", "health": "http://x.example/", "tree": "/srv/site"},
            {"name": "new.example.lan", "health": "http://new.example.lan/"},
        ],
    }, {"server": "nginx", "configtest": "nginx -t", "reload": "systemctl reload nginx"}]  # fmt: skip
    ids = write(store, cfg, "web1", {"web": found}, {"web": {"fact": 1}})
    assert len(ids) == 1
    (p,) = store.open_proposals("web1")
    by = {w["server"]: w for w in p.value}
    ap = by["apache"]
    assert ap["configtest"] == "apachectl configtest" and ap["reload"] == "systemctl reload apache2"
    v = {x["name"]: x for x in ap["vhosts"]}
    assert v["app.example.lan"] == {
        "name": "app.example.lan", "health": "https://app.example.lan/healthz", "tree": "/srv/app",
    }  # fmt: skip
    # the operator's vhost had no tree: only that field is filled, health kept
    assert v["site.example.lan"] == {
        "name": "site.example.lan", "health": "https://site.example.lan/", "tree": "/srv/site",
    }  # fmt: skip
    assert v["new.example.lan"]["health"] == "http://new.example.lan/"
    assert "nginx" in by
    assert "configured, not found" not in p.evidence


def test_configured_vhost_missing_inside_kept_server_is_listed(store, tmp_path):
    cfg = _cfg(tmp_path, store)
    found = [{
        "server": "apache", "configtest": "a", "reload": "b",
        "vhosts": [{"name": "new.example.lan", "health": "http://new.example.lan/"}],
    }]  # fmt: skip
    write(store, cfg, "web1", {"web": found}, {"web": {"fact": 1}})
    (p,) = store.open_proposals("web1")
    gone = p.evidence["configured, not found"]
    assert gone == ["apache vhost app.example.lan", "apache vhost site.example.lan"]
    assert {x["name"] for x in p.value[0]["vhosts"]} >= {"app.example.lan", "new.example.lan"}


def test_configured_server_and_tree_not_found_are_listed(store, tmp_path):
    cfg = _cfg(tmp_path, store)
    found = (FoundTree("/srv/new", "pip", "o", "requirements.txt", True, ""),)
    v = host_values(found, {"/srv/new": ("n.service",)}, web=[
        {"server": "nginx", "configtest": "nginx -t", "reload": "systemctl reload nginx"}
    ])  # fmt: skip
    write(store, cfg, "web1", v, {k: {"fact": k} for k in v})
    props = {p.path.rsplit(".", 1)[1]: p for p in store.open_proposals("web1")}
    assert sorted(props["trees"].evidence["configured, not found"]) == ["/srv/app", "/srv/site"]
    assert props["web"].evidence["configured, not found"] == ["apache"]
