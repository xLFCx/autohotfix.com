# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The About page (decision 0068 r5, r7) and the footer source link on every page."""

from __future__ import annotations

from types import SimpleNamespace

from autohotfix import SOURCE_URL, __version__
from autohotfix.board import page_about
from autohotfix.registry.npm import NPM_BASE
from autohotfix.registry.pypi import PYPI_BASE
from autohotfix.views import pages
from tests.board._pages_env import app_client, make, render
from tests.engine.test_run import APP, _doc, _host
from tests.test_cli_explain import _row, _summary


def _env(tmp_path, glob):
    doc = _doc([_host("web1", "192.0.2.10", [APP])])
    doc["global"] |= glob
    return make(tmp_path, doc)


def test_about_version_and_source_link(tmp_path):
    """decision 0068 r5: version, the source link and both registries."""
    status, body = render(make(tmp_path), page_about.render)
    assert status == 200 and __version__ in body
    assert f'<a href="{SOURCE_URL}">{SOURCE_URL}</a>' in body
    assert PYPI_BASE in body and NPM_BASE in body


def test_about_lists_channel_host_only(tmp_path):
    """decision 0068 r5, r7: an ntfy channel with a topic, a path and auth shows its host
    name only; not the topic, the path, a secret or a host address."""
    ch = {"name": "n1", "kind": "ntfy", "url": "https://push.example.test/secret-path",
          "topic": "secret-topic", "auth": True}  # fmt: skip
    env = _env(tmp_path, {"notify": [ch]})
    _, body = render(env, page_about.render)
    assert "push.example.test" in body
    for s in ("secret-topic", "secret-path", "192.0.2", "auth"):
        assert s not in body


def test_about_origin_drops_userinfo_query_and_path():
    """decision 0068 r5, r7: a channel URL with userinfo and a query shows the host only."""
    ch = SimpleNamespace(name="n1", url="https://user:pw@push.example.test/secret-topic?auth=tok")
    cfg = SimpleNamespace(global_=SimpleNamespace(
        cve=SimpleNamespace(enabled=False, osv_url=""), notify=[ch]))  # fmt: skip
    got = pages.about(cfg)["destinations"]
    assert got[-1] == "push.example.test"
    assert all(s not in " ".join(got) for s in ("user", "pw", "secret-topic", "tok"))


def test_about_osv_only_when_enabled(tmp_path):
    """decision 0068 r5: global.cve.osv_url appears only while CVE is enabled."""
    url = "https://osv.example.test"
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    _, body = render(_env(tmp_path / "a", {"cve": {"enabled": True, "osv_url": url}}),
                     page_about.render)  # fmt: skip
    assert "osv.example.test" in body
    _, body = render(_env(tmp_path / "b", {"cve": {"enabled": False, "osv_url": url}}),
                     page_about.render)  # fmt: skip
    assert "osv.example.test" not in body


def test_footer_source_link_on_every_page(tmp_path):
    """decision 0068 r5: the footer carries the source link on Home, Hosts, a host, Runs, a run,
    About, the login page, a 404 and a cannot-tell page."""
    env = make(tmp_path)
    _summary(env, [_row("web1", "examplelib", "wait", "w")])
    c = app_client(env, tmp_path)
    foot = f'<footer><a href="{SOURCE_URL}">Source</a></footer>'
    s = env.store()
    n = next(r.id for r in s.ledger() if r.kind == "run_summary")
    s.close()
    for path in ("/", "/hosts", "/hosts/web1", "/runs", f"/runs/{n}", "/about", "/nope",
                 "/runs/99999"):  # fmt: skip
        r = c.call("GET", path)
        assert foot in r["body"], path
    assert foot in c.call("GET", "/login", cookies={})["body"]
    env.state.write_bytes(b"not a database")
    r = c.call("GET", "/about")
    assert r["status"] == 503 and foot in r["body"]
