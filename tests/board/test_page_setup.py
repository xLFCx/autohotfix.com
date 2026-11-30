# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Setup page (decision 0072): sections, addresses shown on this page only, the mask."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

import autohotfix
from autohotfix.board import html, page_setup
from tests.board._pages_env import app_client, make, render
from tests.views._setup_data import CONN, HV, discovered, run_row

IPV4 = re.compile(r"\d{1,3}(\.\d{1,3}){3}")  # unbounded: sees h-192.0.2.1 and 192.0.2.1x
MAC = re.compile(r"[0-9a-f]{2}([:-][0-9a-f]{2}){5}", re.IGNORECASE)


def _get(client, target):
    path, _, query = target.partition("?")
    return client.call("GET", path, headers={"QUERY_STRING": query})


def _seed(env, fn):
    s = env.store()
    try:
        fn(s)
    finally:
        s.close()


def _full(s):
    discovered(s, "192.0.2.10", mac="aa:bb:cc:dd:ee:ff")
    discovered(s, "192.0.2.77")
    run_row(s, cidrs=["198.51.100.0/24"])
    s.ledger_append(
        "host_import_failed",
        None,
        {"addr": "198.51.100.7", "step": "login", "why": "ssh: connect to 198.51.100.7 failed"},
    )


def test_sections_and_nav(tmp_path):
    env = make(tmp_path)
    c = app_client(env, tmp_path)
    r = _get(c, "/setup")
    assert r["status"] == 200
    for h in ("Discover", "Import", "Hypervisors", "Next steps"):
        assert f"<h2>{h}</h2>" in r["body"]
    assert 'href="/setup"' in r["body"]
    assert '<a href="/setup?mask=1">Mask addresses</a>' in r["body"]
    assert '<a href="/setup">Show addresses</a>' in _get(c, "/setup?mask=1")["body"]


def test_fresh_install(tmp_path):
    status, body = render(make(tmp_path), page_setup.render)
    assert status == 200
    assert "<p>no scan has run yet</p>" in body
    assert "<code>autohotfix discover --state &lt;state&gt; --cidr &lt;cidr&gt;</code>" in body
    assert "<code>autohotfix import --state &lt;state&gt; --config-dir &lt;config-dir&gt;" in body
    assert "--host-key &lt;addr&gt;=SHA256:" in body
    assert "ready" not in body or "inventory" in body  # web1/web2 have steps


def test_setup_shows_configured_addr(tmp_path):
    env = make(tmp_path)
    _seed(env, lambda s: discovered(s, "192.0.2.10"))
    status, body = render(env, page_setup.render)
    assert status == 200
    assert "192.0.2.10" in body and "imported as web1" in body
    assert '<a href="/hosts/web1">' in body


def test_other_pages_still_redact(tmp_path):
    from autohotfix.state import observe
    from tests.board._pages_env import NOW

    env = make(tmp_path)

    def seed(s):
        discovered(s, "192.0.2.10")
        observe.record_error(s, "web1", NOW, "ssh to 192.0.2.10 failed")

    _seed(env, seed)
    c = app_client(env, tmp_path)
    assert "192.0.2.10" in _get(c, "/setup")["body"]
    obs = _get(c, "/observation")["body"]  # positive control: the address is in a stored text
    assert "&lt;address of web1&gt;" in obs and "192.0.2.10" not in obs
    for path in ("/", "/hosts"):
        r = _get(c, path)
        assert r["status"] == 200 and "192.0.2.10" not in r["body"], path
    # positive control: /hosts really lists web1 (it renders no addresses, so there is no
    # `<address of web1>` label to assert there; the label is asserted on /observation above)
    assert "web1" in _get(c, "/hosts")["body"]


def test_mask_cannot_be_switched_off_by_query_shape(tmp_path):
    env = make(tmp_path)
    _seed(env, _full)
    c = app_client(env, tmp_path)
    for q in ("mask=1&mask=1", "mask=1&x=2", "mask=0&mask=1", "&".join(["x=1"] * 30)):
        r = _get(c, "/setup?" + q)
        assert r["status"] == 200 and not IPV4.search(r["body"]), q
        assert '<a href="/setup">Show addresses</a>' in r["body"], q


def test_mask_user_with_address_never_500(tmp_path):
    env = make(tmp_path)
    _seed(
        env,
        lambda s: s.ledger_append(
            "host_imported",
            None,
            {
                "host": "web9",
                "addr": "192.0.2.44",
                "user": "alex-example@192.0.2.44",
                "os": "debian-12",
                "key_sha256": "SHA256:" + "a" * 43,
            },
        ),
    )
    r = _get(app_client(env, tmp_path), "/setup?mask=1")
    assert r["status"] == 200 and not IPV4.search(r["body"])
    assert "alex-example@addr-1" in r["body"]


def test_free_text_still_redacted_on_setup(tmp_path):
    env = make(tmp_path)
    _seed(env, _full)
    _, body = render(env, page_setup.render)
    assert "ssh: connect to 198.51.100.7 failed" in body  # unconfigured: not redactable
    _seed(
        env,
        lambda s: s.ledger_append(
            "host_import_failed",
            None,
            {"addr": "192.0.2.10", "step": "login", "why": "refused by 192.0.2.10 port 22"},
        ),
    )
    _, body = render(env, page_setup.render)
    assert "refused by &lt;address of web1&gt; port 22" in body


def test_mask_hides_every_address(tmp_path):
    env = make(tmp_path)
    _seed(env, _full)
    c = app_client(env, tmp_path)
    r = _get(c, "/setup?mask=1")
    body = r["body"]
    assert r["status"] == 200
    assert "addr-1" in body and "net-" in body and "masked" in body
    assert not IPV4.search(body), IPV4.search(body)
    assert not MAC.search(body)


def test_mask_hides_proxmox_url(tmp_path):
    from tests.engine.test_run import APP, _doc, _host

    doc = _doc([_host("web1", "192.0.2.10", [APP])])
    doc["hypervisors"] = [CONN]
    env = make(tmp_path, doc)
    c = app_client(env, tmp_path)
    plain, masked = _get(c, "/setup")["body"], _get(c, "/setup?mask=1")["body"]
    assert "192.0.2.5" in plain and "lab" in plain
    assert not IPV4.search(masked) and "192.0.2.5" not in masked and "lab" in masked


def test_mask_numbering_stable(tmp_path):
    env = make(tmp_path)
    _seed(env, _full)
    c = app_client(env, tmp_path)
    a, b = _get(c, "/setup?mask=1")["body"], _get(c, "/setup?mask=1")["body"]
    assert a == b
    # 192.0.2.10 < 192.0.2.77 < 198.51.100.0 (the net) < 198.51.100.7
    assert "net-3/24" in a and "addr-1" in a and "addr-2" in a and "addr-4" in a
    assert "addr-3" not in a  # the net's own address is only ever shown as net-3


def test_banner_escaped(tmp_path):
    env = make(tmp_path)
    _seed(env, lambda s: discovered(s, "192.0.2.50", os_guess="<script>x\x1b[2J"))
    _, body = render(env, page_setup.render)
    assert "<script>" not in body and "\x1b" not in body
    assert "&lt;script&gt;x\\u001b[2J" in body


def test_bad_ledger_row_is_503(tmp_path):
    env = make(tmp_path)
    _seed(
        env,
        lambda s: s.ledger_append(
            "discover_run", None, {"outcome": "ok", "addresses": "x", "cidrs": []}
        ),
    )
    r = _get(app_client(env, tmp_path), "/setup")
    assert r["status"] == 503 and "cannot tell: " in r["body"]


def test_db_unchanged(tmp_path):
    env = make(tmp_path)
    _seed(env, _full)
    c = app_client(env, tmp_path)
    before = (env.state.stat().st_size, env.state.stat().st_mtime_ns)
    _get(c, "/setup")
    _get(c, "/setup?mask=1")
    assert (env.state.stat().st_size, env.state.stat().st_mtime_ns) == before


def test_shown_has_no_str():
    with pytest.raises(TypeError):
        f"{html.Shown('x')}"


def test_shown_only_in_page_setup():
    root = Path(autohotfix.__file__).parent
    hits = {p.relative_to(root).as_posix() for p in root.rglob("*.py") if "Shown(" in p.read_text()}
    assert hits == {"board/page_setup.py"}  # html.py defines it, as `class Shown:`


def test_mask_address_shaped_ids(tmp_path):
    from tests.engine.test_run import APP, _doc, _host

    host = _host("192.0.2.10", "192.0.2.10", [APP]) | {"hypervisor": HV | {"cluster": "192.0.2.5"}}
    doc = _doc([host])
    doc["hypervisors"] = [CONN | {"id": "192.0.2.5"}]
    env = make(tmp_path, doc)
    _seed(env, lambda s: (discovered(s, "192.0.2.10"), _imported(s)))
    c = app_client(env, tmp_path)
    plain = _get(c, "/setup")["body"]
    assert 'href="/hosts/192.0.2.10"' in plain  # positive control
    r = _get(c, "/setup?mask=1")
    assert r["status"] == 200 and not IPV4.search(r["body"]), IPV4.search(r["body"])
    assert "imported as addr-" in r["body"] and 'href="/hosts"' in r["body"]


def _imported(s):
    s.ledger_append(
        "host_imported",
        None,
        {"host": "192.0.2.10", "addr": "192.0.2.10", "user": "u", "os": "d", "key_sha256": "k"},
    )


def test_bad_cidr_is_503_both_modes(tmp_path):
    env = make(tmp_path)
    _seed(env, lambda s: run_row(s, cidrs=["not-a-cidr"]))
    c = app_client(env, tmp_path)
    for target in ("/setup", "/setup?mask=1"):
        assert _get(c, target)["status"] == 503, target


def test_deeply_nested_host_keys_is_503(tmp_path):
    env = make(tmp_path)

    def seed(s):
        with s.transaction() as c:
            c.execute(
                "INSERT INTO discovered VALUES (?,?,?,?,?,?,?,?,?)",
                ("192.0.2.9", "2026-11-29T10:00:00+00:00", 1, "x", "d", 1,
                 "[" * 100000 + "]" * 100000, None, ""),
            )  # fmt: skip

    _seed(env, seed)
    assert _get(app_client(env, tmp_path), "/setup")["status"] == 503


def test_unknown_address_count_shows_dash(tmp_path):
    env = make(tmp_path)
    _seed(
        env,
        lambda s: s.ledger_append(
            "discover_run",
            None,
            {"cidrs": ["198.51.100.0/24"], "outcome": "did_not_run", "reason": "too large"},
        ),
    )
    _, body = render(env, page_setup.render)
    assert "<td>0</td>" not in body and "<td>-</td><td>-</td>" in body


def _embedded_env(tmp_path):
    from tests.engine.test_run import APP, _doc, _host

    hv = HV | {"cluster": "pve-192.0.2.5", "backup_storage": "192.0.2.7"}
    web = _host("web7", "192.0.2.20", [APP]) | {"hypervisor": hv}
    odd = _host("h-192.0.2.10", "192.0.2.10", [APP]) | {"hypervisor": hv}
    doc = _doc([odd, web])
    doc["hypervisors"] = [CONN | {"id": "pve-192.0.2.5"}]
    env = make(tmp_path, doc)

    def seed(s):
        discovered(s, "192.0.2.10")
        discovered(s, "192.0.2.77")
        s.ledger_append(
            "host_imported",
            None,
            {
                "host": "h-192.0.2.10",
                "addr": "192.0.2.10",
                "user": "u",
                "os": "d",
                "key_sha256": "k",
            },
        )

    _seed(env, seed)
    return app_client(env, tmp_path)


def test_mask_ids_that_embed_an_address(tmp_path):
    c = _embedded_env(tmp_path)
    r = _get(c, "/setup?mask=1")
    body = r["body"]
    assert r["status"] == 200 and not IPV4.search(body), IPV4.search(body)
    assert "h-addr-" in body and "pve-addr-" in body
    assert 'href="/hosts/h-' not in body and 'href="/hosts/web7"' in body


def test_unmasked_ids_that_embed_an_address_show_raw(tmp_path):
    body = _get(_embedded_env(tmp_path), "/setup")["body"]
    assert 'href="/hosts/h-192.0.2.10"' in body and "pve-192.0.2.5" in body
    assert "192.0.2.7" in body


def test_mask_free_text_embedded_addresses_and_dash_macs(tmp_path):
    env = make(tmp_path)

    def seed(s):
        run_row(s, reason="too big 192.0.2.55x")
        s.ledger_append(
            "host_import_failed",
            None,
            {
                "addr": "192.0.2.5",
                "step": "login",
                "why": "connect to h_192.0.2.88 failed; also 192.0.2.89x and "
                "aa-bb-cc-dd-ee-ff and z_aa:bb:cc:dd:ee:01",
            },
        )
        s.ledger_append(
            "host_imported",
            None,
            {"host": "web9", "addr": "192.0.2.6", "user": "u", "os": "Debian 192.0.2.66x",
             "key_sha256": "k"},
        )  # fmt: skip

    _seed(env, seed)
    c = app_client(env, tmp_path)
    assert "192.0.2.88" in _get(c, "/setup")["body"]  # positive control
    r = _get(c, "/setup?mask=1")
    assert r["status"] == 200
    assert not IPV4.search(r["body"]), IPV4.search(r["body"])
    assert not MAC.search(r["body"]), MAC.search(r["body"])


def _named_env(tmp_path):
    from tests.engine.test_run import APP, _doc, _host

    doc = _doc([_host("h-192.0.2.10", "192.0.2.10", [APP]), _host("web2", "192.0.2.11", [APP])])
    doc["hypervisors"] = [CONN | {"id": "pve-192.0.2.5"}]
    return make(tmp_path, doc)


def test_names_section_lists_address_named_ids(tmp_path):
    c = app_client(_named_env(tmp_path), tmp_path)
    plain = _get(c, "/setup")["body"]
    assert "<h2>Names</h2>" in plain and "contains an address" in plain
    assert "h-192.0.2.10: this name contains an address" in plain
    r = _get(c, "/setup?mask=1")
    body = r["body"]
    assert r["status"] == 200 and not IPV4.search(body), IPV4.search(body)
    assert "<h2>Names</h2>" in body and "h-addr-" in body and "pve-addr-" in body


def test_names_section_absent_when_clean(tmp_path):
    body = render(make(tmp_path), page_setup.render)[1]
    assert "Names" not in body


def test_message_banner_masked(tmp_path):
    env = make(tmp_path)
    msg = "imported 192.0.2.99 as web9"
    masked = render(env, page_setup.render, {"message": msg, "query": "mask=1"})[1]
    assert "192.0.2.99" not in masked and ("masked" in masked or "addr-" in masked)
    plain = render(env, page_setup.render, {"message": msg})[1]
    assert "imported 192.0.2.99 as web9" in plain  # unchanged; html.free alone redacts


def test_mask_hides_non_ipv4_own_addresses_in_ids(tmp_path):
    from tests.engine.test_run import APP, _doc, _host

    doc = _doc([_host("h-web9.example", "web9.example", [APP]), _host("web2", "192.0.2.11", [APP])])
    doc["hypervisors"] = [CONN | {"id": "pve-Node9.Example", "url": "https://node9.example:8006"}]
    c = app_client(make(tmp_path, doc), tmp_path)
    plain = _get(c, "/setup")["body"]
    assert "h-web9.example: this name contains an address" in plain  # positive control
    r = _get(c, "/setup?mask=1")
    low = r["body"].lower()
    assert r["status"] == 200
    assert "web9.example" not in low and "node9.example" not in low
    assert re.search(r"h-addr-\d+: this name contains an address", r["body"])
    assert re.search(r"pve-addr-\d+: this name contains an address", r["body"])


def test_mask_hides_another_hosts_hostname_inside_an_id(tmp_path):
    from tests.engine.test_run import APP, _doc, _host

    doc = _doc([_host("a1", "srv9.example", [APP]), _host("b-srv9.example", "192.0.2.11", [APP])])
    c = app_client(make(tmp_path, doc), tmp_path)
    assert "b-srv9.example" in _get(c, "/setup")["body"]  # unmasked unchanged
    r = _get(c, "/setup?mask=1")
    assert r["status"] == 200 and "srv9.example" not in r["body"].lower()
    assert re.search(r"b-addr-\d+", r["body"])


def test_mask_id_equal_to_its_own_hostname_shows_label(tmp_path):
    from tests.engine.test_run import APP, _doc, _host

    doc = _doc([_host("web9", "web9", [APP]), _host("web2", "192.0.2.11", [APP])])
    c = app_client(make(tmp_path, doc), tmp_path)
    assert "web9" in _get(c, "/setup")["body"]
    r = _get(c, "/setup?mask=1")
    assert r["status"] == 200 and "web9" not in r["body"].lower()


def test_imported_without_host_renders_dash(tmp_path):
    env = make(tmp_path)
    _seed(
        env,
        lambda s: s.ledger_append("host_imported", None, {"addr": "192.0.2.10", "user": "alex"}),
    )
    r = _get(app_client(env, tmp_path), "/setup")
    assert r["status"] == 200 and "<td>imported as -</td>" in r["body"]


def test_unknown_run_outcome_is_503(tmp_path):
    env = make(tmp_path)
    _seed(env, lambda s: s.ledger_append("discover_run", None, {"outcome": "maybe", "cidrs": []}))
    assert _get(app_client(env, tmp_path), "/setup")["status"] == 503


def test_bad_import_user_type_is_503(tmp_path):
    env = make(tmp_path)
    _seed(
        env,
        lambda s: s.ledger_append("host_imported", None, {"host": "web1", "addr": "x", "user": 5}),
    )
    assert _get(app_client(env, tmp_path), "/setup")["status"] == 503
