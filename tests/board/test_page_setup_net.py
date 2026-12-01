# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The "Choose a safety net" table and form on /setup (decision 0075 r3)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from autohotfix.board import page_setup
from autohotfix.state import inventory as docs
from tests.board._pages_env import APP, NOW, make, render
from tests.engine.test_run import LAB_CONN, _doc, _host
from tests.views._setup_data import discovered

FIX = Path(__file__).parent / "fixtures"
GUEST = {"kind": "proxmox", "cluster": "lab", "vmid": 101, "node": "pve1", "guest_type": "qemu"}
BLOCK = {**GUEST, "vmid": 102, "pre_risky": "backup", "backup_storage": "local"}
GB = 10**9
TGT = [
    {"storage": "nfs-bk", "free": 500 * GB, "need": 2 * GB, "usable": True, "why": ""},
    {"storage": "pbs-off", "free": 0, "need": 2 * GB, "usable": False,
     "why": "backup storage pbs-off is not active or does not hold backups"},
    {"storage": "tiny", "free": GB, "need": 3 * GB, "usable": True, "why": ""},
    {"storage": "none", "free": 9 * GB, "need": 2 * GB, "usable": False,
     "why": "a storage named none cannot be chosen here: use proposals add"},
]  # fmt: skip
CHOICE = {"guest": GUEST, "name": "guest101", "why": "disk scsi0 cannot be snapshotted",
          "targets": TGT}  # fmt: skip


def _env(tmp_path, *, web2_block=True, choice=CHOICE, extra=()):
    web2 = _host("web2", "192.0.2.11", [APP])
    if web2_block:
        web2["hypervisor"] = BLOCK
    hosts = [_host("web1", "192.0.2.10", [APP]), web2, *extra]
    doc = _doc(hosts)
    doc["hypervisors"] = [LAB_CONN]
    env = make(tmp_path, doc)
    if choice is not None:
        _inv(env, "web1", choice)
    return env


def _inv(env, host, choice=None, doc=None):
    s = env.store()
    try:
        d = doc or {"sections": {"hypervisor": {"ok": True, "data": {}, "choice": choice}}}
        docs.add(s, host, d)
    finally:
        s.close()


def _page(env, query=""):
    status, body = render(env, page_setup.render, {"query": query})
    assert status == 200
    return body


def _norm(body: str) -> str:
    return re.sub(r"\d{4}-\d\d-\d\dT[\d:.]+\+00:00", "TS", body)


def _rows(env):
    from autohotfix.config import load_live
    from autohotfix.state.store import Store
    from autohotfix.views.setup import setup

    s = Store(env.state)
    try:
        return setup(load_live(env.cfg)[1], s, NOW, s.open_proposals())["safety_choices"]
    finally:
        s.close()


def test_lists_only_eligible_hosts(tmp_path):
    env = _env(tmp_path)
    _inv(env, "web2", CHOICE)  # web2 has a block
    rows = _rows(env)
    assert [r["host"] for r in rows] == ["web1"]
    r = rows[0]
    assert r["name"] == "guest101" and r["guest"] == GUEST and r["why"] == CHOICE["why"]
    assert r["targets"] == TGT and r["at"]
    body = _page(env)
    assert "<h3>Choose a safety net</h3>" in body and "guest101" in body


def test_host_with_block_since_inventory_not_listed(tmp_path):
    env = _env(tmp_path, web2_block=True)
    _inv(env, "web2", CHOICE)
    assert [r["host"] for r in _rows(env)] == ["web1"]
    (tmp_path / "b").mkdir()
    env2 = _env(tmp_path / "b", web2_block=True, choice=None)
    _inv(env2, "web2", CHOICE)
    assert _rows(env2) == []


def test_open_hypervisor_proposal_not_listed(tmp_path):
    env = _env(tmp_path)
    s = env.store()
    s.add_proposal("person", "web1", "hosts[web1].hypervisor", {**GUEST, "pre_risky": "none"},
                   {"base_version": 1})  # fmt: skip
    s.close()
    assert _rows(env) == []
    assert "Choose a safety net" not in _page(env)


def test_latest_inventory_wins(tmp_path):
    env = _env(tmp_path)
    _inv(env, "web1", {**CHOICE, "name": "newer"})
    assert [r["name"] for r in _rows(env)] == ["newer"]
    _inv(env, "web1", doc={"sections": {"hypervisor": {"ok": True, "data": {}}}})
    assert _rows(env) == []  # the newest document holds no choice


def test_unusable_disabled_low_space_selectable_nothing_checked(tmp_path):
    body = _page(_env(tmp_path))
    radios = re.findall(r'<input type="radio"[^>]*>', body)
    assert len(radios) == 5 and "checked" not in "".join(radios)
    by = {m.group(1): r for r in radios if (m := re.search(r'value="([^"]*)"', r))}
    assert "disabled" not in by["nfs-bk"] and "disabled" not in by["tiny"]
    assert "disabled" not in by["none"] and "pbs-off" not in by  # unusable: no value at all
    none_radios = [r for r in radios if 'value="none"' in r]
    assert len(none_radios) == 1 and "disabled" not in none_radios[0]  # the real "none" pick
    disabled = [r for r in radios if "disabled" in r]
    assert len(disabled) == 2 and all('value="none"' not in r for r in disabled)
    assert "nfs-bk — 500.0 GiB free" not in body  # sizes are decimal bytes, shown as GiB
    assert re.search(r"nfs-bk — \d+\.\d GiB free, \d+\.\d GiB needed", body)
    assert "not active or does not hold backups" in body
    assert "a storage named none cannot be chosen here" in body
    low = body[body.index("tiny") :]
    assert "(not enough free space now)" in low.split("</label>")[0]
    assert "(not enough free space now)" not in body.split("tiny")[0]
    assert "none (no safety net)" in body


def test_malformed_choice_skips_the_host(tmp_path):
    for n, bad in enumerate(
        (
            {**CHOICE, "targets": "x"},
            {**CHOICE, "targets": [{"storage": "a"}]},
            {**CHOICE, "targets": [{**TGT[0], "free": "lots"}]},
            {**CHOICE, "targets": [{**TGT[0], "usable": "yes"}]},
            {**CHOICE, "guest": {"kind": "proxmox"}},
            {**CHOICE, "name": 7},
            {**CHOICE, "why": None},
            "nope",
        )
    ):
        (tmp_path / str(n)).mkdir()
        env = _env(tmp_path / str(n), choice=bad)
        assert _rows(env) == []
        assert "Choose a safety net" not in _page(env)


def test_masked_rows_hide_known_address(tmp_path):
    choice = {**CHOICE, "name": "vm-192.0.2.10", "targets": [
        {**TGT[0], "storage": "nfs-192.0.2.10"}]}  # fmt: skip
    env = _env(tmp_path, choice=choice)
    plain = _page(env)
    assert "nfs-192.0.2.10" in plain and "<form" in plain
    body = _page(env, "mask=1")
    assert "Choose a safety net" in body and "<p>unmask to choose</p>" in body
    assert "192.0.2" not in body and "198.51.100" not in body
    assert "/act/safety_net" not in body
    sec = body[body.index("Choose a safety net") :]
    assert "<form" not in sec.split("<h2>")[0]


def test_no_rows_no_heading(tmp_path):
    """No rows: /setup is byte-identical to renderings captured at a94dff3 (fixtures
    setup_pre_p22_*.html), with a block host and an inventory document holding no choice."""
    env = _env(tmp_path, choice=None)
    _inv(env, "web1", doc={"sections": {"hypervisor": {"ok": True, "data": {}}}})
    s = env.store()
    discovered(s, "192.0.2.10", mac="aa:bb:cc:dd:ee:ff")
    s.close()
    for name, q in (("plain", ""), ("masked", "mask=1")):
        body = _page(env, q)
        assert "Choose a safety net" not in body and "unmask to choose" not in body
        assert _norm(body) == _norm((FIX / f"setup_pre_p22_{name}.html").read_text())


def test_form_posts_safety_net_to_setup(tmp_path):
    body = _page(_env(tmp_path))
    m = re.search(r'<form class="act" method="post" action="/act/safety_net">(.*?)</form>',
                  body, re.DOTALL)  # fmt: skip
    assert m
    f = m.group(1)
    assert '<input type="hidden" name="back" value="/setup">' in f
    assert '<input type="hidden" name="host" value="web1">' in f
    assert 'name="csrf" value="tok"' in f
    assert f.count('name="choice"') == 5
    assert 'name="by"' in f and 'name="reason"' in f and ">Propose</button>" in f
    from autohotfix.board import page_setup_net

    assert page_setup_net.table({"safety_choices": []}, None, csrf="x") == ""  # type: ignore[arg-type]


@pytest.mark.parametrize("hv", [True, False])
def test_setup_callers_keep_working_without_proposals(tmp_path, hv):
    from autohotfix.config import load_live
    from autohotfix.state.store import Store
    from autohotfix.views.setup import setup

    env = _env(tmp_path)
    s = Store(env.state)
    try:
        cfg = load_live(env.cfg)[1]
        assert setup(cfg, s, NOW)["safety_choices"][0]["host"] == "web1"
        assert setup(None, s, NOW)["safety_choices"] == []
    finally:
        s.close()
