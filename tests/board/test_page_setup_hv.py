# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Proxmox connection form, the proposed rows on /setup (decision 0074 r3, r10)."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pytest

from autohotfix.board import app as board_app
from autohotfix.board import auth, page_setup, page_setup_hv
from autohotfix.hypervisor import cert
from autohotfix.state.init import init_state
from tests.board._pages_env import NOW, PW, Client, make, render
from tests.engine.test_run import APP, _doc, _host
from tests.views._setup_data import CONN, HV, discovered, run_row

FIX = Path(__file__).parent / "fixtures"
URL = "https://198.51.100.9:8006"
FP = hashlib.sha256(b"der").digest()
PROPOSED = {"id": "lab2", "kind": "proxmox", "url": "https://198.51.100.77:8006",
            "token_id": "autohotfix@pve!nets", "tls_fingerprint": "ab" * 32}  # fmt: skip


def _env(tmp_path, with_hv=True):
    host = _host("web1", "192.0.2.10", [APP]) | {"hypervisor": HV | {"cluster": "lab"}}
    doc = _doc([host])
    if with_hv:
        doc["hypervisors"] = [CONN]
    return make(tmp_path, doc)


def _client(env, tmp_path, flags=True):
    sdir = tmp_path / "secrets"
    sdir.mkdir(mode=0o700)
    auth.write_password(sdir, PW)
    imp = board_app.ImportCfg(tmp_path / "k", tmp_path / "kh") if flags else None
    ctx = board_app.BoardCtx(
        env.cfg, env.state, sdir, lambda: NOW, auth.Sessions(lambda: NOW), importer=imp
    )
    c = Client(ctx)
    assert c.login()["status"] == 303
    return ctx, c


def _get(c, target="/setup"):
    path, _, q = target.partition("?")
    r = c.call("GET", path, headers={"QUERY_STRING": q})
    assert r["status"] == 200
    return r["body"]


def _propose(env, value=PROPOSED):
    s = env.store()
    try:
        return s.add_proposal(
            "person", None, f"hypervisors[{value['id']}]", value, {"base_version": 1}
        )
    finally:
        s.close()


def _norm(body: str) -> str:
    """The one wall-clock value on the page (a ledger row's time) made equal."""
    return re.sub(r"\d{4}-\d\d-\d\dT[\d:.]+\+00:00", "TS", body)


def test_setup_unchanged_without_flags(tmp_path):
    """Byte-compared to renderings captured from the pre-plan code (main a020174), flags off,
    even with an open hypervisors proposal on the page."""
    env = _env(tmp_path)
    s = env.store()
    discovered(s, "192.0.2.10", mac="aa:bb:cc:dd:ee:ff")
    discovered(s, "192.0.2.77")
    run_row(s)
    s.close()
    for name, q in (("plain", ""), ("masked", "mask=1")):
        status, body = render(env, page_setup.render, {"query": q})
        assert status == 200
        assert _norm(body) == _norm((FIX / f"setup_pre_p21_{name}.html").read_text())
    _propose(env)
    _, body = render(env, page_setup.render)
    assert _norm(body) == _norm((FIX / "setup_pre_p21_plain.html").read_text())


def test_setup_masked_has_no_hv_form_and_no_pending_address(tmp_path):
    env = _env(tmp_path)
    _propose(env)
    ctx, c = _client(env, tmp_path)
    ctx.sessions.set_pending_cert(c.cookies["ahf_session"], URL, FP)
    body = _get(c, "/setup?mask=1")
    assert "<p>unmask to add a connection</p>" in body
    assert "/act/hv_cert" not in body and "/act/hv_add" not in body
    assert "198.51.100" not in body


def test_setup_form_before_read(tmp_path):
    env = _env(tmp_path)
    _, c = _client(env, tmp_path)
    body = _get(c)
    form = body[body.index('action="/act/hv_cert"') :]
    assert 'name="url"' in form and "Read certificate" in form
    assert "/act/hv_add" not in body and "unmask to add" not in body


def test_setup_form_after_read_shows_fingerprint_and_no_secret_value(tmp_path):
    env = _env(tmp_path)
    ctx, c = _client(env, tmp_path)
    ctx.sessions.set_pending_cert(c.cookies["ahf_session"], URL, FP)
    body = _get(c)
    assert cert.colon_hex(FP) in body
    assert f'<input type="hidden" name="url" value="{URL}">' in body
    # 0074 r4: the fingerprint shown travels with the submit, so fp_ok confirms only it
    assert f'<input type="hidden" name="fp_shown" value="{cert.colon_hex(FP)}">' in body
    assert page_setup_hv.FP_OK in body
    assert re.search(r'name="fp_ok"', body) and "or paste it" in body
    assert 'name="fingerprint"' in body
    for n in ("id", "token_id", "by", "reason"):
        assert f'name="{n}"' in body
    m = re.search(r"<input[^>]*name=\"secret\"[^>]*>", body)
    assert m and 'type="password"' in m.group() and 'autocomplete="off"' in m.group()
    assert "value=" not in m.group()
    assert 'action="/act/hv_add"' in body and "different URL" in body
    assert 'action="/act/hv_cert"' in body  # the clear form
    assert 'name="url" value=""' in body


def test_setup_no_config_says_import_first(tmp_path):
    """Fresh appliance (init, no config version): the flags on say "import a host first"."""
    state, cfg = tmp_path / "state.db", tmp_path / "cfg"
    init_state(state, "test", cfg)
    sdir = tmp_path / "secrets"
    sdir.mkdir(mode=0o700)
    auth.write_password(sdir, PW)
    imp = board_app.ImportCfg(tmp_path / "k", tmp_path / "kh")
    ctx = board_app.BoardCtx(
        cfg, state, sdir, lambda: NOW, auth.Sessions(lambda: NOW), importer=imp
    )
    c = Client(ctx)
    assert c.login()["status"] == 303
    body = _get(c)
    assert "<p>import a host first</p>" in body and "/act/hv_cert" not in body
    assert "unmask to add" not in body
    ctx.importer = None  # flags off: nothing, not even the sentence
    assert "import a host first" not in _get(c)


def test_proposed_connection_row_and_mask(tmp_path):
    env = _env(tmp_path)
    pid = _propose(env)
    _, c = _client(env, tmp_path)
    body = _get(c)
    assert "<th>state</th>" in body or ">state<" in body
    assert "lab2" in body and "198.51.100.77" in body
    assert f"proposed (#{pid}), approve on Proposals" in body
    assert "configured" in body
    masked = _get(c, "/setup?mask=1")
    assert "198.51.100.77" not in masked and "lab2" in masked
    assert f"proposed (#{pid})" in masked
    # no proposal: the table keeps its three columns
    (tmp_path / "y").mkdir()
    env2 = _env(tmp_path / "y")
    _, c2 = _client(env2, tmp_path / "y")
    assert "<th>state</th>" not in _get(c2) and "proposed (#" not in _get(c2)


def test_other_session_never_sees_pending_certificate(tmp_path):
    env = _env(tmp_path)
    ctx, a = _client(env, tmp_path)
    ctx.sessions.set_pending_cert(a.cookies["ahf_session"], URL, FP)
    b = Client(ctx)
    assert b.login()["status"] == 303
    assert b.cookies["ahf_session"] != a.cookies["ahf_session"]
    body = _get(b)
    assert "198.51.100.9" not in body and cert.colon_hex(FP) not in body
    assert 'action="/act/hv_add"' not in body and "Read certificate" in body
    assert cert.colon_hex(FP) in _get(a)  # positive control


@pytest.mark.parametrize(
    ("kind", "shown"),
    [("vmware", "vmware"), ("hyperv", "hyperv"), ("proxmox", "proxmox"), ("xen", "-"), (7, "-")],
)
def test_proposed_row_kind_comes_from_the_value(tmp_path, kind, shown):
    """0074 r10: the proposed row's kind is the value's own, or "-" when it is not a known kind."""
    env = _env(tmp_path)
    _propose(env, PROPOSED | {"kind": kind})
    _, c = _client(env, tmp_path)
    body = _get(c)
    row = re.search(r"<tr><td>lab2</td><td>([^<]*)</td>", body)
    assert row is not None, body
    assert row.group(1) == shown


def test_proposed_row_with_a_non_dict_value_has_kind_dash():
    p = type("P", (), {"path": "hypervisors[x]", "value": ["no"], "id": 3})()
    assert page_setup._proposed([p]) == [{"id": "x", "proposal": 3, "addr": None, "kind": "-"}]
