# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The proposals page, the host page's proposals and Home's count (decision 0070 r1, r2)."""

from __future__ import annotations

import html as std_html
import json

import pytest

from autohotfix import approve
from autohotfix._cli_proposals import _short
from autohotfix.board import page_home, page_hosts, page_proposals
from tests.board._pages_env import APP, app_client, make, render
from tests.engine.test_run import _doc, _host
from tests.test_cli_explain import _row, _summary

WEB2 = {"id": "web2", "addr": "192.0.2.20", "ssh_user": "root", "os": "debian-12",
        "windows": {"tz": "UTC"}}  # fmt: skip
LAB2 = {"id": "lab2", "kind": "proxmox", "url": "https://pve9.example:8006",
        "token_id": "autohotfix@pve!nets", "tls_fingerprint": "ab" * 32}  # fmt: skip


def _one(tmp_path):
    return make(tmp_path, _doc([_host("web1", "192.0.2.10", [APP])]))


def _add(env, *args) -> int:
    s = env.store()
    try:
        return s.add_proposal(*args)
    finally:
        s.close()


def test_proposals_page_lists_open(tmp_path):
    """decision 0070 r1: id, source, host, path, the value (one line of JSON cut at 200 with
    "…"), the version it was made against or `-`, and its state; oldest first; the live
    version named."""
    env = _one(tmp_path)
    trees = [{"path": f"/srv/app{i}", "kind": "pip"} for i in range(9)]
    a = _add(env, "inventory", "web1", "hosts[web1].os", "debian-13", {"base_version": 1})
    b = _add(env, "import", "web1", "hosts[web1].trees", trees, {"by": "alex-example"})
    status, body = render(env, page_proposals.render)
    assert status == 200
    for col in ("id", "source", "host", "path", "value", "made against", "state"):
        assert f"<th>{col}</th>" in body
    assert "config version 1" in body
    assert body.index(f"<td>{a}</td>") < body.index(f"<td>{b}</td>")
    short = _short(trees)
    assert len(short) == 200 and short.endswith("…")
    assert std_html.escape(short, quote=True) in body
    assert "/srv/app8" not in body
    row_b = body[body.index(f"<td>{b}</td>") :]
    assert "<td>-</td><td>ready</td>" in row_b


def test_stale_shown(tmp_path):
    """decision 0070 r1, Review Focus 5: an inventory proposal made against an older config
    version shows `stale: re-run inventory` (approve's own text); a current one is `ready`."""
    env = _one(tmp_path)
    moved = _add(env, "person", "web1", "hosts[web1].reboot_group", "g1", {"base_version": 1})
    old = _add(env, "inventory", "web1", "hosts[web1].os", "debian-13", {"base_version": 1})
    s = env.store()
    assert approve.approve(s, env.cfg, [moved], "op", 1) == 2
    s.close()
    fresh = _add(env, "observe", "web1", "hosts[web1].ssh_user", "root", {"base_version": 2})
    status, body = render(env, page_proposals.render)
    assert status == 200 and "config version 2" in body
    row_old = body[body.index(f"<td>{old}</td>") : body.index(f"<td>{fresh}</td>")]
    assert "<td>1</td><td>stale: re-run inventory</td>" in row_old
    assert "<td>2</td><td>ready</td>" in body[body.index(f"<td>{fresh}</td>") :]


def test_proposal_address_redacted_before_config_knows_it(tmp_path):
    """decision 0070 r2, Review Focus 2: an imported web2's `hosts[web2]` proposal carries
    192.0.2.20 while web2 is not in the config; `/proposals` and Home never show it, only
    `<address of web2>` (the request's own redaction, through the app)."""
    env = _one(tmp_path)
    _add(env, "import", "web2", "hosts[web2]", WEB2, {"by": "alex-example"})
    _add(env, "person", None, "hypervisors[lab2]", LAB2, {"base_version": 1})
    c = app_client(env, tmp_path)
    page = c.call("GET", "/proposals")
    assert page["status"] == 200
    assert "&lt;address of web2&gt;" in page["body"] and "&lt;address of lab2&gt;" in page["body"]
    home = c.call("GET", "/")
    assert home["status"] == 200
    for body in (page["body"], home["body"]):
        assert "192.0.2.20" not in body and "pve9.example" not in body


def test_secret_named_key_shown_as_secret(tmp_path):
    """decision 0070 r2 (0044, 0060 r3): a value key named like a secret, at any depth, shows
    as "<secret>", never its value, even in a row written by raw `add_proposal`."""
    env = _one(tmp_path)
    _add(env, "inventory", "web1", "hosts[web1].x", {"x": {"Token": "zz"}}, {})
    status, body = render(env, page_proposals.render)
    assert status == 200
    assert "zz" not in body
    assert std_html.escape('{"x": {"Token": "<secret>"}}', quote=True) in body


def test_host_page_lists_its_proposals(tmp_path):
    """decision 0070 r1: `/hosts/<id>` lists that host's open proposals in the same table."""
    env = make(tmp_path)
    _add(env, "inventory", "web1", "hosts[web1].os", "debian-13", {"base_version": 1})
    _add(env, "inventory", "web2", "hosts[web2].os", "debian-14", {"base_version": 1})
    status, body = render(env, page_hosts.render_one, {"id": "web1"})
    assert status == 200
    assert "hosts[web1].os" in body and "hosts[web2].os" not in body
    assert "<th>made against</th>" in body and "<td>ready</td>" in body


def test_home_counts_open_proposals(tmp_path):
    """decision 0070 r1: Home shows how many proposals are open, with a link."""
    env = make(tmp_path)
    _add(env, "inventory", "web1", "hosts[web1].os", "debian-13", {"base_version": 1})
    _add(env, "inventory", "web2", "hosts[web2].os", "debian-14", {"base_version": 1})
    status, body = render(env, page_home.render)
    assert status == 200
    assert '<a href="/proposals">2 open proposal(s)</a>' in body


def test_render_helper_redacts(tmp_path):
    """decision 0070 r2, 0068 r7 (plan 14 carry): the test helper `render` runs a page inside
    the request's redacting context, so a why quoting web1's address renders redacted."""
    env = make(tmp_path)
    _summary(env, [_row("web1", "examplelib", "did_not_run", "ssh: connect to host 192.0.2.10")])
    status, body = render(env, page_home.render)
    assert status == 200
    assert "192.0.2.10" not in body and "&lt;address of web1&gt;" in body


def _straddling(url: str) -> dict:
    """A proxmox connection whose sorted JSON puts `url` across the 200-character cut."""
    for k in range(200):
        value = {**LAB2, "url": url, "token_id": "autohotfix@pve!" + "n" * k}
        text = json.dumps(value, sort_keys=True, ensure_ascii=False)
        if text.index(url) == 180:
            assert len(text) > 200
            return value
    raise AssertionError("no padding puts the url across the cut")


@pytest.mark.parametrize("url", ["https://pve9.example:8006", "https://192.0.2.45:8006"])
def test_cut_never_shows_part_of_an_address(tmp_path, url):
    """decision 0070 r1 r2 (0068 r7), fix round 1 I1: the value is address-redacted as a whole
    BEFORE the 200-character cut, so a url straddling the cut shows no part of itself."""
    env = _one(tmp_path)
    _add(env, "person", None, "hypervisors[lab2]", _straddling(url), {"base_version": 1})
    page = app_client(env, tmp_path).call("GET", "/proposals")
    assert page["status"] == 200
    host = url.removeprefix("https://")
    for n in range(4, len(host) + 1):
        assert host[:n] not in page["body"], host[:n]
    for n in range(len("https://") + 1, len(url) + 1):
        assert url[:n] not in page["body"], url[:n]


def test_proposal_id_never_unredacts_a_config_address(tmp_path):
    """decision 0070 r2 (0068 r7), fix round 1 I2: an open `hypervisors[192.0.2.10]` proposal
    (an id shaped like web1's address) never switches off the redaction of web1's 192.0.2.10:
    config addresses always win, on /, /hosts/web1 and /proposals."""
    env = _one(tmp_path)
    _summary(env, [_row("web1", "examplelib", "did_not_run", "ssh: connect to host 192.0.2.10")])
    conn = {**LAB2, "id": "192.0.2.10"}
    _add(env, "person", None, "hypervisors[192.0.2.10]", conn, {"base_version": 1})
    c = app_client(env, tmp_path)
    for path in ("/", "/hosts/web1", "/proposals"):
        page = c.call("GET", path)
        assert page["status"] == 200, path
        assert "192.0.2.10" not in page["body"], path
        assert "&lt;address of web1&gt;" in page["body"], path


@pytest.mark.parametrize("base", [1, 1.0, True, "1", None], ids=repr)
def test_page_state_matches_approve_for_odd_bases(tmp_path, base):
    """Plan 16 task 4: the page's state is approve's own rule (`stale_text`), so base 1.0 against
    live 1 is `ready` exactly as `approve._check_base` treats it."""
    env = _one(tmp_path)
    evidence = {} if base is None else {"base_version": base}
    pid = _add(env, "inventory", "web1", "hosts[web1].os", "debian-13", evidence)
    s = env.store()
    props = s.open_proposals()
    s.close()
    try:
        approve._check_base(props, 1)
        ready = True
    except approve.StaleProposal:
        ready = False
    _, body = render(env, page_proposals.render)
    row = body[body.index(f"<td>{pid}</td>") :]
    assert ("<td>ready</td>" in row) is ready
    assert ("stale: re-run inventory" in row) is (not ready)


def test_board_imports_no_private_cli_names():
    """Plan 16 task 4: the board reaches no private CLI or approve name."""
    from pathlib import Path

    from autohotfix import board

    for f in Path(board.__file__).parent.glob("*.py"):
        src = f.read_text()
        assert "_cli_proposals" not in src, f.name
        assert "approve._REDO" not in src and "_REDO" not in src, f.name
        if f.name != "html.py":
            assert "html._REDACT" not in src and "_REDACT" not in src, f.name


@pytest.mark.parametrize("path", ["/", "/proposals", "/hosts/web1"])
def test_page_reads_open_proposals_once(tmp_path, monkeypatch, path):
    """Plan 16 task 4: one GET reads the open proposals exactly once."""
    from autohotfix.state.store import Store

    env = _one(tmp_path)
    _add(env, "inventory", "web1", "hosts[web1].os", "debian-13", {"base_version": 1})
    c = app_client(env, tmp_path)
    calls = []
    real = Store.open_proposals

    def counted(self, *a, **k):
        calls.append(a)
        return real(self, *a, **k)

    monkeypatch.setattr(Store, "open_proposals", counted)
    assert c.call("GET", path)["status"] == 200
    assert len(calls) == 1


def _storage(node, name, typ, snap, backup, content="images"):
    return {"node": node, "storage": name, "type": typ, "content": content, "active": True,
            "snapshot": snap, "backup": backup}  # fmt: skip


def test_proposals_storage_summary_and_other_rows_unchanged(tmp_path):
    """decision 0074 r10: a proposal whose evidence lists storages shows a summary after the
    value, worded as hv_add's message; every other row is byte-identical."""
    env = _one(tmp_path)
    _add(env, "inventory", "web1", "hosts[web1].os", "debian-13", {"base_version": 1})
    ev = {"base_version": 1, "storages": [
        _storage("n1", "local-zfs", "zfspool", "yes", False),
        _storage("n1", "bk", "dir", "no", True),
        _storage("n2", "q", "dir", "qcow2", True),
        _storage("n2", "x", "dir", "no", False),
    ]}  # fmt: skip
    _add(env, "person", None, "hypervisors[lab2]", {"id": "lab2"}, ev)
    status, body = render(env, page_proposals.render)
    assert status == 200
    assert " · storages: " in body
    for want in ("n1/local-zfs: zfspool, snapshot", "n1/bk: dir, backup",
                 "n2/q: dir, qcow2 snapshot, backup", "n2/x: dir, no role"):  # fmt: skip
        assert std_html.escape(want, quote=True) in body or want in body
    # the plain row has no summary and the same text as before
    plain = page_proposals._value("debian-13")
    assert plain == '"debian-13"' and f"{plain} · storages" not in body
    # the summary is cut at 200 and redacted: no address from a storage name reaches the page
    ev2 = {"base_version": 1, "storages": [_storage("n1", "s-192.0.2.10", "dir", "no", False)]}
    _add(env, "person", None, "hypervisors[lab3]", {"id": "lab3"}, ev2)
    _, body2 = render(env, page_proposals.render)
    assert "192.0.2.10" not in body2
    big = {
        "base_version": 1,
        "storages": [_storage("n1", f"s{i}", "dir", "no", False) for i in range(40)],
    }
    cell = page_proposals._value({"id": "lab"}, big)
    head, _, summary = cell.partition(" · storages: ")  # each part has its own 200 budget
    assert len(head) <= 201 and 0 < len(summary) <= 201


def test_storage_summary_visible_on_real_hv_add_value_shape(tmp_path):
    """A real hv_add value is over 200 characters (95-character colon-hex fingerprint), yet the
    storage summary shows, redacted on its own; a known address in a name is still hidden."""
    env = _one(tmp_path)
    fp = ":".join(["AB"] * 32)
    val = {"id": "lab2", "kind": "proxmox", "url": "https://198.51.100.9:8006",
           "token_id": "autohotfix@pve!nets", "tls_fingerprint": fp}  # fmt: skip
    assert len(json.dumps(val)) > 200 and len(fp) == 95
    ev = {"base_version": 1, "storages": [
        _storage("pve1", "local-zfs", "zfspool", "yes", False),
        _storage("pve1", "bk-192.0.2.10", "dir", "no", True),
    ]}  # fmt: skip
    _add(env, "person", None, "hypervisors[lab2]", val, ev)
    _, body = render(env, page_proposals.render)
    assert "pve1/local-zfs: zfspool, snapshot" in body
    assert "dir, backup" in body
    assert "192.0.2.10" not in body
