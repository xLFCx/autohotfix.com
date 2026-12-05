# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Writing imported hosts: v1 through bootstrap, else one whole-host proposal each
(decision 0053 r7, r8, r9)."""

from __future__ import annotations

import json

import pytest

from autohotfix import approve
from autohotfix.config.load import load_config
from autohotfix.importer import ImportRefused, write
from autohotfix.importer.facts import ImportFacts
from autohotfix.state.store import Store

FACTS = ImportFacts(1000, "debian-13", "198.51.100.7", frozenset({"02:00:00:00:00:01"}))
SHA = "SHA256:" + "A" * 43


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "state.db")
    yield s
    s.close()


def _doc(hid="h_1a2b3c4d", addr="192.0.2.5", facts=FACTS, tz="Europe/Berlin"):
    return write.host_doc(hid, addr, "deploy", facts, tz)


def _existing(store, cfg, addr="192.0.2.10"):
    host = {"id": "web1", "addr": addr, "ssh_user": "root", "os": "debian-12",
            "windows": {"tz": "UTC"}}  # fmt: skip
    approve.bootstrap(cfg, {"schema": 1, "hosts": [host]}, "op", store)


def test_host_doc_shape():
    """decision 0053 r7 (amended B7): approved false, low_risk_during_watch false, sudo = uid is not 0, the
    default windows, tz as given."""
    assert _doc() == {
        "id": "h_1a2b3c4d",
        "addr": "192.0.2.5",
        "ssh_user": "deploy",
        "sudo": True,
        "os": "debian-13",
        "approved": False,
        "low_risk_during_watch": False,
        "windows": {
            "deploy": [["01:00", "05:00"]],
            "reboot": [["03:00", "04:30"]],
            "tz": "Europe/Berlin",
        },
    }
    root = ImportFacts(0, "ubuntu-24.04", "198.51.100.7", frozenset())
    assert _doc(facts=root)["sudo"] is False
    assert _doc(addr="::ffff:192.0.2.5")["addr"] == "192.0.2.5"  # canonical form


def test_first_import_bootstraps_v1(store, tmp_path):
    """decision 0053 r7: no config version: every verified host is written as v1 through
    bootstrap, and the real loader accepts it."""
    cfg = tmp_path / "cfg"
    docs = [
        _doc(),
        _doc("h_99887766", "192.0.2.6", ImportFacts(0, "ubuntu-22.04", "x", frozenset())),
    ]
    assert write.commit(store, cfg, docs, "alice") == 1
    c = load_config(cfg / "v1.json")
    assert c.version == 1 and c.approved_by == "alice"
    h, h2 = c.hosts
    assert (h.id, h.addr, h.ssh_user, h.os) == ("h_1a2b3c4d", "192.0.2.5", "deploy", "debian-13")
    assert h.approved is False and h.low_risk_during_watch is False and h.sudo is True
    assert h.windows.deploy == (("01:00", "05:00"),) and h.windows.reboot == (("03:00", "04:30"),)
    assert h.windows.tz == "Europe/Berlin" and h2.sudo is False
    assert store.open_proposals() == []
    assert [r.kind for r in store.ledger()] == ["config_bootstrap"]


def test_later_import_is_whole_host_proposal(store, tmp_path):
    """decision 0053 r7: once config exists, each host is one proposal at hosts[<id>],
    source import; approving it adds the host as a new version."""
    cfg = tmp_path / "cfg"
    _existing(store, cfg)
    ids = write.commit(store, cfg, [_doc()], "alice")
    (p,) = store.open_proposals()
    assert ids == [p.id] and p.source == "import" and p.host_id == "h_1a2b3c4d"
    assert p.path == "hosts[h_1a2b3c4d]" and p.value == _doc()
    assert sorted(x.name for x in cfg.glob("v*.json")) == ["v1.json"]
    assert approve.approve(store, cfg, ids, "op", 1) == 2
    assert [h.id for h in load_config(cfg / "v2.json").hosts] == ["web1", "h_1a2b3c4d"]


@pytest.mark.parametrize("spelling", ["192.0.2.10", "::ffff:192.0.2.10", "::FFFF:c000:020a"])
def test_same_addr_twice_refused(store, tmp_path, spelling):
    """decision 0053 r9: an address already in config refuses, compared in canonical form."""
    cfg = tmp_path / "cfg"
    _existing(store, cfg)
    with pytest.raises(ImportRefused) as e:
        write.check_addr(store, cfg, spelling)
    assert e.value.why == "already imported as web1" and not e.value.did_not_run
    with pytest.raises(ImportRefused):
        write.commit(store, cfg, [_doc(addr=spelling)], "alice")
    assert store.open_proposals() == []


def test_same_addr_in_an_open_proposal_refused(store, tmp_path):
    cfg = tmp_path / "cfg"
    _existing(store, cfg)
    write.commit(store, cfg, [_doc()], "alice")
    with pytest.raises(ImportRefused) as e:
        write.check_addr(store, cfg, "::ffff:192.0.2.5")
    assert e.value.why == "already imported as h_1a2b3c4d"
    with pytest.raises(ImportRefused):
        write.commit(store, cfg, [_doc("h_99887766")], "alice")
    assert len(store.open_proposals()) == 1


def test_same_addr_twice_in_one_batch_refused(store, tmp_path):
    with pytest.raises(ImportRefused):
        write.commit(store, tmp_path / "cfg", [_doc(), _doc("h_99887766")], "alice")
    assert not (tmp_path / "cfg").exists() or not list((tmp_path / "cfg").glob("v*.json"))


def test_new_addr_passes_check(store, tmp_path):
    write.check_addr(store, tmp_path / "nocfg", "192.0.2.5")
    _existing(store, tmp_path / "cfg")
    write.check_addr(store, tmp_path / "cfg", "192.0.2.5")


def test_host_id_redrawn_on_collision(store, tmp_path):
    """decision 0053 r9: h_ + 8 hex, re-drawn on a collision with the config, an open
    proposal or this batch."""
    cfg = tmp_path / "cfg"
    host = {"id": "h_aaaaaaaa", "addr": "192.0.2.10", "ssh_user": "root", "os": "debian-12",
            "windows": {"tz": "UTC"}}  # fmt: skip
    approve.bootstrap(cfg, {"schema": 1, "hosts": [host]}, "op", store)
    write.commit(store, cfg, [_doc("h_bbbbbbbb")], "alice")
    draws = iter(["aaaaaaaa", "bbbbbbbb", "cccccccc", "dddddddd"])
    got = write.draw_host_id(store, cfg, {"h_cccccccc"}, token=lambda n: next(draws))
    assert got == "h_dddddddd"


def test_host_id_is_h_and_8_hex(store, tmp_path):
    hid = write.draw_host_id(store, tmp_path / "cfg", set())
    assert write.IMPORT_ID_RE.fullmatch(hid)


def test_invalid_doc_writes_nothing(store, tmp_path):
    cfg = tmp_path / "cfg"
    with pytest.raises(ImportRefused) as e:
        write.commit(store, cfg, [_doc(tz="Not/AZone")], "alice")
    assert e.value.step == "write" and "tz" in e.value.why
    assert not cfg.exists() or not list(cfg.glob("v*.json"))


def test_ledger_host_imported_has_no_secret(store):
    """decision 0053 r8: host_imported {host, addr, user, uid, os, key_sha256, from_addr};
    host_import_failed {addr, step, why}; no secret material in either."""
    doc = _doc()
    write.ledger_imported(store, doc, FACTS, SHA)
    write.ledger_failed(store, "192.0.2.6", ImportRefused("verify", "the target did not accept"))
    ok, bad = store.ledger()
    assert ok.kind == "host_imported" and ok.host_id == "h_1a2b3c4d"
    assert ok.payload == {"host": "h_1a2b3c4d", "addr": "192.0.2.5", "user": "deploy",
                          "uid": 1000, "os": "debian-13", "key_sha256": SHA,
                          "from_addr": "198.51.100.7"}  # fmt: skip
    assert bad.kind == "host_import_failed" and bad.host_id is None
    assert bad.payload == {
        "addr": "192.0.2.6",
        "step": "verify",
        "why": "the target did not accept",
    }
    text = json.dumps([ok.payload, bad.payload])
    assert "PRIVATE" not in text and "ssh-ed25519 " not in text and "restrict" not in text


def test_bootstrap_refusal_with_no_version_is_raised_not_turned_into_proposals(
    store, tmp_path, monkeypatch
):
    def boom(*a, **kw):
        raise ValueError("something else")

    monkeypatch.setattr(write, "bootstrap", boom)
    with pytest.raises(ValueError, match="something else"):
        write.commit(store, tmp_path / "cfg", [_doc()], "alice")
    assert store.open_proposals() == []


def test_version_appearing_during_bootstrap_turns_into_proposals(store, tmp_path, monkeypatch):
    cfg = tmp_path / "cfg"
    real = write.bootstrap

    def race(d, doc, by, st):
        _existing(st, d)  # another writer made v1 first
        return real(d, doc, by, st)  # refused: versions exist

    monkeypatch.setattr(write, "bootstrap", race)
    ids = write.commit(store, cfg, [_doc()], "alice")
    assert isinstance(ids, list) and [p.id for p in store.open_proposals()] == ids
