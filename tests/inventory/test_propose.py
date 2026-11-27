# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Inventory proposals (decision 0054 r7): proposals only, never config."""

import json
from pathlib import Path

import pytest

from autohotfix.approve import bootstrap
from autohotfix.config.write import load_live
from autohotfix.inventory.propose import host_values, write
from autohotfix.inventory.trees import FoundTree
from autohotfix.state.store import Store

FIX = Path(__file__).parents[1] / "config" / "fixtures" / "valid_full.json"
FOUND = (
    FoundTree("/srv/app", "pip", "app-owner", "requirements.txt", True, ""),
    FoundTree(
        "/srv/tool", "pip", "root", "requirements.txt", False, "not managed: root-owned tree"
    ),
)


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "state.db")
    yield s
    s.close()


@pytest.fixture
def cfg_dir(tmp_path, store):
    d = tmp_path / "cfg"
    d.mkdir()
    bootstrap(d, json.loads(FIX.read_text()), "op", store)
    return d


def test_unit_proposed_with_restart_pickup(store):
    v = host_values(FOUND, {"/srv/app": ("a.service",)}, os_name="debian-13")
    assert v["units"] == [{"name": "a.service", "pickup": "restart"}]
    assert v["trees"] == [
        {"path": "/srv/app", "kind": "pip", "owner": "app-owner", "manifest": "requirements.txt",
         "units": ["a.service"], "enabled": True}
    ]  # fmt: skip
    assert "web" not in v and "hypervisor" not in v and v["os"] == "debian-13"
    ids = write(store, None, "new1", v, {"trees": {"found": 2}})
    props = {p.path: p for p in store.open_proposals("new1")}
    assert len(ids) == 3 and set(props) == {
        "hosts[new1].os",
        "hosts[new1].trees",
        "hosts[new1].units",
    }
    p = props["hosts[new1].units"]
    assert p.source == "inventory" and p.value == v["units"]
    assert props["hosts[new1].trees"].evidence == {"found": 2}


def test_web_and_hypervisor_keys_only_when_given():
    assert "web" in host_values((), {}, web=[]) and "hypervisor" in host_values((), {}, hv_match={})
    assert host_values((), {}) == {}


def test_inventory_does_not_repropose_equal_value(store, cfg_dir):
    _, cfg = load_live(cfg_dir)
    host = cfg.hosts[0]
    doc = json.loads(FIX.read_text())["hosts"][0]
    values = {"os": doc["os"], "trees": doc["trees"], "units": doc["units"],
              "web": doc.get("web", [])}  # fmt: skip
    ids = write(store, cfg, host.id, values, {})
    assert ids == [] and store.open_proposals(host.id) == []
    changed = dict(values, os="debian-99")
    changed["trees"] = [dict(doc["trees"][0], owner="someone-else"), *doc["trees"][1:]]
    ids = write(store, cfg, host.id, changed, {})
    paths = sorted(p.path.rsplit(".", 1)[1] for p in store.open_proposals(host.id))
    assert "os" in paths and "trees" in paths and "units" not in paths


def test_inventory_never_writes_config(store, cfg_dir):
    _, cfg = load_live(cfg_dir)
    before = sorted((p.name, p.stat().st_mtime_ns, p.stat().st_size) for p in cfg_dir.iterdir())
    v = host_values(FOUND, {"/srv/app": ("a.service",)}, os_name="debian-99")
    assert write(store, cfg, cfg.hosts[0].id, v, {})
    after = sorted((p.name, p.stat().st_mtime_ns, p.stat().st_size) for p in cfg_dir.iterdir())
    assert before == after
    assert load_live(cfg_dir)[0] == 1


def test_unknown_key_refused(store):
    with pytest.raises(ValueError):
        write(store, None, "h1", {"approved": True}, {})
    assert store.open_proposals("h1") == []
