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


def _ev(values):
    return {k: {"fact": k} for k in values}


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
    ids = write(store, None, "new1", v, {**_ev(v), "trees": {"found": 2}})
    props = {p.path: p for p in store.open_proposals("new1")}
    assert len(ids) == 3 and set(props) == {
        "hosts[new1].os",
        "hosts[new1].trees",
        "hosts[new1].units",
    }
    p = props["hosts[new1].units"]
    assert p.source == "inventory" and p.value == v["units"]
    assert props["hosts[new1].trees"].evidence == {"found": 2, "base_version": None}


def test_web_and_hypervisor_keys_only_when_given():
    assert "web" in host_values((), {}, web=[{"server": "nginx"}])
    assert "hypervisor" in host_values((), {}, hv_match={})
    assert host_values((), {}) == {} and host_values((), {}, web=[]) == {}


def test_inventory_does_not_repropose_equal_value(store, cfg_dir):
    _, cfg = load_live(cfg_dir)
    host = cfg.hosts[0]
    doc = json.loads(FIX.read_text())["hosts"][0]
    values = {"os": doc["os"], "trees": doc["trees"], "units": doc["units"],
              "web": doc.get("web", [])}  # fmt: skip
    ids = write(store, cfg, host.id, values, _ev(values))
    assert ids == [] and store.open_proposals(host.id) == []
    changed = dict(values, os="debian-99")
    extra = dict(doc["trees"][0], path="/srv/extra", units=[])
    changed["trees"] = [*doc["trees"], extra]  # an owner change alone is the operator's: kept
    ids = write(store, cfg, host.id, changed, _ev(changed))
    paths = sorted(p.path.rsplit(".", 1)[1] for p in store.open_proposals(host.id))
    assert "os" in paths and "trees" in paths and "units" not in paths


def test_inventory_never_writes_config(store, cfg_dir):
    _, cfg = load_live(cfg_dir)
    before = sorted((p.name, p.stat().st_mtime_ns, p.stat().st_size) for p in cfg_dir.iterdir())
    v = host_values(FOUND, {"/srv/app": ("a.service",)}, os_name="debian-99")
    assert write(store, cfg, cfg.hosts[0].id, v, _ev(v))
    after = sorted((p.name, p.stat().st_mtime_ns, p.stat().st_size) for p in cfg_dir.iterdir())
    assert before == after
    assert load_live(cfg_dir)[0] == 1


def test_unknown_key_refused(store):
    with pytest.raises(ValueError):
        write(store, None, "h1", {"approved": True}, {"approved": {"x": 1}})
    assert store.open_proposals("h1") == []


def _host_doc():
    return json.loads(FIX.read_text())["hosts"][0]


def test_merge_keeps_operator_fields_and_unfound_entries(store, cfg_dir):
    _, cfg = load_live(cfg_dir)
    doc = _host_doc()
    found = (
        FoundTree("/srv/app", "pip", "other", "requirements.txt", True, ""),
        FoundTree("/srv/site", "npm", "other", "package.json", True, ""),
        FoundTree("/srv/new", "pip", "newown", "requirements.txt", True, ""),
    )
    imp = {"/srv/app": ("app-web.service", "fresh.service"), "/srv/new": ("new.service",)}
    v = host_values(found, imp)
    ids = write(store, cfg, doc["id"], v, _ev(v))
    props = {p.path.rsplit(".", 1)[1]: p for p in store.open_proposals(doc["id"])}
    assert len(ids) == 2
    units = {u["name"]: u for u in props["units"].value}
    cur = {u["name"]: u for u in doc["units"]}
    assert units["app-web.service"] == cur["app-web.service"]  # precheck/health/pickup kept
    assert units["app-worker.service"]["pickup"] == "drain:300"
    assert units["site.service"]["pickup"] == "reload"
    assert units["fresh.service"] == {"name": "fresh.service", "pickup": "restart"}
    assert "app-worker.service" in props["units"].evidence["configured, not found"]
    trees = {t["path"]: t for t in props["trees"].value}
    assert trees["/srv/site"]["enabled"] is False and trees["/srv/app"]["owner"] == "app-owner"
    assert trees["/srv/app"]["units"] == [*doc["trees"][0]["units"], "fresh.service"]
    assert trees["/srv/new"]["owner"] == "newown"
    assert props["trees"].evidence["fact"] == "trees"


def test_rerun_on_merged_config_proposes_nothing(store, cfg_dir, tmp_path):
    _, cfg = load_live(cfg_dir)
    doc = _host_doc()
    found = (FoundTree("/srv/new", "pip", "newown", "requirements.txt", True, ""),)
    v = host_values(found, {"/srv/new": ("new.service",)})
    write(store, cfg, doc["id"], v, _ev(v))
    props = {p.path.rsplit(".", 1)[1]: p.value for p in store.open_proposals(doc["id"])}
    merged = json.loads(FIX.read_text())
    merged["hosts"][0].update(trees=props["trees"], units=props["units"])
    d2 = tmp_path / "cfg2"
    d2.mkdir()
    bootstrap(d2, merged, "op", store)
    _, cfg2 = load_live(d2)
    assert len(store.open_proposals(doc["id"])) == 2
    assert write(store, cfg2, doc["id"], v, _ev(v)) == []
    assert store.open_proposals(doc["id"]) == []  # equal now: the old ones are superseded (I3)
    # a differently ordered but equal found set is also equal
    assert write(store, cfg2, doc["id"], {"trees": list(reversed(v["trees"]))}, _ev(v)) == []


def test_missing_evidence_raises_and_writes_nothing(store):
    v = host_values(FOUND, {})
    for ev in ({}, {"trees": {}}):
        with pytest.raises(ValueError, match="evidence"):
            write(store, None, "h1", v, ev)
    assert store.open_proposals("h1") == []


def test_hypervisor_equality_uses_host_shape(store, tmp_path):
    doc = json.loads(FIX.read_text())
    hv = next((h for h in doc["hosts"] if h.get("hypervisor")), None)
    assert hv is not None
    d = tmp_path / "c3"
    d.mkdir()
    bootstrap(d, doc, "op", store)
    _, cfg = load_live(d)
    same = dict(hv["hypervisor"])
    assert write(store, cfg, hv["id"], {"hypervisor": same}, {"hypervisor": {"m": 1}}) == []
    other = dict(same, pre_risky="none" if same["pre_risky"] != "none" else "snapshot")
    assert len(write(store, cfg, hv["id"], {"hypervisor": other}, {"hypervisor": {"m": 1}})) == 1
