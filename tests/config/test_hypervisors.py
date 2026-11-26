# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The `hypervisors` section and the per-kind guest fields (decisions 0044, 0050)."""

import copy

import pytest

from tests.config.test_shapes import err, full, h0, load

GUID = "0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9"
FP = "ab" * 32


def _conn(d, cid):
    return next(c for c in d["hypervisors"] if c["id"] == cid)


def _guest(kind, cluster, **extra):
    base = {"kind": kind, "cluster": cluster, "pre_risky": "snapshot"}
    return base | extra


def test_each_kind_valid(tmp_path):
    """decision 0050: one connection and one host per kind."""
    d = full()
    h1 = copy.deepcopy(d["hosts"][1])
    h2 = copy.deepcopy(d["hosts"][1])
    h1.update(id="web3", addr="192.0.2.31", hypervisor=_guest("vmware", "esx1", vm=GUID))
    h2.update(id="web4", addr="192.0.2.32", hypervisor=_guest("hyperv", "hv1", vm=GUID))
    d["hosts"] += [h1, h2]
    cfg = load(tmp_path, d)
    assert [c.kind for c in cfg.hypervisors] == ["proxmox", "vmware", "hyperv"]
    assert cfg.hypervisors[1].tls_fingerprint == bytes.fromhex(FP)
    assert cfg.hypervisors[0].token_id == "autohotfix@pve!snap"
    assert cfg.hypervisors[2].addr == "hv1.example" and cfg.hypervisors[2].url is None
    assert cfg.hosts[2].hypervisor.vm == GUID.lower()
    assert cfg.hosts[2].hypervisor.vmid is None
    assert cfg.hosts[0].hypervisor.vm is None and cfg.hosts[0].hypervisor.vmid == 101


def test_config_without_section_still_loads(tmp_path):
    """decision 0050: the section is optional."""
    d = full()
    del d["hypervisors"]
    d["hosts"][0]["hypervisor"] = None
    assert load(tmp_path, d).hypervisors == ()


def test_unknown_cluster_refused(tmp_path):
    d = full()
    h0(d)["hypervisor"]["cluster"] = "nope"
    assert err(tmp_path, d).json_path == "$.hosts[0].hypervisor.cluster"


def test_cluster_without_section_refused(tmp_path):
    d = full()
    del d["hypervisors"]
    assert err(tmp_path, d).json_path == "$.hosts[0].hypervisor.cluster"


def test_kind_mismatch_refused(tmp_path):
    d = full()
    h0(d)["hypervisor"] = _guest("vmware", "lab", vm=GUID)
    e = err(tmp_path, d)
    assert e.json_path == "$.hosts[0].hypervisor.kind"
    assert "proxmox" in e.problem


def test_duplicate_connection_id(tmp_path):
    d = full()
    d["hypervisors"].append(copy.deepcopy(_conn(d, "lab")))
    assert err(tmp_path, d).json_path == "$.hypervisors[3].id"


@pytest.mark.parametrize(
    "url",
    [
        "http://pve1.example:8006",
        "https://pve1.example/api2",
        "https://pve1.example/",
        "https://pve1.example?x=1",
        "https://u:p@pve1.example",
        "https://pve1.example/#f",
        "https://",
        "https://pve1.example:99999",
        "https://a\\b",
        "https://%41.example",
        "https://x_y.example",
        "https://x.example:",
        "HTTPS://x.example",
        "https://x.example:0",
        "https://[::1",
        "https://[zz]",
    ],
)
def test_url_must_be_https_without_path(tmp_path, url):
    d = full()
    _conn(d, "lab")["url"] = url
    assert err(tmp_path, d).json_path == "$.hypervisors[0].url"


@pytest.mark.parametrize("fp", ["a" * 63, "a" * 65, "g" * 64, "", "ab:" * 31 + "a"])
def test_fingerprint_shape(tmp_path, fp):
    d = full()
    _conn(d, "lab")["tls_fingerprint"] = fp
    assert err(tmp_path, d).json_path == "$.hypervisors[0].tls_fingerprint"


def test_fingerprint_colons_and_case_accepted(tmp_path):
    d = full()
    _conn(d, "lab")["tls_fingerprint"] = ":".join(["AB"] * 32)
    assert load(tmp_path, d).hypervisors[0].tls_fingerprint == bytes.fromhex(FP)


@pytest.mark.parametrize("missing", ["url", "token_id", "tls_fingerprint"])
def test_proxmox_connection_requires_fields(tmp_path, missing):
    d = full()
    del _conn(d, "lab")[missing]
    assert err(tmp_path, d).json_path == "$.hypervisors[0]"


@pytest.mark.parametrize(
    "cid,foreign", [("lab", "user"), ("esx1", "token_id"), ("hv1", "url"), ("hv1", "addr_")]
)
def test_connection_field_of_other_kind_refused(tmp_path, cid, foreign):
    d = full()
    _conn(d, cid)[foreign] = "https://x.example" if foreign == "url" else "x"
    assert err(tmp_path, d).json_path.startswith("$.hypervisors[")


@pytest.mark.parametrize("field", ["vmid", "node", "guest_type"])
def test_proxmox_requires_vmid_node_guest_type(tmp_path, field):
    d = full()
    del h0(d)["hypervisor"][field]
    assert err(tmp_path, d).json_path == "$.hosts[0].hypervisor"


@pytest.mark.parametrize("bad", ["", "xyz", GUID + "0", GUID[:-1], "{" + GUID + "}", 7])
def test_vmware_requires_instance_uuid(tmp_path, bad):
    d = full()
    h0(d)["hypervisor"] = _guest("vmware", "esx1", vm=bad)
    assert err(tmp_path, d).json_path == "$.hosts[0].hypervisor.vm"
    h0(d)["hypervisor"] = _guest("vmware", "esx1")
    assert err(tmp_path, d).json_path == "$.hosts[0].hypervisor"


@pytest.mark.parametrize("bad", ["", "xyz", GUID + "0", "0a1b2c3d4e5f607182934a5b6c7d8e9f"])
def test_hyperv_requires_vmid_guid(tmp_path, bad):
    d = full()
    h0(d)["hypervisor"] = _guest("hyperv", "hv1", vm=bad)
    assert err(tmp_path, d).json_path == "$.hosts[0].hypervisor.vm"
    h0(d)["hypervisor"] = _guest("hyperv", "hv1")
    assert err(tmp_path, d).json_path == "$.hosts[0].hypervisor"


@pytest.mark.parametrize(
    "kind,cluster,extra",
    [
        ("vmware", "esx1", {"vmid": 101}),
        ("vmware", "esx1", {"node": "n1"}),
        ("hyperv", "hv1", {"guest_type": "lxc"}),
        ("proxmox", "lab", {"vm": GUID}),
    ],
)
def test_field_of_other_kind_refused(tmp_path, kind, cluster, extra):
    d = full()
    g = _guest(kind, cluster, **extra)
    if kind == "proxmox":
        g |= {"vmid": 101, "node": "n1", "guest_type": "lxc"}
    else:
        g.setdefault("vm", GUID)
    h0(d)["hypervisor"] = g
    e = err(tmp_path, d)
    assert e.json_path.startswith("$.hosts[0].hypervisor")
    assert next(iter(extra)) in e.problem or next(iter(extra)) in e.json_path


def test_hypervisors_is_not_proposal_editable():
    from autohotfix.config import _path

    assert "hypervisors" in _path.FORBIDDEN_TOP
    with pytest.raises(_path.PathError):
        _path.apply({"hypervisors": []}, "hypervisors", [])


def test_hypervisor_for(tmp_path):
    from autohotfix.config.access import hypervisor_for

    cfg = load(tmp_path, full())
    g, c = hypervisor_for(cfg, "web1")
    assert (g.vmid, c.id) == (101, "lab")
    assert hypervisor_for(cfg, "web2") is None


@pytest.mark.parametrize(
    "url", ["https://[2001:db8::1]:8006", "https://[2001:db8::1]", "https://192.0.2.5:443"]
)
def test_url_ip_literals_accepted(tmp_path, url):
    d = full()
    _conn(d, "lab")["url"] = url
    assert load(tmp_path, d).hypervisors[0].url == url
