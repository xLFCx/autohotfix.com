# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Whole-host proposal paths (decision 0053 r7: import proposes a whole host)."""

import pytest

from autohotfix.config import _path


def doc():
    return {"hosts": [{"id": "h_1a2b3c4d", "addr": "192.0.2.10"}], "units": []}


def test_insert_whole_host():
    d = doc()
    new = {"id": "h_5e6f7a8b", "addr": "192.0.2.11"}
    assert _path.apply(d, "hosts[h_5e6f7a8b]", new) is None
    assert d["hosts"][-1] == new and len(d["hosts"]) == 2


def test_replace_whole_host_returns_old():
    d = doc()
    d["hosts"].append({"id": "h_5e6f7a8b", "addr": "192.0.2.11"})
    new = {"id": "h_1a2b3c4d", "addr": "192.0.2.99"}
    old = _path.apply(d, "hosts[h_1a2b3c4d]", new)
    assert old == {"id": "h_1a2b3c4d", "addr": "192.0.2.10"}
    assert d["hosts"][0] == new and d["hosts"][1]["id"] == "h_5e6f7a8b"


def test_insert_value_id_must_equal_selector():
    d = doc()
    with pytest.raises(_path.PathError):
        _path.apply(d, "hosts[h_5e6f7a8b]", {"id": "h_other000"})
    with pytest.raises(_path.PathError):
        _path.apply(d, "hosts[h_5e6f7a8b]", "not a dict")
    assert len(d["hosts"]) == 1


def test_final_selector_only_on_hosts():
    d = {"hosts": [{"id": "h_1a2b3c4d", "units": [{"name": "x"}]}]}
    with pytest.raises(_path.PathError):
        _path.apply(d, "hosts[h_1a2b3c4d].units[x]", {"name": "x"})


CONN = {"id": "lab", "kind": "proxmox", "url": "https://pve1.example:8006",
        "token_id": "autohotfix@pve!nets", "tls_fingerprint": "ab" * 32}  # fmt: skip


def test_insert_whole_hypervisor_connection():
    """decision 0060 r2: `hypervisors[<id>]` inserts the whole connection."""
    d = doc()
    assert _path.apply(d, "hypervisors[lab]", CONN) is None
    assert d["hypervisors"] == [CONN]


def test_replace_hypervisor_connection_by_id():
    """decision 0060 r2: `hypervisors[<id>]` replaces the one with that id, in place."""
    d = doc() | {"hypervisors": [{"id": "other"}, dict(CONN)]}
    new = CONN | {"url": "https://pve2.example:8006"}
    assert _path.apply(d, "hypervisors[lab]", new) == CONN
    assert d["hypervisors"] == [{"id": "other"}, new]


def test_hypervisor_value_id_must_equal_selector():
    d = doc()
    with pytest.raises(_path.PathError):
        _path.apply(d, "hypervisors[lab]", CONN | {"id": "x"})
    assert "hypervisors" not in d


def test_bare_hypervisors_still_forbidden():
    """decision 0060 r2: `hypervisors` stays forbidden without a selector."""
    with pytest.raises(_path.PathError, match="hypervisors"):
        _path.apply(doc(), "hypervisors", [CONN])
