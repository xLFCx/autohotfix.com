# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Whole-host proposal paths: a final hosts[<id>] segment inserts or replaces (decision 0054 r7)."""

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
