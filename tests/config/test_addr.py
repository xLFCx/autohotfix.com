# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Canonical address form (decision 0053 r9: an address already in config is refused)."""

import json
from pathlib import Path

import pytest

from autohotfix.config.addr import canonical
from autohotfix.config.load import ConfigError, load_config

FIX = Path(__file__).parent / "fixtures"


def test_ipv4_mapped_equals_ipv4():
    assert canonical("::ffff:192.0.2.10") == "192.0.2.10"


def test_ipv6_compressed():
    assert canonical("2001:0DB8:0:0::0010") == "2001:db8::10"


def test_hostname_case_folds():
    assert canonical("Web1.Example.LAN") == "web1.example.lan"


def test_duplicate_addr_via_mapped_form_is_refused(tmp_path):
    d = json.loads((FIX / "valid_full.json").read_text())
    d["hosts"][0]["addr"] = "192.0.2.10"
    d["hosts"][1]["addr"] = "::ffff:192.0.2.10"
    p = tmp_path / "config.json"
    p.write_text(json.dumps(d))
    p.chmod(0o600)
    with pytest.raises(ConfigError) as ei:
        load_config(p)
    assert "duplicate host addr" in str(ei.value)
