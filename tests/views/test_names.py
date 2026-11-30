# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Ids that contain an address (decision 0072 r7)."""

from __future__ import annotations

from types import SimpleNamespace as NS

from autohotfix.views.names import address_named


def _cfg(hosts=(), hvs=()):
    return NS(
        hosts=[NS(id=i, addr=a) for i, a in hosts],
        hypervisors=[NS(id=i, addr=None, url=u) for i, u in hvs],
    )


def _flagged(i, a):
    return address_named(_cfg(hosts=[(i, a)]))


def test_own_address_in_id():
    assert _flagged("h-192.0.2.10", "192.0.2.10") == ["h-192.0.2.10"]


def test_any_dotted_quad():
    assert _flagged("web-198.51.100.7", "192.0.2.11") == ["web-198.51.100.7"]


def test_plain_ids_not_flagged():
    assert _flagged("web1", "192.0.2.10") == []
    assert _flagged("Web1-Box", "web1-box.example") == []


def test_own_name_case_insensitive():
    assert _flagged("db-WEB1", "web1") == ["db-WEB1"]


def test_short_own_address_not_flagged():
    assert _flagged("ab-web", "ab") == []
    assert _flagged("abc-web", "abc") == ["abc-web"]


def test_hypervisors():
    cfg = _cfg(hvs=[("pve-192.0.2.5", "https://x.example:8006"),
                    ("pve-node.example", "https://node.example:8006")])  # fmt: skip
    assert address_named(cfg) == ["pve-192.0.2.5", "pve-node.example"]


def test_hypervisor_own_addr_in_id():
    cfg = NS(hosts=[], hypervisors=[NS(id="hv-host9.example", addr="host9.example", url=None)])
    assert address_named(cfg) == ["hv-host9.example"]


def test_malformed_url_no_exception_no_flag():
    assert address_named(_cfg(hvs=[("pve1", "http://[::1")])) == []


def test_sorted_and_deduplicated():
    cfg = _cfg(hosts=[("z-192.0.2.1", "x"), ("a-192.0.2.2", "x")], hvs=[("z-192.0.2.1", None)])
    assert address_named(cfg) == ["a-192.0.2.2", "z-192.0.2.1"]


def test_unbounded_quad_like_the_mask():
    assert _flagged("a1234.5.6.7", "x") == ["a1234.5.6.7"]
    assert _flagged("x1.2.3.4567", "x") == ["x1.2.3.4567"]
    assert _flagged("h192.0.2.10x1", "x") == ["h192.0.2.10x1"]
