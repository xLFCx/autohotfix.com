# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Scan planning (decision 0052 rule 1)."""

import json

import pytest

from autohotfix.discover import cidr
from autohotfix.discover.scan import DidNotRun, probe_all
from autohotfix.localrun import FakeLocalRunner
from autohotfix.target.runner import Result


def test_scan_over_limit_sends_nothing():
    """decision 0052: a /19 is refused at planning, so the prober gets nothing to connect to."""
    calls = []

    def connect(a, p, t):
        calls.append(a)
        raise AssertionError("must not connect")

    planned: list[str] = []
    with pytest.raises(cidr.ScanTooLarge) as ei:
        planned = cidr.plan(["198.51.100.0/19"], [])
    assert str(ei.value) == "scan too large: 8190 addresses, limit 4096"
    assert planned == []
    assert probe_all(planned, connect) == {}
    assert calls == []


def test_limit_boundary_4096_allowed_4097_refused():
    assert len(cidr.plan(["198.51.100.0/20", "203.0.113.0/30"], [])) == 4096
    with pytest.raises(cidr.ScanTooLarge) as ei:
        cidr.plan(["198.51.100.0/20", "203.0.113.0/30", "192.0.2.9/32"], [])
    assert ei.value.n == 4097


def test_own_subnets_count_toward_the_limit():
    with pytest.raises(cidr.ScanTooLarge) as ei:
        cidr.plan(["198.51.100.0/21"], ["203.0.113.0/21", "192.0.2.0/24"])
    assert ei.value.n == 2 * 2046 + 254  # the true total, not the point it tripped
    assert len(cidr.plan(["198.51.100.0/22"], ["203.0.113.0/22"])) == 2 * 1022


def test_duplicates_are_removed_before_the_limit():
    got = cidr.plan(["192.0.2.0/24", "192.0.2.0/25"], ["192.0.2.0/24"])
    assert len(got) == 254


def test_slash30_probes_two():
    assert cidr.plan(["192.0.2.4/30"], []) == ["192.0.2.5", "192.0.2.6"]


def test_slash31_and_32_keep_all_addresses():
    assert cidr.plan(["192.0.2.4/31", "192.0.2.9/32"], []) == [
        "192.0.2.4",
        "192.0.2.5",
        "192.0.2.9",
    ]


@pytest.mark.parametrize("bad", ["2001:db8::/64", "nope", "192.0.2.0/33"])
def test_ipv6_and_garbage_refused(bad):
    with pytest.raises(ValueError):
        cidr.plan([bad], [])


def _ip(doc):
    return FakeLocalRunner([(["ip", "-j", "-4", "addr"], Result(0, json.dumps(doc).encode(), b""))])


def test_link_local_own_subnet_skipped():
    doc = [
        {"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}]},
        {
            "ifname": "eth0",
            "addr_info": [
                {"family": "inet", "local": "192.0.2.10", "prefixlen": 24},
                {"family": "inet", "local": "169.254.3.4", "prefixlen": 16},
            ],
        },
        {"ifname": "eth1", "addr_info": [{"family": "inet", "local": "127.0.1.1", "prefixlen": 8}]},
    ]
    lr = _ip(doc)
    assert cidr.own_subnets(lr) == ["192.0.2.0/24"]
    lr.assert_done()


def test_own_subnets_failure_is_did_not_run():
    for r in (Result(127, b"", b"ip: not found"), Result(0, b"not json", b"")):
        with pytest.raises(DidNotRun):
            cidr.own_subnets(FakeLocalRunner([(["ip", "-j", "-4", "addr"], r)]))
