# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The target's MACs for the identity proof (decision 0048 rule 1)."""

import pytest

from autohotfix.hypervisor.base import HvFailed
from autohotfix.hypervisor.identity import target_macs
from autohotfix.target.runner import FakeRunner, Result

ARGV = ["ip", "-o", "link"]
LO = "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\\    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
ETH0 = "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP mode DEFAULT group default qlen 1000\\    link/ether AA:BB:CC:DD:EE:01 brd ff:ff:ff:ff:ff:ff\n"
ETH1 = "3: eth1: <BROADCAST,MULTICAST> mtu 1500 qdisc noop state DOWN mode DEFAULT group default qlen 1000\\    link/ether aa:bb:cc:dd:ee:02 brd ff:ff:ff:ff:ff:ff altname enp0s4\n"
ZERO = "4: bond0: <NOARP> mtu 1500 qdisc noop state DOWN mode DEFAULT group default qlen 1000\\    link/ether 00:00:00:00:00:00 brd ff:ff:ff:ff:ff:ff\n"
TUN = "5: wg0: <POINTOPOINT,NOARP,UP> mtu 1420 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\\    link/none\n"


def _run(res):
    r = FakeRunner([(ARGV, None, res)])
    return target_macs(r)


def _ok(text):
    return Result(0, text.encode(), b"")


def test_target_macs_parsing():
    """decision 0048 rule 1: lowercase, loopback/tunnel/all-zero ignored."""
    assert _run(_ok(LO + ETH0 + ETH1 + ZERO + TUN)) == frozenset(
        {"aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"}
    )


@pytest.mark.parametrize(
    "res",
    [
        Result(1, b"", b"boom"),
        Result(0, ETH0.encode(), b"", timed_out=True),
        Result(0, ETH0.encode(), b"", overflow=True),
        _ok(""),
        _ok(LO + TUN),
        _ok("garbage line\n"),
        _ok(ETH0 + "9: x: <UP>\\    link/ether nothex brd ff\n"),
    ],
)
def test_target_macs_failure_is_hvfailed_never_empty(res):
    """decisions 0021, 0048: a probe failure is did_not_run, not an empty answer."""
    with pytest.raises(HvFailed):
        _run(res)
