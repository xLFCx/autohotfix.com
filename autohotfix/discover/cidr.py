# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Scan planning: which addresses a discovery scan may touch (decision 0052 rule 1)."""

from __future__ import annotations

import ipaddress
import json

from autohotfix.discover.scan import DidNotRun
from autohotfix.localrun import LocalRunner

LIMIT = 4096


class ScanTooLarge(ValueError):
    def __init__(self, n: int, limit: int = LIMIT) -> None:
        super().__init__(f"scan too large: {n} addresses, limit {limit}")
        self.n = n
        self.limit = limit


def _network(text: str) -> ipaddress.IPv4Network:
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError as e:
        raise ValueError(f"bad CIDR {text!r}: {e}") from None
    if net.version != 4:
        raise ValueError(f"IPv6 is not supported in v1: {text!r}")
    return net


def _hosts(net: ipaddress.IPv4Network) -> int:
    n = net.num_addresses
    return n - 2 if net.prefixlen < 31 else n


def _span(net: ipaddress.IPv4Network) -> tuple[int, int]:
    first, last = int(net.network_address), int(net.broadcast_address)
    return (first + 1, last - 1) if net.prefixlen < 31 else (first, last)


def _count(nets: list[ipaddress.IPv4Network]) -> int:
    """Distinct addresses, by merging intervals (no enumeration of a huge block)."""
    total, end = 0, -1
    for lo, hi in sorted(_span(n) for n in nets):
        lo = max(lo, end + 1)
        if hi >= lo:
            total += hi - lo + 1
            end = hi
    return total


def plan(cidrs: list[str], own: list[str], limit: int = LIMIT) -> list[str]:
    nets = [_network(c) for c in [*cidrs, *own]]
    n = _count(nets)
    if n > limit:
        raise ScanTooLarge(n, limit)
    addrs: set[ipaddress.IPv4Address] = set()
    for net in nets:
        addrs.update(net.hosts() if net.prefixlen < 31 else net)
    return [str(a) for a in sorted(addrs)]


def own_addresses(lr: LocalRunner) -> list[tuple[ipaddress.IPv4Address, int]]:
    """This machine's IPv4 addresses with their prefix lengths, from `ip -j -4 addr`: not `lo`,
    not loopback, not link-local, in the order `ip` lists them. DidNotRun when unreadable."""
    r = lr.run(["ip", "-j", "-4", "addr"], timeout=10.0)
    if r.rc != 0 or r.timed_out or r.overflow:
        raise DidNotRun(f"ip -j -4 addr failed (rc {r.rc})")
    try:
        ifaces = json.loads(r.stdout)
        out: list[tuple[ipaddress.IPv4Address, int]] = []
        for itf in ifaces:
            if itf.get("ifname") == "lo":
                continue
            for a in itf.get("addr_info", []):
                if a.get("family") != "inet":
                    continue
                ip = ipaddress.ip_address(a["local"])
                if ip.is_loopback or ip.is_link_local:
                    continue
                prefixlen = int(a["prefixlen"])
                ipaddress.ip_network(f"{ip}/{prefixlen}", strict=False)  # a bad prefix: unreadable
                out.append((ip, prefixlen))
        return out
    except (ValueError, KeyError, TypeError, AttributeError) as e:
        raise DidNotRun(f"ip -j -4 addr output unreadable: {type(e).__name__}") from None


def own_subnets(lr: LocalRunner) -> list[str]:
    out: list[str] = []
    for ip, prefixlen in own_addresses(lr):
        net = str(ipaddress.ip_network(f"{ip}/{prefixlen}", strict=False))
        if net not in out:
            out.append(net)
    return out
