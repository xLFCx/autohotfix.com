# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Canonical address form, so one machine cannot be listed twice under two spellings."""

from __future__ import annotations

import ipaddress


def canonical(addr: str) -> str:
    """An IP's compressed text (IPv4-mapped IPv6 reduced to the IPv4); a hostname lowercased."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return addr.lower()
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return str(ip.ipv4_mapped)
    return str(ip)
