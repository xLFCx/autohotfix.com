# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Which client a FRONT request came from, for the per-client throttle (decisions 0067 r3,
0077 r2 r6 as amended 2026-12-05; launch review r1 / r9 I2).

nginx sets `X-Real-IP` from `$remote_addr` (the TCP peer) in every location that proxies, which
replaces any value the client sent (`nginx_conf.render`). The board trusts it ONLY on a front
request, i.e. one the board's own unix-socket handler marked (`FRONT_KEY is True`, 0077 r3); a
tunnel request never reads it. A client is its full address, IPv4 or IPv6 (/128); an IPv4-mapped
IPv6 address is its IPv4 address. Not the /64: every SLAAC host on a LAN shares one /64, so a /64
bucket let a neighbour lock the admin out again (fix round 1, ruling P27-1). A host that churns
privacy addresses is a many-address client, bounded as `auth` describes. A missing or
garbled header on the front is the one shared `UNKNOWN` bucket: it fails closed for that bucket
only. The key returned here is still an address in text; `auth.Sessions` keeps only a keyed
digest of it, and nothing logs it.
"""

from __future__ import annotations

import ipaddress

from autohotfix.board.serve import FRONT_KEY

HEADER = "X-Real-IP"
ENVIRON_KEY = "HTTP_X_REAL_IP"
UNKNOWN = "unknown"
_MAX = 64  # longer than any address text nginx writes for $remote_addr


def parse(value: object) -> str:
    """`4:<address>` or `6:<all 128 bits, hex>`, else UNKNOWN. Exact text only: no spaces, no
    list, no prefix length, no zone id (`%`: UNKNOWN)."""
    if not isinstance(value, str) or not value or len(value) > _MAX or not value.isascii():
        return UNKNOWN
    if not all(c in "0123456789abcdefABCDEF.:" for c in value):
        return UNKNOWN
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return UNKNOWN
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if isinstance(addr, ipaddress.IPv4Address):
        return f"4:{addr}"
    return f"6:{int(addr):032x}"


def client_of(environ: dict) -> str | None:
    """The client key of a front request; None for a tunnel request (its one window, 0077 r6)."""
    if environ.get(FRONT_KEY) is not True:
        return None
    return parse(environ.get(ENVIRON_KEY))
