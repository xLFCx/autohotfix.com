# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Host-name and Origin checks for the board (decisions 0067 r7, 0077 r4)."""

from __future__ import annotations

import hmac
import ipaddress
import re

_HOST_RE = re.compile(r"\A(127\.0\.0\.1|localhost|\[::1\])(?::([1-9][0-9]{0,4}))?\Z")
# 0077 r4: a DNS name or IPv4 literal, or an IPv6 literal in brackets; an optional port.
_FRONT_RE = re.compile(r"\A(?:\[([0-9A-Fa-f:.]+)\]|([A-Za-z0-9.-]+))(?::([1-9][0-9]{0,4}))?\Z")


def _host_ok(environ: dict) -> bool:
    """0067 r7: only loopback Host names, or a DNS-rebinding page passes the Origin check."""
    m = _HOST_RE.match(environ.get("HTTP_HOST", ""))
    return bool(m) and (m.group(2) is None or int(m.group(2)) <= 65535)


def _addr(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def front_host_ok(host: str | None, names: tuple[str, ...]) -> bool:
    """0077 r4: a front request's Host names one of the certificate's names or addresses. DNS
    names compare case-insensitively; an IPv4 literal as an address; IPv6 only in brackets, as
    an address; an optional `:port` 1-65535. Anything else, and no Host, is False."""
    m = _FRONT_RE.match(host or "")
    if m is None or (m.group(3) is not None and int(m.group(3)) > 65535):
        return False
    v6, plain = m.group(1), m.group(2)
    if v6 is not None:
        want = _addr(v6)
        if not isinstance(want, ipaddress.IPv6Address):
            return False
    else:
        want = _addr(plain)
        if want is None:  # a DNS name: never an address, compared case-insensitively
            return any(_addr(n) is None and n.lower() == plain.lower() for n in names)
        if not isinstance(want, ipaddress.IPv4Address):
            return False
    return any(_addr(n) == want for n in names)


def _origin_ok(environ: dict, scheme: str) -> bool:
    """0067 r5 (amended by 0077 r4): an Origin present equals `<scheme>://<Host>` exactly."""
    origin = environ.get("HTTP_ORIGIN")
    if origin is None:
        return True
    own = f"{scheme}://{environ['HTTP_HOST']}"
    return hmac.compare_digest(origin.encode("utf-8", "replace"), own.encode())
