# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Host and hypervisor ids that contain an address (decision 0072 r7).

The /setup mask hides addresses on /setup only; other pages show ids as written, so an id that
embeds an address leaks it. This names those ids so the board can warn at start.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from autohotfix.config.addr import canonical

EMBEDDED = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")  # an id may hold an address anywhere
MIN_OWN = 3  # a shorter own address ("ab") would match too many ids to mean anything


def _url_host(url) -> str | None:
    try:
        return urlsplit(url).hostname if isinstance(url, str) and url else None
    except ValueError:  # a malformed url (unbalanced bracket) is no address
        return None


def _own(item) -> list[str]:
    out = []
    addr = getattr(item, "addr", None)
    if isinstance(addr, str) and addr:
        out.append(canonical(addr))
    host = _url_host(getattr(item, "url", None))
    if host:
        out.append(host.lower())
    return out


def _named(item) -> bool:
    ident = getattr(item, "id", None)
    if not isinstance(ident, str) or not ident:
        return False
    low = ident.lower()
    if EMBEDDED.search(low):
        return True
    return any(len(a) >= MIN_OWN and a != low and a in low for a in _own(item))


def address_named(cfg) -> list[str]:
    """Sorted, de-duplicated ids of hosts and hypervisors whose id contains an address."""
    items = [*(getattr(cfg, "hosts", None) or ()), *(getattr(cfg, "hypervisors", None) or ())]
    return sorted({i.id for i in items if _named(i)})


def own_addresses(cfg, ids) -> list[str]:
    """The own addresses (host addr, hypervisor addr and url host) of the items named `ids`;
    every item's when `ids` is None."""
    want = None if ids is None else set(ids)
    items = [*(getattr(cfg, "hosts", None) or ()), *(getattr(cfg, "hypervisors", None) or ())]
    return sorted(
        {a for i in items if want is None or getattr(i, "id", None) in want for a in _own(i)}
    )
