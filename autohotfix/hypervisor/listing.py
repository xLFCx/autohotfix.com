# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Guests a hypervisor reports, and the pure match of a host to exactly one of them (0055).

Listing is read-only. A match needs evidence a person can check: a MAC both sides report, or a
guest-agent IP equal to the host's address. A name is never evidence.
"""

import ipaddress
import re
from dataclasses import dataclass

from autohotfix.config.addr import canonical
from autohotfix.hypervisor.base import HvFailed
from autohotfix.hypervisor.plan import norm_mac


@dataclass(frozen=True)
class GuestListing:
    kind: str
    conn: str  # the `hypervisors[].id` it was listed from
    ref: dict  # exactly the 0050 r3 fields: proxmox {vmid, node, guest_type}; vmware/hyperv {vm}
    name: str
    macs: frozenset[str]  # normalised lowercase with colons
    agent_ips: frozenset[str]  # canonical form
    running: bool


class GuestList(tuple):
    """The guests, as a plain tuple, plus `skipped`: one reason per guest left out (0055 rule 4)."""

    skipped: tuple[str, ...]

    def __new__(cls, guests=(), skipped: tuple[str, ...] = ()):
        self = super().__new__(cls, guests)
        self.skipped = tuple(skipped)
        return self


@dataclass(frozen=True)
class Match:
    guest: GuestListing | None
    why: str


_ZERO = "00:00:00:00:00:00"
_CTRL = re.compile(r"[\x00-\x1f\x7f]")


def clean_name(name: object, limit: int = 64) -> str:
    """A hypervisor-supplied name made safe to show: no control characters, at most `limit`."""
    return _CTRL.sub("", str(name))[:limit]


def clean_macs(macs: object) -> frozenset[str]:
    """Normalised MACs; anything unreadable and the all-zero placeholder are dropped."""
    seq = macs if isinstance(macs, (list, set, frozenset, tuple)) else ()
    out = {norm_mac(m) for m in seq if isinstance(m, str)}
    return frozenset(m for m in out if m and m != _ZERO)


def clean_ips(ips: object) -> frozenset[str]:
    """Canonical text of every value that parses as an IP address (a %scope suffix is dropped)."""
    out = set()
    for i in ips if isinstance(ips, (list, set, frozenset, tuple)) else ():
        if not isinstance(i, str):
            continue
        try:
            ipaddress.ip_address(i.strip().split("%")[0])
        except ValueError:
            continue
        out.add(canonical(i.strip().split("%")[0]))
    return frozenset(out)


def all_skipped(guests: list, skipped: list) -> None:
    """Rows were seen and every one failed: that is a failed read, never "no guests"."""
    if skipped and not guests:
        raise HvFailed("every guest's details failed to read")


def match(addr: str, host_macs: frozenset[str], guests: tuple[GuestListing, ...]) -> Match:
    """Exactly one guest sharing a MAC with the host or reporting its address, else no guest."""
    mine = clean_macs(host_macs)
    ip = canonical(addr)
    hits: list[tuple[GuestListing, str]] = []
    for g in guests:
        common = sorted(mine & clean_macs(g.macs))
        if common:
            hits.append((g, f"mac {common[0]}"))
        elif ip in clean_ips(g.agent_ips):
            hits.append((g, f"agent ip {ip}"))
    if len(hits) == 1:
        return Match(hits[0][0], hits[0][1])
    if not hits:
        return Match(None, "no guest matched")
    return Match(
        None, "several guests match: " + ", ".join(sorted(clean_name(g.name) for g, _ in hits))
    )
