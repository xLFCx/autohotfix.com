# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Guests a hypervisor reports, and the pure match of a host to exactly one of them (0055).

Listing is read-only. A match needs evidence a person can check: a MAC both sides report, or a
guest-agent IP equal to the host's address. A name is never evidence.
"""

from dataclasses import dataclass

from autohotfix.config.addr import canonical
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


def clean_macs(macs: object) -> frozenset[str]:
    """Normalised MACs; anything unreadable and the all-zero placeholder are dropped."""
    out = (
        {norm_mac(m) for m in macs if isinstance(m, str)}
        if isinstance(macs, (list, set, frozenset, tuple))
        else set()
    )
    return frozenset(m for m in out if m and m != "00:00:00:00:00:00")


def clean_ips(ips: object) -> frozenset[str]:
    seen = ips if isinstance(ips, (list, set, frozenset, tuple)) else ()
    return frozenset(canonical(i.strip()) for i in seen if isinstance(i, str) and i.strip())


def match(addr: str, host_macs: frozenset[str], guests: tuple[GuestListing, ...]) -> Match:
    """Exactly one guest sharing a MAC with the host or reporting its address, else no guest."""
    mine = {m for m in map(norm_mac, host_macs) if m}
    ip = canonical(addr)
    hits: list[tuple[GuestListing, str]] = []
    for g in guests:
        common = sorted(mine & {m for m in map(norm_mac, g.macs) if m})
        if common:
            hits.append((g, f"mac {common[0]}"))
        elif ip in {canonical(i) for i in g.agent_ips}:
            hits.append((g, f"agent ip {ip}"))
    if len(hits) == 1:
        return Match(hits[0][0], hits[0][1])
    if not hits:
        return Match(None, "no guest matched")
    return Match(None, "several guests match: " + ", ".join(sorted(g.name for g, _ in hits)))
