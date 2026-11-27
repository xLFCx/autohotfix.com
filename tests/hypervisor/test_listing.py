# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Matching a host to one hypervisor guest, and listing over a pinned TLS (decision 0055)."""

from autohotfix.config.model import HypervisorConn
from autohotfix.hypervisor.listing import GuestListing, match
from autohotfix.hypervisor.proxmox import ProxmoxBackend
from autohotfix.hypervisor.proxmox_api import PveApi
from tests.hypervisor.test_https import FakeConn, make

M1, M2 = "02:00:00:00:01:01", "02:00:00:00:01:02"


def g(name, vmid, macs=(), ips=()):
    return GuestListing(
        "proxmox",
        "pve1",
        {"vmid": vmid, "node": "pve1", "guest_type": "qemu"},
        name,
        frozenset(macs),
        frozenset(ips),
        True,
    )


def test_match_one_mac():
    guests = (g("web1", 101, [M1]), g("db1", 102, [M2]))
    m = match("192.0.2.10", frozenset({"02-00-00-00-01-01"}), guests)
    assert m.guest is guests[0] and m.why == f"mac {M1}"


def test_match_two_guests_same_mac_is_ambiguous():
    m = match("192.0.2.10", frozenset({M1}), (g("web1", 101, [M1]), g("db1", 102, [M1])))
    assert m.guest is None and m.why == "several guests match: db1, web1"


def test_match_agent_ip_only():
    guests = (g("web1", 101, [M2], ["192.0.2.10"]), g("db1", 102, [M2]))
    m = match("::ffff:192.0.2.10", frozenset({M1}), guests)
    assert m.guest is guests[0] and m.why == "agent ip 192.0.2.10"


def test_match_none():
    m = match("192.0.2.10", frozenset({M1}), (g("web1", 101, [M2], ["192.0.2.11"]),))
    assert m.guest is None and m.why == "no guest matched"
    assert match("192.0.2.10", frozenset(), ()).why == "no guest matched"


def test_match_one_guest_by_mac_and_ip_is_still_one():
    guests = (g("web1", 101, [M1], ["192.0.2.10"]),)
    assert match("192.0.2.10", frozenset({M1}), guests).guest is guests[0]


def test_list_guests_tls_mismatch_sends_nothing():
    """decision 0050 rule 5: a wrong certificate fails the listing before any request byte."""
    import pytest

    from autohotfix.hypervisor.base import HvFailed

    c = FakeConn(der=b"other")
    conn = HypervisorConn("pve1", "proxmox", "https://pve1.example:8006", "root@pam!ahf",
                          None, None, None, b"\x00" * 32)  # fmt: skip
    be = ProxmoxBackend(PveApi(conn, "tok-secret", make(c)), conn_id="pve1")
    with pytest.raises(HvFailed, match="does not match the pinned fingerprint"):
        be.list_guests()
    assert c.requests == []


# --- fix round 1 -------------------------------------------------------------------------------


def test_clean_ips_keeps_only_ip_addresses():
    from autohotfix.hypervisor.listing import clean_ips

    got = clean_ips(["web1.example", "garbage", "192.0.2.10", "2001:DB8::1%eth0", " ", ""])
    assert got == {"192.0.2.10", "2001:db8::1"}
    guest = g("web1", 101, [], clean_ips(["web1.example"]))
    assert match("web1.example", frozenset(), (guest,)).why == "no guest matched"


def test_zero_mac_is_never_evidence():
    zero = "00:00:00:00:00:00"
    guests = (g("a", 101, [zero]), g("b", 102, [zero]))
    assert match("192.0.2.10", frozenset({zero, "000000000000"}), guests).why == "no guest matched"


def test_names_are_cleaned_and_capped():
    from autohotfix.hypervisor.listing import clean_name

    nasty = "web\x1b[31m" + "x" * 200 + "\x7f"
    out = clean_name(nasty)
    assert len(out) == 64 and not any(ord(c) < 0x20 or ord(c) == 0x7F for c in out)
    guests = (g(clean_name(nasty), 101, [M1]), g("db1", 102, [M1]))
    why = match("192.0.2.10", frozenset({M1}), guests).why
    assert "\x1b" not in why and len(why) < 200
