# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The discovered table (decision 0052 rule 6)."""

from autohotfix.discover.banner import parse
from autohotfix.discover.scan import HostKey, Probe
from autohotfix.state import discovered
from autohotfix.state.store import Store

K1 = HostKey("ecdsa-sha2-nistp256", "SHA256:bbb")
K2 = HostKey("ssh-ed25519", "SHA256:aaa")


def _probe(line=b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n", why=""):
    return Probe(True, True, parse(line), why)


def test_upsert_replaces_by_addr(tmp_path):
    s = Store(tmp_path / "s.db")
    discovered.upsert(s, "192.0.2.5", _probe(), (K1, K2), "02:00:00:00:00:01")
    discovered.upsert(s, "192.0.2.5", Probe(False, False, None, "ConnectionRefusedError"), (), None)
    rows = discovered.all(s)
    assert [r.addr for r in rows] == ["192.0.2.5"]
    assert (rows[0].ssh, rows[0].host_keys, rows[0].mac, rows[0].os_guess) == (
        False, (), None, "unknown",
    )  # fmt: skip
    assert rows[0].why == "ConnectionRefusedError" and not rows[0].supported


def test_roundtrip_keys_order_supported_and_numeric_sort(tmp_path):
    s = Store(tmp_path / "s.db")
    discovered.upsert(s, "192.0.2.10", _probe(), (K1, K2), "02:00:00:00:00:01")
    discovered.upsert(s, "192.0.2.9", _probe(b"SSH-2.0-OpenSSH_8.0 Other\r\n"), (), None)
    got = discovered.get(s, "192.0.2.10")
    assert got.host_keys == (K1, K2) and got.supported and got.os_guess == "debian-12"
    assert got.banner == "OpenSSH_9.2p1 Debian-2+deb12u3" and got.mac == "02:00:00:00:00:01"
    assert discovered.get(s, "192.0.2.99") is None
    nine = discovered.get(s, "192.0.2.9")
    assert not nine.supported and nine.os_guess == "unknown"
    assert [r.addr for r in discovered.all(s)] == ["192.0.2.9", "192.0.2.10"]


def test_banner_is_sanitised_before_storing(tmp_path):
    """The banner is attacker-controlled: no control bytes reach the table or a terminal."""
    s = Store(tmp_path / "s.db")
    p = _probe(b"SSH-2.0-OpenSSH_9.2 \x1b[31mX\x07\r\n")
    discovered.upsert(s, "192.0.2.5", p, (), None)
    b = discovered.get(s, "192.0.2.5").banner
    assert b == "OpenSSH_9.2 ?[31mX?"
    assert all(0x20 <= ord(ch) <= 0x7E for ch in b)
