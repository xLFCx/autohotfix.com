# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Which imported hosts no longer accept the appliance's key (launch review B3)."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from autohotfix.importer import access
from autohotfix.state.controls import ControlUnreadable
from autohotfix.state.init import init_state
from autohotfix.state.store import Store
from autohotfix.target.runner import Result

H1, H2, H3 = "h_00000001", "h_00000002", "h_00000003"


def _cfg(*ids):
    return SimpleNamespace(hosts=[SimpleNamespace(id=i, addr=f"192.0.2.{n}") for n, i in
                                  enumerate(ids, 10)])  # fmt: skip


@pytest.fixture
def store(tmp_path):
    init_state(tmp_path / "s.db", "test", tmp_path / "cfg")
    s = Store(tmp_path / "s.db")
    yield s
    s.close()


def _imp(s, host, frm, kind=access.IMPORTED):
    s.ledger_append(kind, host, {"host": host, "addr": "192.0.2.10", "from_addr": frm})


def test_hosts_imported_from_an_address_the_appliance_no_longer_has(store):
    _imp(store, H1, "192.0.2.5")
    _imp(store, H2, "192.0.2.6")
    got = access.mismatched(_cfg(H1, H2, H3), store, {"192.0.2.6"})
    assert [(m.host, m.from_addr) for m in got] == [(H1, "192.0.2.5")]  # H3: no row, not named


def test_a_rekey_row_replaces_the_import_row(store):
    _imp(store, H1, "192.0.2.5")
    _imp(store, H1, "192.0.2.6", access.REKEYED)
    assert access.mismatched(_cfg(H1), store, {"192.0.2.6"}) == []
    assert [m.host for m in access.mismatched(_cfg(H1), store, {"192.0.2.5"})] == [H1]


def test_only_live_config_hosts_and_canonical_compare(store):
    _imp(store, H1, "::ffff:192.0.2.5")
    _imp(store, H2, "2001:DB8::1")
    assert access.mismatched(_cfg(H1, H2), store, {"192.0.2.5", "2001:db8::1"}) == []
    assert access.mismatched(_cfg(), store, set()) == []


def test_a_malformed_row_is_control_unreadable(store):
    store.ledger_append(access.IMPORTED, H1, {"host": H1})
    with pytest.raises(ControlUnreadable):
        access.mismatched(_cfg(H1), store, set())


class _LR:
    def __init__(self, v4=None, v6=None, rc=0):
        self.v4, self.v6, self.rc = v4 or [], v6 or [], rc

    def run(self, argv, **kw):
        fam, addrs = ("inet", self.v4) if "-4" in argv else ("inet6", self.v6)
        info = [{"family": fam, "local": a, "prefixlen": 24, "scope": "global"} for a in addrs]
        out = json.dumps([{"ifname": "lo", "addr_info": []}, {"ifname": "eth0", "addr_info": info}])
        return Result(self.rc, out.encode(), b"")


def test_own_addresses_v4_and_global_v6():
    got = access.own_addresses(_LR(["192.0.2.7"], ["2001:db8::7"]))
    assert got == {"192.0.2.7", "2001:db8::7"}


def test_own_addresses_unreadable_is_cannot_read():
    with pytest.raises(access.CannotRead):
        access.own_addresses(_LR(rc=1))


# ------------------------------------------------ fix round 1 (P27-2) I1: NAT


def _imp2(s, host, frm, app, kind=access.IMPORTED):
    p = {"host": host, "addr": "192.0.2.10", "from_addr": frm}
    s.ledger_append(kind, host, p if app is ... else p | {"appliance_addr": app})


def test_nat_rows_are_never_named_and_show_through_nat(store):
    """I1: from_addr != appliance_addr means the host sees the appliance through NAT: the
    appliance cannot tell whether it still works, so it is not named cut off."""
    _imp2(store, H1, "198.51.100.7", "203.0.113.9")  # NAT
    _imp2(store, H2, "192.0.2.5", "192.0.2.5")  # direct, address gone
    _imp2(store, H3, "192.0.2.6", ...)  # legacy row: today's check
    got = access.mismatched(_cfg(H1, H2, H3), store, {"192.0.2.99"})
    assert [m.host for m in got] == [H2, H3]
    rows = access.recorded(store)
    assert access.state(rows[H1], {"192.0.2.99"}) == "nat"
    assert access.state(rows[H2], {"192.0.2.5"}) == "ok"
    assert access.state(rows[H2], {"192.0.2.99"}) == "cut"


def test_a_bad_appliance_addr_is_control_unreadable(store):
    _imp2(store, H1, "192.0.2.5", 7)
    with pytest.raises(ControlUnreadable):
        access.recorded(store)


def test_route_source_reads_prefsrc():
    class R:
        def __init__(self, out, rc=0):
            self.out, self.rc, self.argv = out, rc, None

        def run(self, argv, **kw):
            self.argv = argv
            return Result(self.rc, self.out, b"")

    r = R(b'[{"dst":"192.0.2.10","dev":"eth0","prefsrc":"192.0.2.7","flags":[]}]')
    assert access.route_source(r, "192.0.2.10") == "192.0.2.7"
    assert r.argv == ["ip", "-j", "route", "get", "192.0.2.10"]
    for bad in (R(b"", 1), R(b"not json"), R(b"[]"), R(b'[{"prefsrc":"x"}]')):
        assert access.route_source(bad, "192.0.2.10") is None
