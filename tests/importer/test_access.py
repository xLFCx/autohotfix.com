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
