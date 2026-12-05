# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`appliance_address/<host>` (launch review B3, decision 0061 as amended 2026-12-05): a needs-human
alert per imported host whose key line allows only an address this machine no longer has; it is
sent once and repeats only by decision 0063's 23 h rule, and clears after a re-key."""

from __future__ import annotations

from datetime import timedelta
from types import SimpleNamespace

import pytest

from autohotfix.config.model import Ntfy
from autohotfix.importer import access
from autohotfix.notify import alerts as al
from autohotfix.notify import deliver as d
from tests.notify._alert_fx import T0, at

CFG = SimpleNamespace(hosts=(SimpleNamespace(id="h_00000001", addr="192.0.2.10"),
                             SimpleNamespace(id="web2", addr="192.0.2.11")))  # fmt: skip
KEY = "appliance_address/h_00000001"
CH = Ntfy("a", "https://ntfy.example", "t", False, None)


@pytest.fixture
def own(monkeypatch):
    got = {"addrs": frozenset({"192.0.2.99"}), "calls": 0}

    def read():
        got["calls"] += 1
        if isinstance(got["addrs"], Exception):
            raise got["addrs"]
        return got["addrs"]

    monkeypatch.setattr(al, "OWN_ADDRESSES", read)
    return got


def _imported(store, frm="192.0.2.5", kind=access.IMPORTED):
    store.ledger_append(kind, "h_00000001", {"host": "h_00000001", "from_addr": frm})


def _open(store):
    return al.open_alerts(store, CFG, T0 + timedelta(minutes=10))


def test_opens_high_with_host_id_and_no_address(store, own):
    _imported(store)
    a = _open(store)[KEY]
    assert (
        a.priority == "high" and a.title == "autohotfix: address changed, key refused by h_00000001"
    )
    assert "re-key the host on the board" in a.body
    assert "192.0.2" not in a.title + a.body  # 0061 r4: never an address


def test_no_import_record_reads_no_address(store, own):
    assert KEY not in _open(store) and own["calls"] == 0


def test_matching_address_and_rekey_clear_it(store, own):
    _imported(store)
    assert KEY in _open(store)
    _imported(store, "192.0.2.99", access.REKEYED)
    assert KEY not in _open(store)


def test_unreadable_addresses_are_source_failed(store, own):
    _imported(store)
    own["addrs"] = access.CannotRead("cannot read this machine's addresses (DidNotRun)")
    got = _open(store)
    assert KEY not in got and "source_failed/appliance_address" in got


def test_sent_once_then_repeats_only_after_23h(store, own, clock):
    _imported(store)
    alerts = _open(store)

    def due(now):
        return [s for s in d.due(store, (CH,), alerts, now, covered=frozenset())[0]
                if s.key == KEY]  # fmt: skip

    (s,) = due(T0)
    at(clock, 0)
    d.record(store, s, True, "")
    assert due(T0 + timedelta(hours=1)) == []
    assert due(T0 + timedelta(hours=22, minutes=59)) == []
    assert [x.event for x in due(T0 + timedelta(hours=23))] == ["alert"]


def test_ip_without_json_is_one_default_source_failed_not_a_high_alert(store, monkeypatch):
    """M6: an `ip` that cannot answer -j is "cannot tell": source_failed/appliance_address at
    default priority (0061: a failure is an alert, never silence; repeats only by 0063's 23 h),
    never the high per-host alert."""
    from autohotfix.target.runner import Result

    class LR:
        def run(self, argv, **kw):
            return Result(0, b"2: eth0    inet 192.0.2.5/24 scope global eth0\n", b"")

    monkeypatch.setattr(al, "OWN_ADDRESSES", lambda: access.own_addresses(LR()))
    _imported(store)
    got = _open(store)
    assert KEY not in got
    assert got["source_failed/appliance_address"].priority == "default"
