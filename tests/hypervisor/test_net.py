# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""take_net: re-check, then take through any backend (decision 0048)."""

from datetime import UTC, datetime, timedelta, timezone

import pytest

from autohotfix.config.model import Hypervisor
from autohotfix.hypervisor.base import Capacity, GuestFacts, HvFailed, NetFailed, NetTaken
from autohotfix.hypervisor.names import valid_snapshot_name
from autohotfix.hypervisor.net import snapshot_name, take_net
from autohotfix.hypervisor.plan import NetPlan

GIB = 1024**3
MAC = "aa:bb:cc:dd:ee:01"
NOW = datetime(2026, 11, 26, 10, 30, tzinfo=UTC)
HV = Hypervisor("proxmox", "c1", 101, "pve1.example", "qemu", "snapshot", "pbs1", None)
PLAN = NetPlan("snapshot", True, "")
TAKEN = NetTaken("snapshot", "n", "pve1.example", False)


def facts(free=10 * GIB, macs=(MAC,)):
    cap = Capacity("local-zfs", free, 2 * GIB, True, "")
    return GuestFacts("101", "pve1.example", True, frozenset(macs), (cap,), None)


class Fake:
    kind = "proxmox"
    supports = frozenset({"snapshot", "backup"})

    def __init__(self, guest=None, result=TAKEN, err=None):
        self._guest, self.result, self.err = guest or facts(), result, err
        self.takes = []
        self.calls = []  # every method call, in order

    def intent(self, hv, kind, name, description, guest):
        self.calls.append("intent")
        return NetTaken(kind, name, guest.where, True)

    def guest(self, hv):
        if isinstance(self._guest, Exception):
            raise self._guest
        return self._guest

    def take(self, hv, kind, name, description, sleep, clock):
        self.calls.append("take")
        self.takes.append((kind, name, description))
        if self.err:
            raise self.err
        return self.result


def go(be, plan=PLAN, tag="run-1", now=NOW):
    return take_net(
        be, HV, plan, tag, now, frozenset({MAC}), lambda s: None, lambda: 0.0, host_id="web1"
    )


def test_snapshot_name_shape_and_length():
    n = snapshot_name("run-1", NOW)
    assert (
        n.startswith("autohotfix-20261126-1030-") and len(n) == len("autohotfix-20261126-1030-") + 8
    )
    assert valid_snapshot_name(n) == n
    local = NOW.astimezone(timezone(timedelta(hours=-8)))
    assert snapshot_name("run-1", local) == n
    assert snapshot_name("run-2", NOW) != n
    with pytest.raises(ValueError):
        snapshot_name("run-1", datetime(2026, 11, 26, 10, 30))


def test_space_recheck_refuses_before_take():
    be = Fake(guest=facts(free=GIB))
    with pytest.raises(NetFailed) as e:
        go(be)
    assert "not enough space" in e.value.why and e.value.taken is None and be.takes == []


def test_identity_recheck_refuses_before_take():
    be = Fake(guest=facts(macs=("aa:bb:cc:dd:ee:99",)))
    with pytest.raises(NetFailed) as e:
        go(be)
    assert "does not match host web1" in e.value.why and be.takes == []


def test_guest_failure_is_net_failed_without_take():
    be = Fake(guest=HvFailed("api down"))
    with pytest.raises(NetFailed) as e:
        go(be)
    assert e.value.why == "api down" and e.value.taken is None and be.takes == []


def test_none_plan_makes_no_call():
    be = Fake(guest=HvFailed("must not be read"))
    assert go(be, plan=NetPlan("none", True, "")) is None and be.takes == []


def test_take_passes_name_and_description():
    be = Fake()
    assert go(be) == TAKEN
    kind, name, desc = be.takes[0]
    assert kind == "snapshot" and name == snapshot_name("run-1", NOW)
    assert desc == "autohotfix run-1"


@pytest.mark.parametrize("tag", ["", "a b", "../x", "{{x}}", "x" * 42, "-x"])
def test_bad_tag_refused_before_any_backend_call(tag):
    be = Fake(guest=HvFailed("must not be read"))
    with pytest.raises(NetFailed) as e:
        go(be, tag=tag)
    assert e.value.taken is None and be.takes == []


def test_naive_now_refused_before_take():
    be = Fake()
    with pytest.raises(NetFailed):
        go(be, now=datetime(2026, 11, 26, 10, 30))
    assert be.takes == []


def test_timeout_incomplete_propagates():
    marker = NetTaken("backup", "notes:autohotfix run-1", "pbs1", True)
    err = NetFailed("timed out", marker)
    be = Fake(err=err)
    with pytest.raises(NetFailed) as e:
        go(be)
    assert e.value is err and e.value.taken == marker


def _backup_facts():
    cap = Capacity("pbs1", 10 * GIB, 2 * GIB, True, "")
    return GuestFacts("101", "pve1.example", True, frozenset({MAC}), (), cap)


def test_plan_kind_must_match_fresh_plan_kind():
    """decision 0048: a net other than the one checked is never taken."""
    import dataclasses

    hv_backup = dataclasses.replace(HV, pre_risky="backup")
    for hv, plan in ((hv_backup, PLAN), (HV, NetPlan("backup", True, ""))):
        be = Fake(guest=_backup_facts() if hv is hv_backup else facts())
        with pytest.raises(NetFailed) as e:
            take_net(
                be,
                hv,
                plan,
                "run-1",
                NOW,
                frozenset({MAC}),
                lambda s: None,
                lambda: 0.0,
                host_id="web1",
            )
        assert e.value.why.startswith("net plan changed since planning: ")
        assert e.value.taken is None and be.takes == []


def test_backup_take_passes_kind_and_description():
    import dataclasses

    be = Fake(guest=_backup_facts())
    hv = dataclasses.replace(HV, pre_risky="backup")
    take_net(
        be,
        hv,
        NetPlan("backup", True, ""),
        "run-1",
        NOW,
        frozenset({MAC}),
        lambda s: None,
        lambda: 0.0,
        host_id="web1",
    )
    assert be.takes == [("backup", snapshot_name("run-1", NOW), "autohotfix run-1")]


def test_snapshot_name_hash_is_independent_sha256():
    import hashlib

    h8 = hashlib.sha256(b"run-1").hexdigest()[:8]
    assert snapshot_name("run-1", NOW) == f"autohotfix-20261126-1030-{h8}"


def test_on_intent_gets_the_prediction_right_before_the_take():
    """decision 0048, ruling F: on_intent sees the backend's predicted net (incomplete)
    after the re-checks pass and immediately before the take."""
    be, seen = Fake(), []

    def on_intent(t):
        seen.append((t, list(be.calls)))

    got = take_net(be, HV, PLAN, "run-1", NOW, frozenset({MAC}), lambda s: None, lambda: 0.0,
                   host_id="web1", on_intent=on_intent)  # fmt: skip
    ((t, calls_then),) = seen
    assert calls_then == ["intent"] and be.calls == ["intent", "take"]
    assert t == NetTaken("snapshot", snapshot_name("run-1", NOW), "pve1.example", True)
    assert got == TAKEN


def test_on_intent_failure_is_net_failed_and_nothing_is_taken():
    """decision 0048, ruling F: an intent that cannot be recorded takes nothing."""
    be = Fake()

    def boom(t):
        raise OSError("disk I/O error")

    with pytest.raises(NetFailed) as e:
        take_net(be, HV, PLAN, "run-1", NOW, frozenset({MAC}), lambda s: None, lambda: 0.0,
                 host_id="web1", on_intent=boom)  # fmt: skip
    assert e.value.taken is None and "disk I/O error" in e.value.why and be.takes == []


def test_a_refusal_at_the_recheck_writes_no_intent():
    """decision 0048 (Review Focus 4): space short at the re-check: no intent, no take."""
    be, seen = Fake(guest=facts(free=1 * GIB)), []
    with pytest.raises(NetFailed):
        take_net(be, HV, PLAN, "run-1", NOW, frozenset({MAC}), lambda s: None, lambda: 0.0,
                 host_id="web1", on_intent=seen.append)  # fmt: skip
    assert seen == [] and be.calls == []
