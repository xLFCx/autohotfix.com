# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Risky apt with a safety net in `run_once` (engine/_run_net.py, decisions 0048, 0051).
The Env and FakeApt of tests/engine/test_run_apt.py and a FakeBackend; the real plan_net and
take_net. Nothing contacts a host, a hypervisor or the network."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from autohotfix.apt.apply import WriteRefused
from autohotfix.engine._run_net import (
    NO_SECRETS,
    SAFETY_NET,
    SAFETY_NET_INTENT,
    HostNet,
    NetFns,
    take_and_record,
)
from autohotfix.engine._run_plan import HostPlan
from autohotfix.engine.run import exit_code
from autohotfix.hypervisor.base import (
    Capacity,
    GuestFacts,
    GuestMismatch,
    HvFailed,
    NetFailed,
    NetTaken,
)
from autohotfix.hypervisor.plan import NetPlan
from autohotfix.hypervisor.secret import SecretProblem
from autohotfix.lanes.result import LaneResult, Step
from autohotfix.state.needs_human import open_needs_human
from autohotfix.state.store import Store
from tests.engine.test_run import NOW, Env
from tests.engine.test_run_apt import FakeApt, _apt_doc, _apt_rows, _auto, _risky, _row

GIB = 1024**3
MAC = "bc:24:11:00:00:01"


class NetApt(FakeApt):
    """FakeApt whose apply handles WriteRefused the way apply_apt does: nothing is sent."""

    def apply(self, runner, rows, tag, on_write_start):
        try:
            return super().apply(runner, rows, tag, on_write_start)
        except WriteRefused as e:
            self.applied.pop()
            self.refused.append(e.why)
            before = {r.up.qualified: r.up.old for r in rows}
            return LaneResult("did_not_run", True, None, (Step("safety net", False, e.why),),
                              (), (), before=before)  # fmt: skip

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.refused: list[str] = []


class FakeBackend:
    kind = "proxmox"
    supports = frozenset({"snapshot", "backup", "restart_ct"})

    def __init__(self, *, free=(100 * GIB,), macs=(MAC,), guest_raises=None, take_raises=None):
        self.free = list(free)  # one per guest() read; the last repeats
        self.macs = frozenset(macs)
        self.guest_raises = guest_raises
        self.take_raises = take_raises
        self.guests = 0
        self.takes: list[tuple] = []
        self.intents: list[tuple] = []

    def intent(self, hv, kind, name, description, guest):
        self.intents.append((kind, name, description))
        return NetTaken(kind, name, guest.where, True)

    def guest(self, hv):
        self.guests += 1
        if self.guest_raises is not None:
            raise self.guest_raises
        free = self.free.pop(0) if len(self.free) > 1 else self.free[0]
        cap = Capacity("local-zfs", free, 2 * GIB, True, "")
        return GuestFacts(str(hv.vmid), str(hv.node), True, self.macs, (cap,), None)

    def take(self, hv, kind, name, description, sleep, clock):
        self.takes.append((kind, name, description))
        if self.take_raises is not None:
            raise self.take_raises
        return NetTaken(kind, name, "pve1", False)


class Hv:
    """The NetFns fakes: a backend factory and the target's MACs."""

    def __init__(self, backend=None, *, raises=None):
        self.backend = backend or FakeBackend()
        self.raises = raises
        self.built: list[tuple] = []

    def backend_for(self, conn, secrets_dir, known_hosts):
        self.built.append((conn.id, secrets_dir, known_hosts))
        if self.raises is not None:
            raise self.raises
        return self.backend

    def fns(self):
        return NetFns(backend_for=self.backend_for, macs=lambda runner: frozenset({MAC}))


@pytest.fixture
def mk(tmp_path):
    n = iter(range(1000))

    def make(doc):
        d = tmp_path / f"env{next(n)}"
        d.mkdir()
        return Env(d, doc)

    return make


def tag_of(env):
    (ch,) = env.rows("change_apt")
    return ch.payload["tag"]


def _run(env, apt, hv, secrets=True):
    kw = {"apt": apt.fns(), "net": hv.fns()}
    if secrets:
        kw["secrets_dir"] = env.tmp / "secrets"
    return env.run(**kw)


def test_risky_with_snapshot_is_apply_in_window(mk):
    """decision 0048: pre_risky snapshot, identity and space fine: the risky row is its own
    window change; one snapshot is taken (described "autohotfix <tag>") and recorded with
    {host, tag, kind, ref, where, backend, conn, guest, incomplete} (ruling A)."""
    env = mk(_apt_doc(hv="snapshot"))
    apt, hv = NetApt([_risky("examplesvc")]), Hv()
    rep = _run(env, apt, hv)
    r = _row(rep, "examplesvc")
    assert r.status == "apply_in_window"
    assert r.why.endswith("passed")
    ((names, tag),) = apt.applied
    assert names == ("examplesvc",)
    ((kind, name, desc),) = hv.backend.takes
    assert kind == "snapshot" and desc == f"autohotfix {tag}"
    assert name.startswith("autohotfix-20261124-1200-")
    (net,) = env.rows(SAFETY_NET)
    assert net.host_id == "web1"
    assert net.payload == {"host": "web1", "tag": tag, "kind": "snapshot", "ref": name,
                           "where": "pve1", "backend": "proxmox", "conn": "lab",
                           "guest": "101", "incomplete": False}  # fmt: skip
    assert hv.built == [("lab", env.tmp / "secrets", env.tmp / "kh")]
    assert hv.backend.guests == 2  # planned, then re-read right before the take
    assert rep.outcome == "passed" and exit_code(rep) == 0


def test_net_row_before_change_started(mk):
    """decision 0048, ruling F: safety_net_intent (the predicted net, before the take) <
    safety_net (after it) < change_started < change_apt."""
    env = mk(_apt_doc(hv="snapshot"))
    _run(env, NetApt([_risky("examplesvc")]), Hv())
    order = (SAFETY_NET_INTENT, SAFETY_NET, "change_started", "change_apt")
    assert [r.kind for r in env.rows() if r.kind in order] == list(order)
    (intent,) = env.rows(SAFETY_NET_INTENT)
    (net,) = env.rows(SAFETY_NET)
    assert intent.payload == net.payload | {"incomplete": True}  # the predicted net


@pytest.mark.parametrize(
    ("make", "want"),
    [
        (lambda: FakeBackend(free=(1 * GIB,)),
         "not enough space on local-zfs: 1.0 GiB free, needs 2.0"),
        (lambda: FakeBackend(macs=("bc:24:11:00:00:99",)), "guest 101 does not match host web1"),
        (lambda: FakeBackend(guest_raises=GuestMismatch("guest 101 is on pve2, config says pve1")),
         "guest 101 is on pve2, config says pve1"),
    ],
)  # fmt: skip
def test_risky_net_plan_not_ok_is_needs_you_with_why(mk, make, want):
    """decision 0048 (Review Focus 2): space, identity or a guest elsewhere is needs_you with
    the why; nothing is taken and nothing applied."""
    env = mk(_apt_doc(hv="snapshot"))
    backend = make()
    apt, hv = NetApt([_risky("examplesvc")]), Hv(backend)
    rep = _run(env, apt, hv)
    r = _row(rep, "examplesvc")
    assert r.status == "needs_you" and want in r.why, r.why
    assert apt.applied == [] and backend.takes == [] and env.rows(SAFETY_NET) == []
    assert rep.outcome == "passed"


def test_backup_net_on_a_kind_without_backup_is_needs_you(mk):
    """decision 0051: pre_risky backup where the backend does not support it."""
    env = mk(_apt_doc(hv="backup"))
    backend = FakeBackend()
    backend.supports = frozenset({"snapshot"})
    rep = _run(env, NetApt([_risky("examplesvc")]), Hv(backend))
    r = _row(rep, "examplesvc")
    assert r.status == "needs_you" and "backup nets are Proxmox-only for now" in r.why


@pytest.mark.parametrize(
    "make",
    [
        lambda: Hv(
            raises=SecretProblem("secret file /s/proxmox-lab.token: missing (decision 0044)")
        ),
        lambda: Hv(raises=HvFailed("proxmox connection failed (timed out)")),
        lambda: Hv(FakeBackend(guest_raises=HvFailed("proxmox API GET returned HTTP 500"))),
    ],
)
def test_risky_backend_down_is_did_not_run_rows_only(mk, make):
    """decisions 0021, 0050: credentials that must not be used or a hypervisor that does not
    answer make the risky rows did_not_run with the why, not the whole host; the auto rows
    still apply. The backend is built once per host pass, for every risky row."""
    env = mk(_apt_doc(hv="snapshot"))
    apt, hv = NetApt([_auto("examplelib"), _risky("examplesvc"), _risky("examplesvc2")]), make()
    rep = _run(env, apt, hv)
    assert _apt_rows(rep) == [("examplesvc", "did_not_run"), ("examplesvc2", "did_not_run"),
                              ("examplelib", "apply_now")]  # fmt: skip
    why = _row(rep, "examplesvc").why
    assert why.startswith(
        "security update (unconfirmed); examplesvc ships a systemd service unit; hypervisor lab: "
    ), why  # the label in front: ruling R9
    assert [n for n, _ in apt.applied] == [("examplelib",)]
    assert len(hv.built) == 1 and env.rows(SAFETY_NET) == []
    assert rep.outcome == "did_not_run" and exit_code(rep) == 2


def test_no_secrets_dir_is_needs_you(mk):
    """decision 0050: without --secrets-dir no backend is built; the risky row is needs_you."""
    env = mk(_apt_doc(hv="snapshot"))
    apt, hv = NetApt([_risky("examplesvc")]), Hv()
    rep = _run(env, apt, hv, secrets=False)
    r = _row(rep, "examplesvc")
    assert r.status == "needs_you" and NO_SECRETS in r.why
    assert NO_SECRETS == "hypervisor credentials not configured: run with --secrets-dir"
    assert hv.built == [] and apt.applied == []


@pytest.mark.parametrize(
    ("make", "incomplete"),
    [
        (lambda: NetFailed("proxmox task did not finish before the deadline",
                           NetTaken("snapshot", "autohotfix-x", "pve1", True)), True),
        (lambda: NetFailed("proxmox connection failed (timed out)"), False),
    ],
)  # fmt: skip
def test_net_failure_is_refused_before_write(mk, make, incomplete):
    """decisions 0024, 0047, 0048: a failed take sends nothing: did_not_run with
    refused_before_write, no change_started, the breaker does not count it. A take that may
    have created something is recorded with incomplete: true (for prune); one that did not
    is not recorded."""
    env = mk(_apt_doc(hv="snapshot"))
    apt, hv = NetApt([_risky("examplesvc")]), Hv(FakeBackend(take_raises=make()))
    rep = _run(env, apt, hv)
    r = _row(rep, "examplesvc")
    assert r.status == "did_not_run" and "safety net snapshot not taken" in r.why
    assert apt.applied == [] and len(apt.refused) == 1
    assert env.rows("change_started") == []
    (ch,) = env.rows("change_apt")
    assert ch.payload["outcome"] == "did_not_run"
    assert ch.payload["refused_before_write"] is True
    assert ch.payload["install_sent"] is False and ch.payload["write_sent"] is False
    (intent,) = env.rows(SAFETY_NET_INTENT)  # recorded before the take, either way
    assert intent.payload["incomplete"] is True and intent.payload["tag"] == tag_of(env)
    nets = env.rows(SAFETY_NET)
    if incomplete:
        (net,) = nets
        assert net.payload["incomplete"] is True and net.payload["ref"] == "autohotfix-x"
    else:
        assert nets == []
    s = Store(env.state)
    try:
        assert open_needs_human(s) == []
    finally:
        s.close()
    assert rep.outcome == "did_not_run"


def test_space_filling_before_the_take_is_refused(mk):
    """decision 0048 (Review Focus 4): space is re-checked right before the take."""
    env = mk(_apt_doc(hv="snapshot"))
    backend = FakeBackend(free=(100 * GIB, 1 * GIB))
    apt = NetApt([_risky("examplesvc")])
    rep = _run(env, apt, Hv(backend))
    assert _row(rep, "examplesvc").status == "did_not_run"
    assert backend.takes == [] and apt.applied == [] and env.rows(SAFETY_NET) == []
    assert env.rows(SAFETY_NET_INTENT) == [] and backend.intents == []  # refused at the re-check
    assert "not enough space on local-zfs" in apt.refused[0]


def test_pre_risky_none_takes_nothing(mk):
    """decision 0048: pre_risky none (explicit) takes no net and builds no backend."""
    env = mk(_apt_doc(hv="none"))
    apt, hv = NetApt([_risky("examplesvc")]), Hv()
    rep = _run(env, apt, hv)
    assert _row(rep, "examplesvc").status == "apply_in_window"
    assert [n for n, _ in apt.applied] == [("examplesvc",)]
    assert hv.built == [] and hv.backend.takes == [] and env.rows(SAFETY_NET) == []


def test_auto_batch_takes_no_net(mk):
    """decision 0048: only the risky change needs the net; the any-hour batch takes none."""
    env = mk(_apt_doc(hv="snapshot"))
    apt, hv = NetApt([_auto("examplelib")]), Hv()
    _run(env, apt, hv)
    assert [n for n, _ in apt.applied] == [("examplelib",)]
    assert hv.built == [] and env.rows(SAFETY_NET) == []


def _direct(tmp_path, take=None):
    store = Store(tmp_path / "s.db")
    hvcfg = SimpleNamespace(pre_risky="snapshot", vmid=101, vm=None, node="pve1")
    conn = SimpleNamespace(id="lab", kind="proxmox")
    backend = FakeBackend()
    plan = NetPlan("snapshot", True, "")
    hp = HostPlan(net=HostNet(hvcfg, conn, backend, frozenset({MAC}), plan))
    fns = NetFns(take=take) if take else NetFns()
    ctx = SimpleNamespace(net=fns, now=lambda: NOW, sleep=lambda s: None, clock=lambda: 0.0)
    host = SimpleNamespace(id="web1", hypervisor=hvcfg)
    return store, ctx, host, hp, backend


def test_one_net_per_change_tag(tmp_path):
    """decision 0048, ruling D: a change tag that already has a safety_net row gets no
    second net."""
    store, ctx, host, hp, backend = _direct(tmp_path)
    try:
        store.ledger_append(SAFETY_NET, "web1", {"host": "web1", "tag": "run-1-2-3"})
        with pytest.raises(WriteRefused, match="already has a safety net"):
            take_and_record(ctx, store, host, hp, "run-1-2-3")
        assert backend.takes == []
    finally:
        store.close()


def test_an_incomplete_returned_take_is_recorded_and_refused(tmp_path):
    """decision 0048: a take that returns incomplete is no net: recorded, then refused."""

    def take(*a, **k):
        return NetTaken("backup", "notes:autohotfix run-1-2-3", "pbs1", True)

    store, ctx, host, hp, _ = _direct(tmp_path, take)
    try:
        with pytest.raises(WriteRefused, match="incomplete"):
            take_and_record(ctx, store, host, hp, "run-1-2-3")
        (row,) = [r for r in store.ledger() if r.kind == SAFETY_NET]
        assert row.payload["incomplete"] is True and row.payload["where"] == "pbs1"
    finally:
        store.close()


def test_a_net_not_planned_is_refused(tmp_path):
    """decision 0048: no cached plan (or a plan that is not ok) never takes: fail closed."""
    store, ctx, host, hp, backend = _direct(tmp_path)
    try:
        hp.net = ("did_not_run", "x")
        with pytest.raises(WriteRefused, match="no safety net was planned"):
            take_and_record(ctx, store, host, hp, "run-1-2-3")
        assert backend.takes == []
    finally:
        store.close()


class Flaky:
    """A Store whose ledger_append fails for the named kinds, or whose ledger read fails."""

    def __init__(self, store, fail=(), read_fails=False):
        self.store, self.fail, self.read_fails = store, set(fail), read_fails

    def ledger(self, *a, **k):
        if self.read_fails:
            raise OSError("database is locked")
        return self.store.ledger(*a, **k)

    def ledger_append(self, kind, host, payload):
        if kind in self.fail:
            raise OSError("disk I/O error")
        return self.store.ledger_append(kind, host, payload)


def test_intent_write_failure_takes_nothing(tmp_path):
    """decision 0048, ruling F: a failed safety_net_intent write is a refusal; no take."""
    store, ctx, host, hp, backend = _direct(tmp_path)
    try:
        with pytest.raises(WriteRefused, match="safety_net_intent row not recorded"):
            take_and_record(ctx, Flaky(store, {SAFETY_NET_INTENT}), host, hp, "run-1-2-3")
        assert len(backend.intents) == 1 and backend.takes == []
        assert [r.kind for r in store.ledger()] == []
    finally:
        store.close()


def test_net_taken_but_row_not_written_keeps_the_intent_for_prune(tmp_path):
    """decision 0048, ruling F (review I1): the take succeeded but its safety_net row could
    not be written: refused, and the intent row (written before the take) names exactly the
    net the take returned, so prune can remove it."""
    store, ctx, host, hp, backend = _direct(tmp_path)
    try:
        with pytest.raises(WriteRefused, match="prune removes it") as e:
            take_and_record(ctx, Flaky(store, {SAFETY_NET}), host, hp, "run-1-2-3")
        assert "by hand" not in e.value.why
        ((kind, name, _),) = backend.takes
        (intent,) = store.ledger()
        assert intent.kind == SAFETY_NET_INTENT
        p = intent.payload
        assert (p["kind"], p["ref"], p["where"], p["incomplete"]) == (kind, name, "pve1", True)
        assert (p["host"], p["tag"], p["conn"], p["guest"]) == ("web1", "run-1-2-3", "lab", "101")
    finally:
        store.close()


def test_an_intent_only_row_refuses_a_second_net(tmp_path):
    """decision 0048, ruling D: an existing safety_net_intent row for host+tag refuses too."""
    store, ctx, host, hp, backend = _direct(tmp_path)
    try:
        store.ledger_append(SAFETY_NET_INTENT, "web1", {"host": "web1", "tag": "run-1-2-3"})
        with pytest.raises(WriteRefused, match="already has a safety net"):
            take_and_record(ctx, store, host, hp, "run-1-2-3")
        assert backend.intents == [] and backend.takes == [] and backend.guests == 0
    finally:
        store.close()


def test_unreadable_ledger_refuses_before_any_net(tmp_path):
    """decisions 0021, 0048: the ruling D check cannot read the ledger: refused, no take."""
    store, ctx, host, hp, backend = _direct(tmp_path)
    try:
        with pytest.raises(WriteRefused, match="cannot read the ledger"):
            take_and_record(ctx, Flaky(store, read_fails=True), host, hp, "run-1-2-3")
        assert backend.guests == 0 and backend.takes == []
    finally:
        store.close()


def test_take_returns_the_recorded_net(tmp_path):
    """decision 0048, ruling O: the take hands back the recorded net (the reboot change names
    its ref in the revert command); pre_risky none returns None."""
    store, ctx, host, hp, _ = _direct(tmp_path)
    try:
        taken = take_and_record(ctx, store, host, hp, "run-1-2-3")
        row = [r for r in store.ledger() if r.kind == SAFETY_NET][-1].payload
        assert taken is not None and taken.ref == row["ref"] and taken.incomplete is False
        none = SimpleNamespace(id="web1", hypervisor=SimpleNamespace(pre_risky="none"))
        assert take_and_record(ctx, store, none, hp, "run-1-2-4") is None
    finally:
        store.close()


BTAG = "run-20261123120000-1-1"


class BackupBackend(FakeBackend):
    """A guest whose backup storage has room: the real plan_net plans a backup."""

    def guest(self, hv):
        g = super().guest(hv)
        cap = Capacity("pbs1", 100 * GIB, 2 * GIB, True, "")
        return GuestFacts(g.ref, g.where, g.running, g.macs, g.capacity, cap)


def _lost_backup(env, *, found=0, reason="incomplete", tag=BTAG):
    """A backup net whose prune found nothing: its notes never came back on the storage."""
    p = {"host": "web1", "tag": tag, "kind": "backup", "ref": f"notes:autohotfix {tag}",
         "where": "pbs1", "backend": "proxmox", "conn": "lab", "guest": "101",
         "incomplete": True}  # fmt: skip
    env.append(SAFETY_NET_INTENT, "web1", p)
    env.append(SAFETY_NET, "web1", p)
    env.append("safety_net_pruned", "web1", {"host": "web1", "tag": tag, "kind": "backup",
                                             "ref": p["ref"], "reason": reason,
                                             "found": found})  # fmt: skip


def test_backup_whose_notes_never_came_back_refuses_further_backups(mk):
    """ruling U (decision 0048): the host's last backup net was pruned as incomplete with
    found 0 (its notes did not come back on the storage, so prune could not find it): the
    next backup plan is needs_you, nothing is taken, until a person acks that tag."""
    env = mk(_apt_doc(hv="backup"))
    _lost_backup(env)
    apt, hv = NetApt([_risky("examplesvc")]), Hv(BackupBackend())
    r = _row(_run(env, apt, hv), "examplesvc")
    assert r.status == "needs_you", r.why
    assert "backup notes did not come back on storage pbs1; check the storage or use " \
        "pre_risky: snapshot" in r.why  # fmt: skip
    assert f"autohotfix needs-human ack --host web1 --tag {BTAG}" in r.why
    assert hv.backend.takes == [] and apt.applied == []
    env2 = mk(_apt_doc(hv="backup"))  # the same ledger, then the ack (a new env: apt cadence)
    _lost_backup(env2)
    env2.append("needs_human_ack", "web1", {"tag": BTAG, "by": "op", "reason": "storage ok"})
    apt2, hv2 = NetApt([_risky("examplesvc")]), Hv(BackupBackend())
    r2 = _row(_run(env2, apt2, hv2), "examplesvc")
    assert r2.status == "apply_in_window" and [k for k, *_ in hv2.backend.takes] == ["backup"]


@pytest.mark.parametrize(("found", "reason"), [(1, "incomplete"), (0, "retention")])
def test_a_backup_found_by_prune_does_not_refuse(mk, found, reason):
    """ruling U: only an incomplete prune that found NOTHING parks the host."""
    env = mk(_apt_doc(hv="backup"))
    _lost_backup(env, found=found, reason=reason)
    apt, hv = NetApt([_risky("examplesvc")]), Hv(BackupBackend())
    assert _row(_run(env, apt, hv), "examplesvc").status == "apply_in_window"


def test_take_refuses_a_backup_after_one_whose_notes_never_came_back(tmp_path):
    """ruling U: the take checks again (the reboot turn plans, then takes)."""
    from autohotfix.config import load_live

    env = Env(tmp_path, _apt_doc(hv="backup"))
    _, cfg = load_live(env.cfg)
    host = cfg.hosts[0]
    hp = HostPlan()
    hp.net = HostNet(host.hypervisor, cfg.hypervisors[0], BackupBackend(), frozenset({MAC}),
                     NetPlan("backup", True, ""))  # fmt: skip
    _lost_backup(env)
    s = env.store()
    try:
        with pytest.raises(WriteRefused, match="backup notes did not come back"):
            take_and_record(SimpleNamespace(), s, host, hp, "run-20261124120000-1-1")
    finally:
        s.close()
    assert hp.net.backend.takes == []


def test_reboot_turn_net_plan_refuses_a_backup_too(tmp_path):
    """ruling U: the reboot turn's net plan reads the same refusal (the store is passed)."""
    from autohotfix.config import load_live
    from autohotfix.engine._run_reboot_net import TurnNet, plan_turn_net

    env = Env(tmp_path, _apt_doc(hv="backup"))
    _, cfg = load_live(env.cfg)
    _lost_backup(env)
    ctx = SimpleNamespace(secrets_dir=tmp_path / "s", known_hosts=tmp_path / "kh",
                          net=Hv(BackupBackend()).fns())  # fmt: skip
    s = env.store()
    try:
        got = plan_turn_net(ctx, cfg, cfg.hosts[0], object(), TurnNet(), s)
        assert plan_turn_net(ctx, cfg, cfg.hosts[0], object(), TurnNet()) is None  # control
    finally:
        s.close()
    assert got[0] == "needs_you" and "backup notes did not come back on storage pbs1" in got[1]


def test_backup_park_hint_mentions_unrecorded_prune(mk):
    """decision 0048: the parked-backup text also names an earlier prune that removed the
    net but could not record it."""
    env = mk(_apt_doc(hv="backup"))
    _lost_backup(env)
    r = _row(_run(env, NetApt([_risky("examplesvc")]), Hv(BackupBackend())), "examplesvc")
    assert "or an earlier prune removed it but could not record it" in r.why
