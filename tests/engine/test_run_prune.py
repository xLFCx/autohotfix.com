# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Prune safety nets and old apt rollback copies (engine/_run_prune.py, decision 0048 rule 6;
rulings B, E, F, G, M6). A FakeBackend records every delete; nothing contacts a host, a
hypervisor or the network. Every test asserts the exact deletes made (or none)."""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

import pytest

from autohotfix.config import load_live
from autohotfix.config.model import HypervisorConn
from autohotfix.engine import _run_prune
from autohotfix.engine._run_net import SAFETY_NET, SAFETY_NET_INTENT, NetFns
from autohotfix.engine._run_prune import DEB_CACHE, PruneFns, deb_argv, prune_debs, prune_host
from autohotfix.engine._run_prune_net import LOST, PRUNED
from autohotfix.hypervisor.base import Capacity, GuestFacts, GuestMismatch, HvFailed
from autohotfix.state import store as store_mod
from autohotfix.target.runner import FakeRunner, Result
from tests.engine.test_run import NOW, Env
from tests.engine.test_run_apt import _apt_doc

MAC = "bc:24:11:00:00:01"
SNAP = "autohotfix-20261124-1200-0123abcd"
GUID = "0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9"


class FakeBackend:
    def __init__(self, kind="proxmox", *, macs=(MAC,), guest_raises=None, delete_raises=None):
        self.kind = kind
        self.supports = frozenset({"snapshot", "backup"})
        self.macs = frozenset(macs)
        self.guest_raises = guest_raises
        self.delete_raises = delete_raises
        self.deletes: list[tuple] = []
        self.guests = 0
        self.found = 1  # what delete reports it removed (ruling T)

    def guest(self, hv):
        self.guests += 1
        if self.guest_raises is not None:
            raise self.guest_raises
        cap = Capacity("local-zfs", 100, 1, True, "")
        return GuestFacts("101", "pve1", True, self.macs, (cap,), None)

    def delete(self, hv, payload, sleep, clock):
        self.deletes.append((payload["kind"], payload["ref"]))
        if self.delete_raises is not None:
            raise self.delete_raises
        return self.found


class Debs:
    def __init__(self, bad=None):
        self.calls: list[int] = []
        self.bad = bad

    def __call__(self, runner, hours):
        self.calls.append(hours)
        return self.bad


@pytest.fixture
def at(monkeypatch):
    """The ledger's clock: set `at.now` to the ISO time the next rows get."""
    t = SimpleNamespace(now=NOW.isoformat(timespec="microseconds"))
    monkeypatch.setattr(store_mod, "_now", lambda: t.now)
    return t


def _hours_ago(h: float) -> str:
    from datetime import timedelta

    return (NOW - timedelta(hours=h)).isoformat(timespec="microseconds")


class P:
    """One prune setup: an Env, its config, a backend per connection kind, fake debs."""

    def __init__(self, tmp_path, at, backend=None):
        self.env = Env(tmp_path, _apt_doc(hv="snapshot"))
        _, self.cfg = load_live(self.env.cfg)
        self.host = self.cfg.hosts[0]
        self.at = at
        self.backend = backend or FakeBackend()
        self.built: list[str] = []
        self.debs = Debs()
        self.secrets = tmp_path / "secrets"

    def backend_for(self, conn, secrets_dir, known_hosts):
        self.built.append(conn.kind)
        return self.backend

    def ctx(self):
        fns = NetFns(backend_for=self.backend_for, macs=lambda runner: frozenset({MAC}))
        return SimpleNamespace(net=fns, prune=PruneFns(debs=self.debs), secrets_dir=self.secrets,
                               known_hosts=self.env.tmp / "kh", sleep=lambda s: None,
                               clock=lambda: 0.0)  # fmt: skip

    def add(self, kind, payload, when=None):
        self.at.now = when or NOW.isoformat(timespec="microseconds")
        self.env.append(kind, self.host.id, payload)

    def net(self, tag="t1", *, age=24, ref=SNAP, kind="snapshot", incomplete=False,
            started=True, result=("passed", True), extra=None, intent=True):  # fmt: skip
        p = {"host": "web1", "tag": tag, "kind": kind, "ref": ref, "where": "pve1",
             "backend": "proxmox", "conn": "lab", "guest": "101", "incomplete": incomplete}  # fmt: skip
        p |= extra or {}
        when = _hours_ago(age)
        if intent:
            self.add(SAFETY_NET_INTENT, p | {"incomplete": True}, when)
        self.add(SAFETY_NET, p, when)
        if started:
            self.add("change_started", {"host": "web1", "tag": tag, "tree": "apt", "lane": "apt",
                                        "waivers": {}}, when)  # fmt: skip
        if result is not None:
            outcome, ran = result
            self.add("change_apt", {"mode": "apply", "tree": "apt", "tag": tag,
                                    "outcome": outcome, "all_checks_ran": ran}, when)  # fmt: skip
        return p

    def prune(self, cfg=None, host=None):
        s = self.env.store()
        try:
            return prune_host(self.ctx(), cfg or self.cfg, host or self.host, object(), s, NOW)
        finally:
            s.close()

    def pruned(self):
        return [(r.payload["tag"], r.payload["ref"], r.payload["reason"])
                for r in self.env.rows(PRUNED)]  # fmt: skip


def test_prunes_after_retention_only(tmp_path, at):
    """decision 0048 rule 6: a passed net 23 h old is kept silently; at 24 h it is deleted
    and `safety_net_pruned` {host, tag, kind, ref, reason: retention} is written."""
    p = P(tmp_path, at)
    p.net("young", age=23, ref="autohotfix-20261123-1300-0000aaaa")
    p.net("old", age=24)
    assert p.prune() == []
    assert p.backend.deletes == [("snapshot", SNAP)]
    (row,) = p.env.rows(PRUNED)
    assert row.payload == {"host": "web1", "tag": "old", "kind": "snapshot", "ref": SNAP,
                           "reason": "retention", "found": 1}  # fmt: skip
    assert p.debs.calls == [24]


def test_incomplete_pruned_immediately(tmp_path, at):
    """decision 0048 rule 5/6: an incomplete net (0 h old, no result) is deleted at once."""
    p = P(tmp_path, at)
    p.net(age=0, incomplete=True, started=False, result=None)
    assert p.prune() == []
    assert p.backend.deletes == [("snapshot", SNAP)]
    assert p.pruned() == [("t1", SNAP, "incomplete")]


@pytest.mark.parametrize(("kind", "young_h", "old_h"), [
    ("snapshot", 600 / 3600 + 0.24, 600 / 3600 + 0.26),  # proxmox SNAPSHOT_S + 15 min
    ("backup", 3600 / 3600 + 0.24, 3600 / 3600 + 0.26),  # proxmox BACKUP_S + 15 min
])  # fmt: skip
def test_incomplete_net_found_absent_is_retried_until_its_take_cannot_run(
    tmp_path, at, kind, young_h, old_h
):
    """ruling T (decision 0048 rule 5): an incomplete net whose delete finds nothing may still
    be being created: did_not_run (retried), nothing recorded, until its row is older than
    the backend's take timeout + 15 min; then it is pruned with found 0 (ruling U)."""
    p = P(tmp_path, at)
    p.backend.found = 0
    p.net(age=young_h, kind=kind, incomplete=True, started=False, result=None)
    (row,) = p.prune()
    assert row.status == "did_not_run" and "not found yet" in row.why and "retried" in row.why
    assert p.pruned() == []
    (tmp_path / "b").mkdir()
    p2 = P(tmp_path / "b", at)
    p2.backend.found = 0
    p2.net(age=old_h, kind=kind, incomplete=True, started=False, result=None)
    assert p2.prune() == []
    (pr,) = p2.env.rows(PRUNED)
    assert (pr.payload["reason"], pr.payload["found"]) == ("incomplete", 0)


def test_retention_net_found_absent_is_pruned_with_found_0(tmp_path, at):
    """ruling T only holds back incomplete nets: a complete net already gone is pruned."""
    p = P(tmp_path, at)
    p.backend.found = 0
    p.net(age=24)
    assert p.prune() == []
    (pr,) = p.env.rows(PRUNED)
    assert (pr.payload["reason"], pr.payload["found"]) == ("retention", 0)


@pytest.mark.parametrize("bad", [None, True, -1, "1"])
def test_delete_that_does_not_say_what_it_removed_is_did_not_run(tmp_path, at, bad):
    """ruling T: the backend's delete returns how many objects it removed; anything else
    cannot be told from "found nothing": did_not_run, nothing recorded."""
    p = P(tmp_path, at)
    p.backend.found = bad
    p.net(age=24)
    (row,) = p.prune()
    assert row.status == "did_not_run" and p.pruned() == []


def test_needs_human_change_keeps_net_with_revert_row(tmp_path, at):
    """decision 0048 rule 6: a needs-human change keeps its net, as needs_you naming revert."""
    p = P(tmp_path, at)
    p.net(age=100, result=("failed", True))
    (row,) = p.prune()
    assert row.status == "needs_you" and row.tree == "safety net" and row.name == SNAP
    assert f"`autohotfix revert show --host web1 --snapshot {SNAP}`" in row.why
    assert "needs-human" in row.why
    assert p.backend.deletes == [] and p.pruned() == []
    assert p.debs.calls == []  # an open needs-human: rollback copies are kept too


def test_superseded_intent_ignored_needs_human_keeps_net(tmp_path, at):
    """rulings F/G (load-bearing): the intent row says incomplete: true, but the safety_net
    row of the same tag governs: a completed net of a needs-human change is KEPT."""
    p = P(tmp_path, at)
    p.net(age=100, result=("failed", False), intent=True)
    (intent,) = p.env.rows(SAFETY_NET_INTENT)
    assert intent.payload["incomplete"] is True
    (row,) = p.prune()
    assert row.status == "needs_you" and "needs-human" in row.why
    assert p.backend.deletes == [] and p.pruned() == []


def test_orphan_intent_pruned_by_predicted_ref(tmp_path, at):
    """rulings F/G: an intent with no safety_net and no safety_net_pruned row is deleted by
    its predicted ref (absent = a no-op delete), reason incomplete."""
    p = P(tmp_path, at)
    p.add(SAFETY_NET_INTENT, {"host": "web1", "tag": "t9", "kind": "snapshot", "ref": SNAP,
                              "where": "pve1", "backend": "proxmox", "conn": "lab",
                              "guest": "101", "incomplete": True})  # fmt: skip
    assert p.prune() == []
    assert p.backend.deletes == [("snapshot", SNAP)]
    assert p.pruned() == [("t9", SNAP, "incomplete")]
    assert p.prune() == [] and p.backend.deletes == [("snapshot", SNAP)]  # not again


def test_m6_complete_net_without_change_started_is_pruned(tmp_path, at):
    """ruling M6: a complete net whose tag has no change_started row (the start record failed
    after the take: nothing was sent) is pruned at once, like an incomplete one."""
    p = P(tmp_path, at)
    p.net(age=0, started=False, result=None)
    assert p.prune() == []
    assert p.backend.deletes == [("snapshot", SNAP)]
    assert p.pruned() == [("t1", SNAP, "incomplete")]


def test_open_hold_keeps_net(tmp_path, at):
    """decision 0048 rule 6: a passed, old net on a held host is kept with a row."""
    p = P(tmp_path, at)
    p.net(age=100)
    p.add("host_hold", {"host": "web1", "tag": "x", "reason": "rollback failed"})
    (row,) = p.prune()
    assert row.status == "needs_you" and "host held since" in row.why
    assert f"net {SNAP} kept, pruned after `hold release`" in row.why
    assert "autohotfix revert show --host web1" in row.why
    assert p.backend.deletes == [] and p.pruned() == [] and p.debs.calls == []


def test_open_needs_human_elsewhere_on_host_keeps_net(tmp_path, at):
    """decision 0048 rule 6: another change's open needs-human keeps a passed net too."""
    p = P(tmp_path, at)
    p.net("ok", age=100)
    p.add("change_pip", {"mode": "apply", "tree": "/srv/app", "tag": "bad",
                         "outcome": "failed", "all_checks_ran": True})  # fmt: skip
    (row,) = p.prune()
    assert row.status == "needs_you" and "open needs-human result bad" in row.why
    assert p.backend.deletes == []


def test_no_result_row_keeps_net(tmp_path, at):
    """decision 0048 rule 6: a started change with no result row keeps its net."""
    p = P(tmp_path, at)
    p.net(age=100, result=None)
    (row,) = p.prune()  # the unfinished change_started row holds the host (0026)
    assert row.status == "needs_you" and "started and never finished" in row.why
    assert "autohotfix revert show --host web1" in row.why
    assert p.backend.deletes == []
    s = p.env.store()
    try:  # without the start-row hold the net is still kept, as "no result recorded"
        led = _run_prune._read(s.ledger("web1"))
    finally:
        s.close()
    (net,) = led.nets
    kind, why = _run_prune._decide(p.host, led, net, [], NOW, 24)
    assert kind == "keep" and "no result recorded" in why


def test_refused_before_write_after_ack_is_pruned_after_retention(tmp_path, at):
    """decisions 0047/0048: a refusal before any write needs nothing undone; once acked it
    is pruned after the retention period."""
    p = P(tmp_path, at)
    p.net(age=30, result=("failed", True), extra={})
    rows = p.env.rows("change_apt")
    p.add("change_apt", rows[0].payload | {"refused_before_write": True}, _hours_ago(30))
    p.add("needs_human_ack", {"tag": "t1", "by": "op", "reason": "checked"})
    assert p.prune() == []
    assert p.backend.deletes == [("snapshot", SNAP)]


def test_delete_failure_is_did_not_run_and_retried(tmp_path, at):
    """decision 0048 rule 6: a failed delete is did_not_run, nothing is recorded, and the
    next pass tries again."""
    p = P(tmp_path, at, FakeBackend(delete_raises=HvFailed("proxmox task failed")))
    p.net(age=100)
    (row,) = p.prune()
    assert row.status == "did_not_run" and "proxmox task failed" in row.why
    assert p.pruned() == []
    p.backend.delete_raises = None
    assert p.prune() == []
    assert p.backend.deletes == [("snapshot", SNAP), ("snapshot", SNAP)]
    assert p.pruned() == [("t1", SNAP, "retention")]


def test_already_pruned_skipped(tmp_path, at):
    """decision 0048: a net with a safety_net_pruned row is never deleted twice."""
    p = P(tmp_path, at)
    p.net(age=100)
    assert p.prune() == [] and p.prune() == []
    assert p.backend.deletes == [("snapshot", SNAP)]
    assert p.built == ["proxmox"]  # the second pass did not even build a backend


def test_prune_uses_the_net_rows_backend(tmp_path, at):
    """ruling B: the backend is rebuilt from the connection the row names: a vmware net goes
    to the vmware backend."""
    p = P(tmp_path, at, FakeBackend("vmware"))
    conn = HypervisorConn("esx", "vmware", "https://esx1.example", None, "autohotfix", None,
                          None, b"\xab" * 32)  # fmt: skip
    hv = replace(p.host.hypervisor, kind="vmware", cluster="esx", vmid=None, node=None,
                 guest_type=None, vm=GUID)  # fmt: skip
    host = replace(p.host, hypervisor=hv)
    cfg = replace(p.cfg, hosts=(host,), hypervisors=(*p.cfg.hypervisors, conn))
    p.net(age=100, extra={"backend": "vmware", "conn": "esx", "guest": GUID, "where": "x"})
    assert p.prune(cfg, host) == []
    assert p.built == ["vmware"] and p.backend.deletes == [("snapshot", SNAP)]


@pytest.mark.parametrize(
    "change",
    [
        lambda cfg, h: (replace(cfg, hypervisors=()), replace(h, hypervisor=replace(
            h.hypervisor, cluster="gone"))),
        lambda cfg, h: (cfg, replace(h, hypervisor=replace(h.hypervisor, vmid=102))),
        lambda cfg, h: (cfg, replace(h, hypervisor=None)),
    ],
    ids=["connection-gone", "guest-id-changed", "no-hypervisor"],
)  # fmt: skip
def test_config_changed_is_needs_you_without_delete(tmp_path, at, change):
    """ruling B: the row's connection is gone or the configured guest id differs: nothing is
    deleted, the net is a needs_you row "config changed since the net was taken"."""
    p = P(tmp_path, at)
    p.net(age=100)
    cfg, host = change(p.cfg, p.host)
    cfg = replace(cfg, hosts=(host,))
    (row,) = p.prune(cfg, host)
    assert row.status == "needs_you" and "config changed since the net was taken" in row.why
    assert f"remove {SNAP} by hand" in row.why
    assert p.backend.deletes == [] and p.built == [] and p.pruned() == []


@pytest.mark.parametrize("where", ["guest", "delete"])
def test_guest_gone_is_needs_you_and_never_retried(tmp_path, at, where):
    """ruling E: GuestMismatch (from the identity read or the delete) is needs_you "guest
    101 not found (deleted, moved, or not visible to the configured account)"; the next pass
    carries the row without calling delete (or the backend) again."""
    gone = GuestMismatch("guest 101 not found")
    b = FakeBackend(guest_raises=gone) if where == "guest" else FakeBackend(delete_raises=gone)
    p = P(tmp_path, at, b)
    p.net(age=100)
    (row,) = p.prune()
    want = "guest 101 not found (deleted, moved, or not visible to the configured account)"
    assert row.status == "needs_you" and want in row.why and SNAP in row.why
    first = list(b.deletes)
    assert first == ([] if where == "guest" else [("snapshot", SNAP)])
    (lost,) = p.env.rows(LOST)
    assert lost.payload["ref"] == SNAP and lost.payload["tag"] == "t1"
    (again,) = p.prune()
    assert again == row
    assert b.deletes == first and p.built == ["proxmox"] and p.pruned() == []


def test_mac_mismatch_is_needs_you_without_delete(tmp_path, at):
    """decision 0048 rules 1 and 8: prune re-proves the guest before deleting anything."""
    p = P(tmp_path, at, FakeBackend(macs=("bc:24:11:00:00:99",)))
    p.net(age=100)
    (row,) = p.prune()
    assert row.status == "needs_you" and "does not match host web1" in row.why
    assert p.backend.deletes == [] and p.env.rows(LOST) == []


def test_no_secrets_dir_keeps_net(tmp_path, at):
    p = P(tmp_path, at)
    p.secrets = None
    p.net(age=100)
    (row,) = p.prune()
    assert row.status == "needs_you" and "--secrets-dir" in row.why
    assert p.backend.deletes == []


def test_backup_net_kept_row_names_proxmox_restore(tmp_path, at):
    p = P(tmp_path, at)
    vol = "pbs1:backup/ct/101/2026-11-24T12:00:00Z"
    p.net(age=100, kind="backup", ref=vol, result=("failed", True))
    (row,) = p.prune()
    assert f"restore {vol} from Proxmox by hand" in row.why and p.backend.deletes == []


def test_deb_cache_prune_argv(tmp_path):
    """decision 0048 rule 6: exactly this argv, through the runner, for 24 h. Ruling S: the
    age is the ctime (when the copy was downloaded); `apt-get download` sets the mtime to the
    mirror's Last-Modified, months old, so `-mmin` would delete a copy fetched this pass."""
    want = ["find", DEB_CACHE, "-maxdepth", "1", "-type", "f", "-name", "*.deb",
            "-cmin", "+1440", "-delete"]  # fmt: skip
    assert deb_argv(24) == want
    r = FakeRunner([(["test", "-d", DEB_CACHE], None, Result(0, b"", b"")),
                    (want, None, Result(0, b"", b""))])  # fmt: skip
    assert prune_debs(r, 24) is None
    r.assert_done()
    absent = FakeRunner([(["test", "-d", DEB_CACHE], None, Result(1, b"", b""))])
    assert prune_debs(absent, 24) is None  # never saved a copy: nothing to do
    absent.assert_done()
    bad = FakeRunner([(["test", "-d", DEB_CACHE], None, Result(0, b"", b"")),
                      (want, None, Result(1, b"", b"find: denied"))])  # fmt: skip
    assert "find: denied" in prune_debs(bad, 24)


def test_deb_cache_failure_is_a_did_not_run_row(tmp_path, at):
    p = P(tmp_path, at)
    p.debs.bad = "ssh: connection refused"
    (row,) = p.prune()
    assert row.status == "did_not_run" and "ssh: connection refused" in row.why
    assert row.name == DEB_CACHE


@pytest.mark.parametrize("kind", ["hold", "needs_human"])
def test_deb_cache_skipped_with_open_hold_or_needs_human(tmp_path, at, kind):
    """decision 0048 rule 6: rollback copies stay while a hold or a needs-human is open."""
    p = P(tmp_path, at)
    if kind == "hold":
        p.add("host_hold", {"host": "web1", "tag": "x", "reason": "rollback failed"})
    else:
        p.add("change_apt", {"mode": "apply", "tree": "apt", "tag": "x", "outcome": "failed",
                             "all_checks_ran": True})  # fmt: skip
    assert p.prune() == []
    assert p.debs.calls == []


def test_deb_cache_kept_for_a_host_with_a_pending_reboot_need(tmp_path, at):
    """ruling S (decision 0048 rule 6): a host with a reboot need this run keeps its rollback
    copies: the reboot phase installs after the host pass and needs them."""
    p = P(tmp_path, at)
    s = p.env.store()
    try:
        assert prune_host(p.ctx(), p.cfg, p.host, object(), s, NOW, True) == []
    finally:
        s.close()
    assert p.debs.calls == []
    assert p.prune() == [] and p.debs.calls == [24]  # the control


def test_prune_imports_nothing_named_revert():
    """decision 0048 rule 7: prune never reverts; it does not even import a revert."""
    import autohotfix.engine._run_prune_debs as debs
    import autohotfix.engine._run_prune_net as net

    for mod in (_run_prune, net, debs):
        names = set(vars(mod))
        assert not any("revert" in n.lower() for n in names), mod.__name__


def test_run_once_prunes_an_incomplete_take_in_the_same_pass(tmp_path):
    """decision 0048 rules 5/6 end to end: a timed-out take is recorded incomplete, the change
    is refused before any write, and the host pass's prune removes what was created."""
    from autohotfix.hypervisor.base import NetFailed, NetTaken
    from tests.engine import test_run_net as rn
    from tests.engine.test_run_apt import _risky

    class Backend(rn.FakeBackend):
        def __init__(self, **k):
            super().__init__(**k)
            self.deletes: list[tuple] = []

        def delete(self, hv, payload, sleep, clock):
            self.deletes.append((payload["kind"], payload["ref"]))
            return 1

    taken = NetTaken("snapshot", "autohotfix-20261124-1200-00000000", "pve1", True)
    backend = Backend(take_raises=NetFailed("deadline", taken))
    env = Env(tmp_path, _apt_doc(hv="snapshot"))
    apt, hv = rn.NetApt([_risky("examplesvc")]), rn.Hv(backend)
    rep = rn._run(env, apt, hv)
    assert backend.deletes == [("snapshot", taken.ref)]
    (row,) = env.rows(PRUNED)
    assert row.payload["reason"] == "incomplete" and row.payload["ref"] == taken.ref
    assert not [r for r in rep.rows if r.tree == "safety net"]


@pytest.mark.parametrize("stopped", [True, False])
def test_kill_switch_mid_run_prunes_nothing(tmp_path, at, monkeypatch, stopped):
    """decision 0034: when the run was stopped mid-run, the host pass prunes nothing (and
    the control: when it was not, prune runs once, after the changes)."""
    from autohotfix.engine import _run_host

    calls = []
    monkeypatch.setattr(_run_host, "prune_host", lambda *a: calls.append(a) or [])
    env = Env(tmp_path, _apt_doc(hv="snapshot"))

    def stop(*a, **k):
        if stopped:
            a[4].stop = ("kill_switch", "set")
        return []

    monkeypatch.setattr(_run_host, "run_changes", stop)
    env.run()
    assert len(calls) == (0 if stopped else 1)


def test_unreadable_net_row_is_kept_with_a_row(tmp_path, at):
    """When in doubt, keep: a safety_net row whose incomplete flag is not a bool is never
    deleted."""
    p = P(tmp_path, at)
    p.net(age=100, extra={"incomplete": "yes"})
    (row,) = p.prune()
    assert row.status == "needs_you" and "unreadable" in row.why
    assert p.backend.deletes == []


# --- fix round 1: rulings H, I, J and the minor findings ---------------------------------

HOLD = {"host": "web1", "tag": "x", "reason": "rollback failed"}
INTENT = {"host": "web1", "tag": "t9", "kind": "snapshot", "ref": SNAP, "where": "pve1",
          "backend": "proxmox", "conn": "lab", "guest": "101", "incomplete": True}  # fmt: skip


@pytest.mark.parametrize("case", ["incomplete", "orphan", "m6"])
def test_held_host_deletes_nothing(tmp_path, at, case):
    """ruling I (decision 0048): an open hold stops EVERY prune delete on the host, even of
    an incomplete net, an orphan intent or a net whose change never started (M6)."""
    p = P(tmp_path, at)
    if case == "incomplete":
        p.net(age=0, incomplete=True, started=False, result=None)
    elif case == "m6":
        p.net(age=0, started=False, result=None)
    else:
        p.add(SAFETY_NET_INTENT, INTENT)
    p.add("host_hold", HOLD)
    (row,) = p.prune()
    assert row.status == "needs_you" and row.name == SNAP
    assert "host held since" in row.why
    assert f"net {SNAP} kept, pruned after `hold release`" in row.why
    assert p.backend.deletes == [] and p.built == [] and p.pruned() == []


@pytest.mark.parametrize(("ack_age", "deleted"), [(23, False), (24, True), (None, False)])
def test_acked_failed_change_is_pruned_after_retention_from_the_ack(tmp_path, at, ack_age,
                                                                    deleted):  # fmt: skip
    """ruling H (decision 0048): a failed change's net is eligible once its needs-human was
    acked after the result row; retention counts from the ack. Still open: kept with the
    needs-human row."""
    p = P(tmp_path, at)
    p.net(age=100, result=("failed", True))
    if ack_age is not None:
        p.add("needs_human_ack", {"tag": "t1", "by": "op", "reason": "ok"}, _hours_ago(ack_age))
    rows = p.prune()
    if deleted:
        assert rows == [] and p.backend.deletes == [("snapshot", SNAP)]
        assert p.pruned() == [("t1", SNAP, "retention")]
    elif ack_age is not None:
        assert rows == [] and p.backend.deletes == []  # acked 23 h ago: kept silently
    else:
        (row,) = rows
        assert "the change is needs-human" in row.why and p.backend.deletes == []


def test_ack_before_the_result_does_not_count(tmp_path, at):
    """ruling H: only an ack AFTER the result row makes the net eligible."""
    p = P(tmp_path, at)
    p.add("needs_human_ack", {"tag": "t1", "by": "op", "reason": "early"}, _hours_ago(200))
    p.net(age=100, result=("failed", True))
    (row,) = p.prune()
    assert "needs-human" in row.why and p.backend.deletes == []


def _lose(p):
    p.backend.guest_raises = GuestMismatch("guest 101 not found")
    p.net(age=100)
    (row,) = p.prune()
    assert "not found (deleted, moved" in row.why and p.backend.guests == 1
    (lost,) = p.env.rows(LOST)
    assert lost.payload["fp"] == ["lab", "pve1", "101"]
    return row


def test_ack_closes_a_lost_net(tmp_path, at):
    """ruling J: a needs_human_ack of the tag later than the lost row closes it: no row, no
    backend call, no delete afterwards."""
    p = P(tmp_path, at)
    _lose(p)
    p.add("needs_human_ack", {"tag": "t1", "by": "op", "reason": "removed by hand"})
    assert p.prune() == [] and p.prune() == []
    assert p.backend.guests == 1 and p.backend.deletes == [] and p.built == ["proxmox"]


def test_same_fingerprint_gives_no_retry(tmp_path, at):
    """ruling J: the same [conn, node, guest] as the lost row: the row is carried, untried."""
    p = P(tmp_path, at)
    row = _lose(p)
    assert p.prune() == [row] and p.prune() == [row]
    assert p.backend.guests == 1 and p.built == ["proxmox"]


def test_changed_fingerprint_gives_one_retry(tmp_path, at):
    """ruling J: the guest was migrated and the config now says pve2: one new attempt; when it
    fails again a new lost row records the new fingerprint, and nothing is retried after."""
    p = P(tmp_path, at)
    _lose(p)
    hv = replace(p.host.hypervisor, node="pve2")
    host = replace(p.host, hypervisor=hv)
    cfg = replace(p.cfg, hosts=(host,))
    (row,) = p.prune(cfg, host)
    assert "not found (deleted, moved" in row.why and p.backend.guests == 2
    assert [r.payload["fp"] for r in p.env.rows(LOST)] == [["lab", "pve1", "101"],
                                                           ["lab", "pve2", "101"]]  # fmt: skip
    assert p.prune(cfg, host) == [row] and p.backend.guests == 2  # not again
    p.backend.guest_raises = None  # and a retry that succeeds is pruned normally
    hv3 = replace(hv, node="pve3")
    cfg3 = replace(cfg, hosts=(replace(host, hypervisor=hv3),))
    assert p.prune(cfg3, cfg3.hosts[0]) == []
    assert p.backend.deletes == [("snapshot", SNAP)] and p.pruned() == [("t1", SNAP, "retention")]


def test_unreadable_orphan_intent_is_one_needs_you_row(tmp_path, at):
    p = P(tmp_path, at)
    p.add(SAFETY_NET_INTENT, INTENT | {"ref": 7})
    (row,) = p.prune()
    assert row.status == "needs_you" and "intent row" in row.why and "unreadable" in row.why
    assert p.backend.deletes == [] and p.built == []


@pytest.mark.parametrize("what", ["ledger", "open_holds", "open_needs_human"])
def test_read_failure_deletes_nothing(tmp_path, at, monkeypatch, what):
    p = P(tmp_path, at)
    p.net(age=100)
    if what == "ledger":
        monkeypatch.setattr(store_mod.Store, "ledger", lambda *a, **k: 1 / 0)
    else:
        monkeypatch.setattr(_run_prune, what, lambda *a, **k: 1 / 0)
    (row,) = p.prune()
    assert row.status == "did_not_run" and "cannot read the ledger" in row.why
    assert p.backend.deletes == [] and p.debs.calls == []


def test_unparseable_at_is_never_deleted(tmp_path, at, monkeypatch):
    """When in doubt, keep: a net row whose `at` does not parse is never old enough."""
    import sys

    monkeypatch.setattr(sys.modules[__name__], "_hours_ago", lambda h: "not a time")
    p = P(tmp_path, at)
    p.net(age=100)
    (net,) = p.env.rows(SAFETY_NET)
    assert net.at == "not a time"
    assert p.prune() == [] and p.backend.deletes == []


def test_plain_did_not_run_result_is_pruned_after_retention(tmp_path, at):
    p = P(tmp_path, at)
    p.net("young", age=23, result=("did_not_run", False), ref="autohotfix-20261123-1300-0000aaaa")
    p.net(age=24, result=("did_not_run", False))
    assert p.prune() == []
    assert p.backend.deletes == [("snapshot", SNAP)]


def test_kill_switch_after_the_last_change_stops_prune(tmp_path, monkeypatch):
    """decision 0034: the kill switch is read again right before prune; set after the last
    change, prune does not run."""
    from autohotfix.engine import _run_host
    from autohotfix.state.controls import KILL_SET

    calls = []
    monkeypatch.setattr(_run_host, "prune_host", lambda *a: calls.append(a) or [])
    env = Env(tmp_path, _apt_doc(hv="snapshot"))

    def changes(*a, **k):
        a[3].ledger_append(KILL_SET, None, {"by": "op", "reason": "incident"})
        return []

    monkeypatch.setattr(_run_host, "run_changes", changes)
    rep = env.run()
    assert calls == []
    assert any(r.status == "kill_switch" for r in rep.rows)
