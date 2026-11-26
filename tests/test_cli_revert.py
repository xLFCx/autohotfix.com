# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix revert show|apply` (decision 0027: snapshot revert is button-only; decision 0048
rules 7 and 8, ruling B). A FakeBackend per kind records every revert and the ledger as it was
at call time; nothing contacts a host, a hypervisor or the network."""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

from autohotfix import _cli_revert, cli
from autohotfix.engine._run_net import SAFETY_NET, SAFETY_NET_INTENT, NetFns
from autohotfix.engine._run_prune_net import LOST, PRUNED
from autohotfix.hypervisor.base import Capacity, GuestFacts, GuestMismatch, HvFailed
from autohotfix.state.lock import host_lock
from autohotfix.state.store import Store
from tests.engine.test_run import APP, Env, _doc, _host

MAC = "bc:24:11:00:00:01"
SNAP = "autohotfix-20261124-1200-0123abcd"
GUID = "0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9"
FP = "ab" * 32
CONNS = {
    "proxmox": {"id": "lab", "kind": "proxmox", "url": "https://pve1.example:8006",
                "token_id": "autohotfix@pve!snap", "tls_fingerprint": FP},
    "vmware": {"id": "esx1", "kind": "vmware", "url": "https://esx1.example",
               "user": "autohotfix@vsphere.local", "tls_fingerprint": FP},
    "hyperv": {"id": "hv1", "kind": "hyperv", "addr": "hv1.example", "ssh_user": "autohotfix"},
}  # fmt: skip
GUESTS = {
    "proxmox": {"kind": "proxmox", "cluster": "lab", "vmid": 101, "node": "pve1",
                "guest_type": "lxc", "pre_risky": "snapshot"},
    "vmware": {"kind": "vmware", "cluster": "esx1", "vm": GUID, "pre_risky": "snapshot"},
    "hyperv": {"kind": "hyperv", "cluster": "hv1", "vm": GUID, "pre_risky": "snapshot"},
}  # fmt: skip
WHO = ("--by", "op", "--reason", "the update broke the app")
HOLD_WHY = f"reverted to snapshot {SNAP}; verify, then `hold release`"
NOT_OURS = "not a recorded snapshot of web1"
BOOT = ["config_bootstrap"]


class FakeBackend:
    def __init__(self, env, kind="proxmox", *, macs=(MAC,), guest_raises=None,
                 revert_raises=None):  # fmt: skip
        self.env, self.kind = env, kind
        self.supports = frozenset({"snapshot"})
        self.macs = frozenset(macs)
        self.guest_raises, self.revert_raises = guest_raises, revert_raises
        self.reverts: list[tuple] = []
        self.kinds_at_call: list[list[str]] = []

    def guest(self, hv):
        if self.guest_raises is not None:
            raise self.guest_raises
        ref = "101" if self.kind == "proxmox" else GUID
        return GuestFacts(ref, "pve1", True, self.macs,
                          (Capacity("local-zfs", 100, 1, True, ""),), None)  # fmt: skip

    def revert(self, hv, payload, sleep, clock):
        self.kinds_at_call.append([r.kind for r in self.env.rows()])
        self.reverts.append((payload["kind"], payload["ref"]))
        if self.revert_raises is not None:
            raise self.revert_raises


class R:
    """One revert setup: a config with one host on a connection of `kind`."""

    def __init__(self, tmp_path, monkeypatch, kind="proxmox", **backend_kw):
        h = _host("web1", "192.0.2.10", [APP])
        h["hypervisor"] = GUESTS[kind]
        doc = _doc([h])
        doc["hypervisors"] = [CONNS[kind]]
        self.kind = kind
        self.env = Env(tmp_path, doc)
        self.backend = FakeBackend(self.env, kind, **backend_kw)
        self.built: list[str] = []
        self.runners = 0
        fns = NetFns(backend_for=self._backend_for, macs=lambda runner: frozenset({MAC}))
        monkeypatch.setattr(_cli_revert, "_NET", fns)
        monkeypatch.setattr(_cli_revert, "_make_runner", self._runner)
        monkeypatch.setattr(_cli_revert, "_sleep", lambda s: None)

    def _backend_for(self, conn, secrets_dir, known_hosts):
        self.built.append(conn.kind)
        return self.backend

    def _runner(self, host, key, kh):
        self.runners += 1
        return object()

    def payload(self, *, ref=SNAP, kind="snapshot", incomplete=False, tag="t1"):
        conn = CONNS[self.kind]["id"]
        guest = "101" if self.kind == "proxmox" else GUID
        return {"host": "web1", "tag": tag, "kind": kind, "ref": ref, "where": "pve1",
                "backend": self.kind, "conn": conn, "guest": guest, "incomplete": incomplete}  # fmt: skip

    def net(self, row_kind=SAFETY_NET, **kw):
        p = self.payload(**kw)
        self.env.append(row_kind, "web1", p)
        return p

    def cmd(self, capsys, action, *args):
        base = ["revert", action, "--state", str(self.env.state), "--config-dir",
                str(self.env.cfg), "--host", "web1"]  # fmt: skip
        if action == "apply":
            base += ["--secrets-dir", str(self.env.tmp / "secrets"), "--known-hosts",
                     str(self.env.tmp / "kh"), "--key", str(self.env.keys / "web1")]  # fmt: skip
        code = cli.main([*base, *args])
        out, err = capsys.readouterr()
        return code, out, err

    def apply(self, capsys, snap=SNAP, confirm=SNAP, who=WHO):
        return self.cmd(capsys, "apply", "--snapshot", snap, "--confirm", confirm, *who)

    def kinds(self):
        return [r.kind for r in self.env.rows()]


@pytest.fixture
def r(tmp_path, monkeypatch):
    return R(tmp_path, monkeypatch)


def test_show_states_what_is_lost(r, capsys):
    """decision 0027: show states what would be lost; it is read-only (no backend, no row)."""
    r.net()
    (row,) = r.env.rows(SAFETY_NET)
    before = r.kinds()
    code, out, err = r.cmd(capsys, "show", "--snapshot", SNAP)
    assert code == 0, err
    got = json.loads(out)
    assert got == {"host": "web1", "snapshot": SNAP, "backend": "proxmox", "taken_at": row.at,
                   "loses": f"everything written on web1 since {row.at}"}  # fmt: skip
    assert r.kinds() == before and r.built == [] and r.runners == 0


def test_apply_requires_matching_confirm(r, capsys):
    """decision 0027: --confirm must equal the snapshot name exactly; --by/--reason required."""
    r.net()
    before = r.kinds()
    for confirm in (SNAP.upper(), SNAP + " ", SNAP[:-1], ""):
        code, _, err = r.apply(capsys, confirm=confirm)
        assert code == 2 and "--confirm" in err
    with pytest.raises(SystemExit) as e:
        r.cmd(capsys, "apply", "--snapshot", SNAP, *WHO)
    assert e.value.code == 2
    for who in (("--by", "op"), ("--by", " ", "--reason", "x"), ("--by", "op", "--reason", "")):
        with pytest.raises(SystemExit) as e:
            r.apply(capsys, who=who)
        assert e.value.code == 2
    assert r.kinds() == before and r.backend.reverts == [] and r.built == []


def _none(r):
    pass


def _intent_only(r):
    r.net(SAFETY_NET_INTENT)


def _pruned(r):
    r.net()
    r.env.append(PRUNED, "web1", {"host": "web1", "tag": "t1", "kind": "snapshot", "ref": SNAP,
                                  "reason": "retention"})  # fmt: skip


def _lost(r):
    r.net()
    r.env.append(LOST, "web1", {"host": "web1", "tag": "t1", "kind": "snapshot", "ref": SNAP,
                                "guest": "101", "why": "gone", "fp": None})  # fmt: skip


def _incomplete(r):
    r.net(incomplete=True)


def _other_ref(r):
    r.net(ref="autohotfix-20261124-1200-ffffffff")


def _other_host(r):
    r.env.append(SAFETY_NET, "web1", r.payload() | {"host": "web2"})


@pytest.mark.parametrize(
    "setup", [_none, _intent_only, _pruned, _lost, _incomplete, _other_ref, _other_host]
)
def test_only_recorded_unpruned_snapshots(r, capsys, setup):
    """decisions 0027, 0048 rule 7 + addendum: only a complete, unpruned, not-lost safety_net
    row of that host and ref is selectable; an intent row is never a net. Refused before any
    backend call or row, by show and by apply alike."""
    setup(r)
    before = r.kinds()
    code, _, err = r.cmd(capsys, "show", "--snapshot", SNAP)
    assert code == 2 and NOT_OURS in err
    code, _, err = r.apply(capsys)
    assert code == 2 and NOT_OURS in err
    assert r.kinds() == before and r.backend.reverts == [] and r.built == []


def test_backup_net_says_restore_from_proxmox(r, capsys):
    """decisions 0027, 0048 rule 7: a backup net is restored by hand in Proxmox."""
    vol = "pbs1:backup/ct/101/2026-11-24T12:00:00Z"
    r.net(kind="backup", ref=vol)
    before = r.kinds()
    for action in ("show", "apply"):
        extra = ("--confirm", vol, *WHO) if action == "apply" else ()
        code, _, err = r.cmd(capsys, action, "--snapshot", vol, *extra)
        assert code == 2 and f"restore {vol} from Proxmox" in err
    assert r.kinds() == before and r.backend.reverts == [] and r.built == []


@pytest.mark.parametrize("kind", ["proxmox", "vmware", "hyperv"])
def test_apply_writes_revert_and_hold(tmp_path, monkeypatch, capsys, kind):
    """decisions 0027, 0048 rules 7-8: the backend is rebuilt from the row's connection; the
    host_hold row is written BEFORE the call (a crash mid-revert leaves the host held), then
    snapshot_revert {host, snapshot, backend, by, reason, ok}."""
    r = R(tmp_path, monkeypatch, kind)
    r.net()
    code, out, err = r.apply(capsys)
    assert code == 0, err
    assert r.built == [kind] and r.backend.reverts == [("snapshot", SNAP)]
    assert r.backend.kinds_at_call == [[*BOOT, SAFETY_NET, "host_hold"]]  # the hold first
    (hold,) = r.env.rows("host_hold")
    assert hold.payload["reason"] == HOLD_WHY and hold.host_id == "web1"
    (rev,) = r.env.rows("snapshot_revert")
    assert rev.payload == {"host": "web1", "snapshot": SNAP, "backend": kind, "by": "op",
                           "reason": "the update broke the app", "ok": True}  # fmt: skip
    got = json.loads(out)
    assert got["ok"] is True and got["snapshot"] == SNAP and got["hold"] == HOLD_WHY
    assert r.kinds() == [*BOOT, SAFETY_NET, "host_hold", "snapshot_revert"]
    assert cli.main(["hold", "list", "--state", str(r.env.state)]) == 0
    assert [h["reason"] for h in json.loads(capsys.readouterr().out)] == [HOLD_WHY]


@pytest.mark.parametrize("exc", [HvFailed("rollback task failed"), RuntimeError("boom")])
def test_failure_after_call_is_exit_1_with_hold(tmp_path, monkeypatch, capsys, exc):
    """decision 0027: a failure once the revert call was sent is exit 1; the hold stays and
    the snapshot_revert row says ok: false."""
    r = R(tmp_path, monkeypatch, revert_raises=exc)
    r.net()
    code, _, err = r.apply(capsys)
    assert code == 1 and str(exc) in err
    assert r.backend.reverts == [("snapshot", SNAP)]
    (hold,) = r.env.rows("host_hold")
    assert hold.payload["reason"] == HOLD_WHY
    (rev,) = r.env.rows("snapshot_revert")
    assert rev.payload["ok"] is False and rev.payload["snapshot"] == SNAP


@pytest.mark.parametrize(
    "change,want",
    [
        ({"conn": "gone"}, "connection lab, the net was taken on gone"),
        ({"backend": "vmware"}, "connection lab is proxmox"),
        ({"guest": "102"}, "the configured guest is 101"),
    ],
    ids=["conn-gone", "kind-differs", "guest-differs"],
)
def test_config_changed_since_the_snapshot_refuses(r, capsys, change, want):
    """decision 0048 rule 8, ruling B: the row's connection, kind and guest must still match
    the CURRENT config, else refused (exit 2) before any backend call, hold or row."""
    r.env.append(SAFETY_NET, "web1", r.payload() | change)
    before = r.kinds()
    code, _, err = r.apply(capsys)
    assert code == 2 and "config changed since the snapshot: " in err and want in err
    assert r.kinds() == before and r.backend.reverts == [] and r.built == []


@pytest.mark.parametrize(
    "kw,want",
    [
        ({"macs": ("bc:24:11:00:00:99",)}, "does not match host web1"),
        ({"guest_raises": GuestMismatch("guest 101 is on pve2, config says pve1")}, "pve2"),
        ({"guest_raises": HvFailed("proxmox unreachable")}, "proxmox unreachable"),
    ],
    ids=["mac-mismatch", "guest-mismatch", "hv-failed"],
)
def test_guest_not_reproven_refuses(tmp_path, monkeypatch, capsys, kw, want):
    """decision 0048 rules 1 and 8: a guest whose identity is not re-proven is never touched:
    exit 2, no hold, no revert, no row."""
    r = R(tmp_path, monkeypatch, **kw)
    r.net()
    before = r.kinds()
    code, _, err = r.apply(capsys)
    assert code == 2 and want in err
    assert r.kinds() == before and r.backend.reverts == []


def test_lock_is_held_second_apply_refuses(r, capsys, monkeypatch):
    """decision 0032: revert holds the host lock; a concurrent writer makes it refuse."""
    r.net()
    monkeypatch.setattr(_cli_revert, "_LOCK_TIMEOUT_S", 0.0)
    before = r.kinds()
    with host_lock(r.env.state, "web1"):
        code, _, err = r.apply(capsys)
    assert code == 2 and "host lock busy" in err
    assert r.kinds() == before and r.backend.reverts == []


def test_hold_write_failure_means_no_revert(r, capsys, monkeypatch):
    """decision 0027: the hold is written first; when it cannot be, nothing is reverted."""
    r.net()
    real = Store.ledger_append

    def append(self, kind, host_id, payload):
        if kind == "host_hold":
            raise OSError("disk full")
        return real(self, kind, host_id, payload)

    monkeypatch.setattr(Store, "ledger_append", append)
    code, _, err = r.apply(capsys)
    assert code == 2 and "could not be recorded" in err and r.backend.reverts == []
    assert r.env.rows("host_hold") == [] and r.env.rows("snapshot_revert") == []


def test_engine_never_imports_revert():
    """decision 0027: revert is button-only: nothing under autohotfix/engine imports the
    revert command or calls any backend `revert`."""
    root = Path(_cli_revert.__file__).parent / "engine"
    files = sorted(root.rglob("*.py"))
    assert files
    for f in files:
        tree = ast.parse(f.read_text(), str(f))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                names = [node.module or ""] + [a.name for a in node.names]
                assert not any("_cli_revert" in n or n == "cli" for n in names), f
            elif isinstance(node, ast.Import):
                assert not any("_cli_revert" in a.name for a in node.names), f
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                assert node.func.attr != "revert", f
