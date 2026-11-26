# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Real Proxmox safety nets against a lab container (decisions 0048, 0050, 0051, 0027).

Runs only when every variable of ``NET_VARS`` is set; Proxmox only (VMware and Hyper-V have
no lab). Everything goes through the production code paths: the connection's Backend from
`hypervisor.factory.backend_for` (`ProxmoxBackend` over `PinnedHttps`), the net plan and
take of `engine._run_net` with a real ledger `Store` in a tmp dir, `engine._run_prune.
prune_host` and the CLI's `revert show` / `revert apply` / `hold release`.

1. A snapshot is taken, listed by Proxmox, and pruned once its change's result row passed
   and the retention period is over (``snapshot_retention_h`` is at least 1, so prune is
   handed a clock one retention period plus 5 minutes ahead): it is gone from the listing.
2. The same with a backup to ``AHF_LAB_BACKUP_STORAGE``, found by its notes.
3. A snapshot is taken, THEN a marker file is written in the container (in /var/tmp: on the
   rootfs, never a tmpfs, so a restart alone cannot remove it); `revert apply` rolls back to
   the snapshot, so the marker is gone; the test releases the hold the revert wrote, and
   prune removes that snapshot.

Safety: only the vmids of ``AHF_LAB_ALLOWED_VMIDS`` are ever named; the container must
already run (the test never starts a guest); no ``autohotfix-*`` snapshot may exist before;
every snapshot and backup the test creates is removed afterwards even when the body failed
(`_body_then_restore`), and none is left. The token secret is never printed.
"""

from __future__ import annotations

import io
import json
import os
import secrets
import time
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from autohotfix import cli
from autohotfix._cli_run import _make_runner
from autohotfix.approve import bootstrap
from autohotfix.config.access import hypervisor_for
from autohotfix.config.model import Config, Host
from autohotfix.config.write import load_live
from autohotfix.engine._run_net import SAFETY_NET, net_plan_for, take_and_record
from autohotfix.engine._run_plan import HostPlan
from autohotfix.engine._run_prune import PruneFns, prune_host
from autohotfix.engine._run_prune_net import PRUNED
from autohotfix.engine.record import record_result, record_start
from autohotfix.engine.run import RunCtx
from autohotfix.hypervisor.factory import backend_for
from autohotfix.hypervisor.https import PinnedHttps
from autohotfix.hypervisor.identity import target_macs
from autohotfix.hypervisor.plan import NetPlan, identity_problem
from autohotfix.hypervisor.proxmox_api import PveApi, pve_path, wait_pve_task
from autohotfix.hypervisor.secret import read_secret
from autohotfix.state.holds import open_holds
from autohotfix.state.store import Store
from autohotfix.target.runner import SshRunner
from tests.lab.test_change_lab import _body_then_restore
from tests.test_minors import _full

PVE_VARS = (
    "AHF_LAB_PVE_URL",
    "AHF_LAB_PVE_TOKEN_ID",
    "AHF_LAB_PVE_SECRETS_DIR",
    "AHF_LAB_PVE_FINGERPRINT",
    "AHF_LAB_PVE_NODE",
    "AHF_LAB_ALLOWED_VMIDS",
)
NET_VARS = (
    *PVE_VARS,
    "AHF_LAB_CT_VMID",
    "AHF_LAB_BACKUP_STORAGE",
    "AHF_LAB_HOST",
    "AHF_LAB_KEY",
    "AHF_LAB_KNOWN_HOSTS",
)


def lab_env_set(names) -> bool:
    return all(os.environ.get(v) for v in names)


pytestmark = pytest.mark.skipif(not lab_env_set(NET_VARS), reason="AHF_LAB_* not set")

CONN = "lab"  # the connection id: the secret file is <secrets dir>/proxmox-lab.token
RETENTION_H = 1  # the config minimum (snapshot_retention_h >= 1)
UP_WAIT_S = 600.0
TASK_S = 1800.0
SNAP_PREFIX = "autohotfix-"
NOTES_PREFIX = "autohotfix "


def allowed_vmids() -> frozenset[int]:
    raw = os.environ["AHF_LAB_ALLOWED_VMIDS"].replace(",", " ").split()
    return frozenset(int(x) for x in raw)


def checked_vmid(var: str) -> int:
    """The vmid in ``var``; refuses (before anything is contacted) one outside the allowlist."""
    vmid = int(os.environ[var])
    if vmid not in allowed_vmids():
        pytest.fail(f"{var}={vmid} is not in AHF_LAB_ALLOWED_VMIDS: refusing to touch it")
    return vmid


def lab_doc(host_id: str, addr: str, vmid: int, guest_type: str, pre_risky: str,
            units: list[dict] | None = None) -> dict:  # fmt: skip
    """One host on the lab's Proxmox connection; nothing else in the config."""
    doc = _full()
    h = doc["hosts"][0]
    h.update(id=host_id, addr=addr, ssh_user="root", sudo=False, os="debian13")
    h.update(approved=True, paused_until=None, web=[], trees=[], reboot="ask",
             reboot_group=None, units=units or [])  # fmt: skip
    h["apt"] = {"enabled": False, "exclude": [], "origins_off": []}
    h["windows"] = {"deploy": [], "reboot": [], "tz": "UTC"}
    hv = {"kind": "proxmox", "cluster": CONN, "vmid": vmid, "node": os.environ["AHF_LAB_PVE_NODE"],
          "guest_type": guest_type, "pre_risky": pre_risky}  # fmt: skip
    if pre_risky == "backup":
        hv["backup_storage"] = os.environ["AHF_LAB_BACKUP_STORAGE"]
    h["hypervisor"] = hv
    doc["hosts"] = [h]
    doc["hypervisors"] = [{"id": CONN, "kind": "proxmox", "url": os.environ["AHF_LAB_PVE_URL"],
                           "token_id": os.environ["AHF_LAB_PVE_TOKEN_ID"],
                           "tls_fingerprint": os.environ["AHF_LAB_PVE_FINGERPRINT"]}]  # fmt: skip
    doc["global"]["snapshot_retention_h"] = RETENTION_H
    return doc


def lab_config(root: Path, doc: dict) -> tuple[Path, Path, Config]:
    """A config dir and state DB of its own under ``root``, and the loaded Config."""
    root.mkdir(parents=True)
    cfg, db = root / "cfg", root / "state.db"
    store = Store(db)
    try:
        bootstrap(cfg, doc, "lab-test", store)
    finally:
        store.close()
    return cfg, db, load_live(cfg)[1]


def lab_ctx(cfg: Path, db: Path, known_hosts: Path) -> RunCtx:
    """The run context the engine functions read; old apt rollback copies are never pruned
    here (the lab test writes nothing there)."""
    return RunCtx(
        config_dir=cfg, state=db, keys_dir=cfg.parent / "keys", known_hosts=known_hosts,
        make_runner=_make_runner, fetchers={}, now=lambda: datetime.now(UTC),
        prune=PruneFns(debs=lambda runner, hours: None),
        secrets_dir=Path(os.environ["AHF_LAB_PVE_SECRETS_DIR"]),
    )  # fmt: skip


def new_tag(what: str) -> str:
    return f"lab-{what}-{secrets.token_hex(4)}"


@dataclass
class Pve:
    """The test's own view of Proxmox (listings and cleanup), over the same pinned HTTPS and
    secret file as the backend. Every call names an allowlisted vmid."""

    api: PveApi
    node: str

    @classmethod
    def of(cls, conf: Config) -> Pve:
        conn = next(c for c in conf.hypervisors if c.id == CONN)
        u = urlsplit(conn.url or "")
        https = PinnedHttps(u.hostname or "", u.port or 443, conn.tls_fingerprint or b"",
                            kind="proxmox")  # fmt: skip
        secret = read_secret(Path(os.environ["AHF_LAB_PVE_SECRETS_DIR"]), conn)
        return cls(PveApi(conn, secret, https), os.environ["AHF_LAB_PVE_NODE"])

    def _vmid(self, vmid: int) -> int:
        assert vmid in allowed_vmids(), f"vmid {vmid} is not allowlisted"
        return vmid

    def _wait(self, upid: object, what: str) -> None:
        if isinstance(upid, str) and upid.startswith("UPID:"):
            ok = wait_pve_task(self.api, self.node, upid, TASK_S, time.sleep, time.monotonic)
            assert ok, f"proxmox task failed: {what}"

    def snapshots(self, vmid: int, gtype: str) -> set[str]:
        rows = self.api.get(pve_path("nodes", self.node, gtype, self._vmid(vmid), "snapshot"))
        assert isinstance(rows, list), "unreadable snapshot list"
        return {r["name"] for r in rows if isinstance(r, dict) and r.get("name") != "current"}

    def delete_snapshot(self, vmid: int, gtype: str, name: str) -> None:
        assert name.startswith(SNAP_PREFIX), name
        path = pve_path("nodes", self.node, gtype, self._vmid(vmid), "snapshot", name)
        self._wait(self.api.delete(path), f"delete snapshot {name}")

    def backups(self, vmid: int, storage: str) -> list[dict]:
        path = pve_path("nodes", self.node, "storage", storage, "content")
        rows = self.api.get(path, content="backup", vmid=self._vmid(vmid))
        assert isinstance(rows, list), "unreadable backup list"
        return [r for r in rows if isinstance(r, dict) and r.get("vmid") == vmid]

    def delete_backup(self, vmid: int, storage: str, volid: str) -> None:
        self._vmid(vmid)
        path = pve_path("nodes", self.node, "storage", storage, "content", volid)
        self._wait(self.api.delete(path), f"delete backup {volid}")


def prove_guest(conf: Config, host: Host, runner, secrets_dir: Path, known_hosts: Path):
    """(hv, backend, guest facts) once the configured guest shares a MAC with the host the
    runner reaches (0048 rule 1); fails, before any write, when it does not or is not running."""
    hv, conn = hypervisor_for(conf, host.id)
    backend = backend_for(conn, secrets_dir, known_hosts)
    guest = backend.guest(hv)
    bad = identity_problem(guest, target_macs(runner), host.id)
    assert bad is None, f"ABORT before any write: {bad}"
    if not guest.running:
        pytest.fail(f"guest {hv.vmid} is not running: start it first (the test never starts it)")
    return hv, backend, guest


def wait_ssh(runner, timeout_s: float = UP_WAIT_S) -> None:
    deadline = time.monotonic() + timeout_s
    last = ""
    while time.monotonic() < deadline:
        try:
            if runner.run(["true"], timeout=20.0).rc == 0:
                return
            last = "rc != 0"
        except Exception as e:  # noqa: BLE001 - restarting: keep waiting
            last = type(e).__name__
        time.sleep(5)
    pytest.fail(f"host did not answer over SSH within {timeout_s:g}s (last: {last})")


def cli_main(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = cli.main(argv)
    return rc, out.getvalue(), err.getvalue()


def _passed(store: Store, host: Host, tag: str) -> None:
    """The change of ``tag`` ran and passed: change_started, then its result row."""
    record_start(store, host.id, tag, "apt", "apt", {})
    record_result(store, "change_apt", host.id, {"mode": "apply", "tree": "apt", "tag": tag,
                                                 "outcome": "passed", "all_checks_ran": True})  # fmt: skip


def _take(ctx: RunCtx, conf: Config, host: Host, runner, db: Path, tag: str, kind: str):
    hp = HostPlan()
    plan = net_plan_for(ctx, conf, host, runner, hp)
    assert isinstance(plan, NetPlan) and plan.ok and plan.kind == kind, plan
    store = Store(db)
    try:
        taken = take_and_record(ctx, store, host, hp, tag)
        assert taken is not None and not taken.incomplete, taken
        _passed(store, host, tag)
    finally:
        store.close()
    return taken


def _prune(ctx: RunCtx, conf: Config, host: Host, runner, db: Path, tag: str, ref: str) -> None:
    later = datetime.now(UTC) + timedelta(hours=RETENTION_H, minutes=5)
    store = Store(db)
    try:
        rows = prune_host(ctx, conf, host, runner, store, later)
        assert rows == [], rows
        pruned = [r.payload for r in store.ledger(host.id) if r.kind == PRUNED]
    finally:
        store.close()
    assert {(p["tag"], p["ref"], p["reason"]) for p in pruned} >= {(tag, ref, "retention")}, pruned


def test_net_lab(tmp_path):
    vmid = checked_vmid("AHF_LAB_CT_VMID")
    storage = os.environ["AHF_LAB_BACKUP_STORAGE"]
    key, kh = Path(os.environ["AHF_LAB_KEY"]), Path(os.environ["AHF_LAB_KNOWN_HOSTS"])
    sdir = Path(os.environ["AHF_LAB_PVE_SECRETS_DIR"])
    addr = os.environ["AHF_LAB_HOST"]
    snap_cfg, snap_db, snap_conf = lab_config(tmp_path / "snap",
                                              lab_doc("lab", addr, vmid, "lxc", "snapshot"))  # fmt: skip
    bk_cfg, bk_db, bk_conf = lab_config(tmp_path / "backup",
                                        lab_doc("lab", addr, vmid, "lxc", "backup"))  # fmt: skip
    host = snap_conf.hosts[0]
    runner = SshRunner(host, key, kh)
    pve = Pve.of(snap_conf)
    prove_guest(snap_conf, host, runner, sdir, kh)
    stale = {s for s in pve.snapshots(vmid, "lxc") if s.startswith(SNAP_PREFIX)}
    assert not stale, f"lab is not clean: autohotfix snapshots exist before the test: {stale}"
    backups0 = {r.get("volid") for r in pve.backups(vmid, storage)}
    marker = f"/var/tmp/ahf-lab-marker-{secrets.token_hex(4)}"
    observed: dict[str, object] = {}

    def body() -> None:
        # 1. snapshot, listed, pruned.
        ctx = lab_ctx(snap_cfg, snap_db, kh)
        tag = new_tag("snap")
        taken = _take(ctx, snap_conf, host, runner, snap_db, tag, "snapshot")
        observed["snapshot"] = taken.ref
        assert taken.ref in pve.snapshots(vmid, "lxc"), "the snapshot is not listed"
        _prune(ctx, snap_conf, host, runner, snap_db, tag, taken.ref)
        assert taken.ref not in pve.snapshots(vmid, "lxc"), "prune left the snapshot"

        # 2. backup, found by its notes, pruned.
        ctx = lab_ctx(bk_cfg, bk_db, kh)
        tag = new_tag("bk")
        bk_host = bk_conf.hosts[0]  # pre_risky backup: the snapshot config's host would refuse
        taken = _take(ctx, bk_conf, bk_host, runner, bk_db, tag, "backup")
        observed["backup"] = taken.ref
        mine = [r for r in pve.backups(vmid, storage) if r.get("notes") == f"autohotfix {tag}"]
        assert [r.get("volid") for r in mine] == [taken.ref], mine
        assert taken.where == storage, taken
        _prune(ctx, bk_conf, bk_host, runner, bk_db, tag, taken.ref)
        assert taken.ref not in {r.get("volid") for r in pve.backups(vmid, storage)}, "backup left"

        # 3. snapshot, THEN the marker; revert; the marker is gone; release the hold.
        ctx = lab_ctx(snap_cfg, snap_db, kh)
        tag = new_tag("rev")
        taken = _take(ctx, snap_conf, host, runner, snap_db, tag, "snapshot")
        ref = taken.ref
        observed["revert_snapshot"] = ref
        assert runner.run(["touch", "--", marker]).rc == 0
        assert runner.run(["test", "-e", marker]).rc == 0, "positive control: marker not written"
        common = ["--state", str(snap_db), "--config-dir", str(snap_cfg), "--host", host.id,
                  "--snapshot", ref]  # fmt: skip
        rc, out, err = cli_main(["revert", "show", *common])
        assert rc == 0, (rc, err)
        assert json.loads(out)["snapshot"] == ref, out
        rc, out, err = cli_main(["revert", "apply", *common, "--secrets-dir", str(sdir),
                                 "--known-hosts", str(kh), "--key", str(key), "--confirm", ref,
                                 "--by", "lab-test", "--reason", "lab: revert test"])  # fmt: skip
        observed["revert_apply"] = {"rc": rc, "err": err[-300:]}
        assert rc == 0, (rc, err)
        row = json.loads(out)
        assert (row["ok"], row["target_check"]) == (True, "macs-matched"), row
        wait_ssh(runner)
        assert runner.run(["test", "-e", marker]).rc == 1, "the marker survived the revert"
        store = Store(snap_db)
        try:
            assert host.id in open_holds(store), "revert apply left no hold"
        finally:
            store.close()
        rc, out, err = cli_main(["hold", "release", "--state", str(snap_db), "--host", host.id,
                                 "--by", "lab-test", "--reason", "lab: revert verified"])  # fmt: skip
        assert rc == 0, (rc, err)
        store = Store(snap_db)
        try:
            assert host.id not in open_holds(store), "the hold is still open"
        finally:
            store.close()
        _prune(ctx, snap_conf, host, runner, snap_db, tag, ref)
        assert ref not in pve.snapshots(vmid, "lxc"), "prune left the revert snapshot"

    def restore() -> list[str]:
        errors: list[str] = []
        try:
            for s in sorted(pve.snapshots(vmid, "lxc")):
                if s.startswith(SNAP_PREFIX):
                    pve.delete_snapshot(vmid, "lxc", s)
        except Exception as e:  # noqa: BLE001 - keep cleaning the rest
            errors.append(f"snapshots: {type(e).__name__}: {e}")
        try:
            for r in pve.backups(vmid, storage):
                vid, notes = r.get("volid"), str(r.get("notes") or "")
                if vid not in backups0 and notes.startswith(NOTES_PREFIX):
                    pve.delete_backup(vmid, storage, str(vid))
        except Exception as e:  # noqa: BLE001
            errors.append(f"backups: {type(e).__name__}: {e}")
        try:
            if runner.run(["rm", "-f", "--", marker], timeout=30.0).rc != 0:
                errors.append("marker: rm failed")
        except Exception as e:  # noqa: BLE001
            errors.append(f"marker: {type(e).__name__}: {e}")
        return errors

    _body_then_restore(body, restore)
    print("LAB-OBSERVED", json.dumps(observed, sort_keys=True, default=str))
    left = {s for s in pve.snapshots(vmid, "lxc") if s.startswith(SNAP_PREFIX)}
    assert not left, f"autohotfix snapshots left behind: {left}"
    new = {r.get("volid") for r in pve.backups(vmid, storage)} - backups0
    assert not new, f"backups left behind: {new}"
    for db in (snap_db, bk_db):
        store = Store(db)
        try:
            assert any(r.kind == SAFETY_NET for r in store.ledger()), f"no net recorded in {db}"
        finally:
            store.close()
