# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Proxmox VE backend: snapshot, backup, revert, container restart (decisions 0048, 0051).

Net refs: a snapshot is ref=<snapshot name>, where=<node>; a backup is ref=<volid>, where=<storage>.
"""

from autohotfix.config.model import Hypervisor
from autohotfix.hypervisor._proxmox_disks import (
    backup_capacity,
    parse_disks,
    parse_macs,
    snapshot_capacity,
)
from autohotfix.hypervisor.base import (
    Clock,
    GuestFacts,
    GuestMismatch,
    HvFailed,
    NetFailed,
    NetTaken,
    Sleep,
)
from autohotfix.hypervisor.proxmox_api import PveApi, pve_path, wait_pve_task

SNAPSHOT_S, BACKUP_S, OTHER_S = 600, 3600, 600


class ProxmoxBackend:
    kind = "proxmox"
    supports = frozenset({"snapshot", "backup", "restart_ct"})

    def __init__(self, api: PveApi) -> None:
        self._api = api

    def _guest_path(self, hv: Hypervisor, *rest: object) -> str:
        return pve_path("nodes", hv.node, hv.guest_type, hv.vmid, *rest)

    def _wait(
        self, hv: Hypervisor, upid: object, timeout: float, sleep: Sleep, clock: Clock
    ) -> bool:
        if not isinstance(upid, str) or not upid.startswith("UPID:"):
            raise HvFailed("proxmox did not return a task id")
        return wait_pve_task(self._api, str(hv.node), upid, timeout, sleep, clock)

    def _wait_ok(self, hv, upid, what: str, timeout, sleep, clock) -> None:
        if not self._wait(hv, upid, timeout, sleep, clock):
            raise HvFailed(f"proxmox task failed: {what}")

    def guest(self, hv: Hypervisor) -> GuestFacts:
        rows = self._api.get(pve_path("cluster", "resources"), type="vm")
        row = next((r for r in rows if isinstance(r, dict) and r.get("vmid") == hv.vmid), None)
        if row is None:
            raise GuestMismatch(f"guest {hv.vmid} not found")
        if row.get("node") != hv.node:
            raise GuestMismatch(f"guest {hv.vmid} is on {row.get('node')}, config says {hv.node}")
        if row.get("type") != hv.guest_type:
            raise GuestMismatch(
                f"guest {hv.vmid} is of type {row.get('type')}, config says {hv.guest_type}"
            )
        cfg = self._api.get(self._guest_path(hv, "config"))
        storages = self._api.get(pve_path("nodes", hv.node, "storage"))
        if not isinstance(cfg, dict) or not isinstance(storages, list):
            raise HvFailed("proxmox returned an unreadable guest config")
        disks = parse_disks(cfg, str(hv.guest_type))
        return GuestFacts(
            ref=str(hv.vmid),
            where=str(hv.node),
            running=row.get("status") == "running",
            macs=parse_macs(cfg),
            capacity=snapshot_capacity(disks, storages, str(hv.guest_type)),
            backup=backup_capacity(disks, storages, hv.backup_storage),
        )

    def take(
        self, hv: Hypervisor, kind: str, name: str, description: str, sleep: Sleep, clock: Clock
    ) -> NetTaken:
        if kind == "snapshot":
            return self._take_snapshot(hv, name, description, sleep, clock)
        if kind == "backup":
            return self._take_backup(hv, description, sleep, clock)
        raise NetFailed(f"proxmox cannot take a {kind}")

    def _take_snapshot(self, hv, name, description, sleep, clock) -> NetTaken:
        params = {"snapname": name, "description": description}
        if hv.guest_type == "qemu":
            params["vmstate"] = 0
        try:
            upid = self._api.post(self._guest_path(hv, "snapshot"), **params)
        except HvFailed as e:
            raise NetFailed(e.why) from None
        taken = NetTaken("snapshot", name, str(hv.node), True)
        try:
            ok = self._wait(hv, upid, SNAPSHOT_S, sleep, clock)
        except HvFailed as e:
            raise NetFailed(e.why, taken) from None
        if not ok:
            raise NetFailed(f"proxmox snapshot task failed for {name}")
        if name not in self._snapshot_names(hv):
            raise NetFailed(f"snapshot {name} is not in the snapshot list after the task")
        return NetTaken("snapshot", name, str(hv.node), False)

    def _snapshot_names(self, hv: Hypervisor) -> set[str]:
        rows = self._api.get(self._guest_path(hv, "snapshot"))
        return {
            r["name"]
            for r in rows
            if isinstance(r, dict) and r.get("name") not in (None, "current")
        }

    def _take_backup(self, hv, description, sleep, clock) -> NetTaken:
        storage = hv.backup_storage
        if not storage:
            raise NetFailed("no backup_storage configured")
        start = clock()
        try:
            upid = self._api.post(
                pve_path("nodes", hv.node, "vzdump"),
                vmid=hv.vmid,
                storage=storage,
                mode="snapshot",
                compress="zstd",
                **{"notes-template": description},
            )
        except HvFailed as e:
            raise NetFailed(e.why) from None
        try:
            ok = self._wait(hv, upid, BACKUP_S, sleep, clock)
        except HvFailed as e:
            raise NetFailed(e.why, NetTaken("backup", "", storage, True)) from None
        if not ok:
            raise NetFailed("proxmox backup task failed")
        try:
            rows = self._api.get(
                pve_path("nodes", hv.node, "storage", storage, "content"),
                content="backup",
                vmid=hv.vmid,
            )
        except HvFailed as e:
            raise NetFailed(e.why) from None
        fresh = [
            r for r in rows if isinstance(r, dict) and r.get("ctime", 0) >= start and r.get("volid")
        ]
        if not fresh:
            raise NetFailed(
                f"backup finished but no new backup of {hv.vmid} is listed on {storage}"
            )
        newest = max(fresh, key=lambda r: r["ctime"])
        return NetTaken("backup", newest["volid"], storage, False)

    def delete(self, hv: Hypervisor, payload: dict, sleep: Sleep, clock: Clock) -> None:
        ref = str(payload["ref"])
        if payload.get("kind") == "backup":
            storage = str(payload["where"])
            out = self._api.delete(pve_path("nodes", hv.node, "storage", storage, "content", ref))
            if isinstance(out, str) and out.startswith("UPID:"):
                self._wait_ok(hv, out, f"delete backup {ref}", OTHER_S, sleep, clock)
            return
        if ref not in self._snapshot_names(hv):
            return  # already gone: a retried prune must not fail forever
        upid = self._api.delete(self._guest_path(hv, "snapshot", ref))
        self._wait_ok(hv, upid, f"delete snapshot {ref}", OTHER_S, sleep, clock)

    def revert(self, hv: Hypervisor, payload: dict, sleep: Sleep, clock: Clock) -> None:
        ref = str(payload["ref"])
        status = self._api.get(self._guest_path(hv, "status", "current"))
        running = isinstance(status, dict) and status.get("status") == "running"
        params = {"start": 1} if running and hv.guest_type == "qemu" else {}
        upid = self._api.post(self._guest_path(hv, "snapshot", ref, "rollback"), **params)
        self._wait_ok(hv, upid, f"rollback to {ref}", OTHER_S, sleep, clock)
        if running and hv.guest_type == "lxc":
            upid = self._api.post(self._guest_path(hv, "status", "start"))
            self._wait_ok(hv, upid, "start after rollback", OTHER_S, sleep, clock)

    def restart_container(self, hv: Hypervisor, sleep: Sleep, clock: Clock) -> None:
        if hv.guest_type != "lxc":
            raise HvFailed(f"guest {hv.vmid} is not a container")
        upid = self._api.post(self._guest_path(hv, "status", "reboot"))
        self._wait_ok(hv, upid, "container reboot", OTHER_S, sleep, clock)
