# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Proxmox VE backend: snapshot, backup, revert, container restart (decisions 0048, 0051).

Net refs: a snapshot is ref=<snapshot name>, where=<node>. A backup is ref=<volid>, where=<storage>,
or ref="notes:<description>" when its volid is unknown (see _proxmox_backup). Every name and id is
checked (_proxmox_names) before any call.
"""

from autohotfix.config.model import Hypervisor
from autohotfix.hypervisor import _proxmox_backup as backup
from autohotfix.hypervisor import _proxmox_list as lister
from autohotfix.hypervisor import _proxmox_names as names
from autohotfix.hypervisor._proxmox_disks import (
    backup_capacity,
    backup_targets,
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
from autohotfix.hypervisor.listing import GuestList
from autohotfix.hypervisor.proxmox_api import PveApi, pve_path, wait_pve_task

SNAPSHOT_S, OTHER_S = 600, 600


class ProxmoxBackend:
    kind = "proxmox"
    supports = frozenset({"snapshot", "backup", "restart_ct"})

    def __init__(self, api: PveApi, conn_id: str = "") -> None:
        self._api = api
        self._conn_id = conn_id

    def list_guests(self) -> GuestList:
        """Read-only (0055); `.skipped` names each guest left out for an unreadable config."""
        return lister.list_guests(self._api, self._conn_id)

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
        if not isinstance(rows, list):
            raise HvFailed("proxmox returned an unreadable guest list")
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
            backup_targets=backup_targets(disks, storages),
        )

    def intent(
        self, hv: Hypervisor, kind: str, name: str, description: str, guest: GuestFacts
    ) -> NetTaken:
        """No I/O. snapshot: ref=name, where=node. backup: the marker take_backup records for a
        take that did not end cleanly, ref="notes:<description>", where=backup_storage."""
        if kind == "snapshot":
            return NetTaken(kind, names.snapshot_name(name), names.node_name(hv.node), True)
        if kind == "backup":
            storage = names.storage_id(hv.backup_storage)
            return NetTaken(kind, names.NOTES_PREFIX + names.notes(description), storage, True)
        raise HvFailed(f"proxmox cannot take a {kind}")

    def take(
        self, hv: Hypervisor, kind: str, name: str, description: str, sleep: Sleep, clock: Clock
    ) -> NetTaken:
        try:
            if kind == "snapshot":
                names.snapshot_name(name)
                names.node_name(hv.node)
            elif kind == "backup":
                names.notes(description)
                names.storage_id(hv.backup_storage)
            else:
                raise HvFailed(f"proxmox cannot take a {kind}")
        except HvFailed as e:
            raise NetFailed(e.why) from None
        if kind == "backup":
            return backup.take_backup(self._api, hv, description, sleep, clock)
        return self._take_snapshot(hv, name, description, sleep, clock)

    def _take_snapshot(self, hv, name, description, sleep, clock) -> NetTaken:
        params = {"snapname": name, "description": description}
        if hv.guest_type == "qemu":
            params["vmstate"] = 0
        # From the POST on, the request may have been accepted: every failure is incomplete.
        taken = NetTaken("snapshot", name, str(hv.node), True)
        try:
            upid = self._api.post(self._guest_path(hv, "snapshot"), **params)
            if not self._wait(hv, upid, SNAPSHOT_S, sleep, clock):
                raise HvFailed(f"proxmox snapshot task failed for {name}")
            listed = name in self._snapshot_names(hv)
        except HvFailed as e:
            raise NetFailed(e.why, taken) from None
        if not listed:
            raise NetFailed(f"snapshot {name} is not in the snapshot list after the task", taken)
        return NetTaken("snapshot", name, str(hv.node), False)

    def _snapshot_names(self, hv: Hypervisor) -> set[str]:
        rows = self._api.get(self._guest_path(hv, "snapshot"))
        if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
            raise HvFailed("proxmox returned an unreadable snapshot list")
        return {
            r["name"] for r in rows if isinstance(r.get("name"), str) and r["name"] != "current"
        }

    def delete(self, hv: Hypervisor, payload: dict, sleep: Sleep, clock: Clock) -> int:
        """How many objects were removed (0: already gone). Refused while a task of the guest
        is active (ruling T: a take may still be creating the net)."""
        kind = payload.get("kind")
        if kind == "backup":
            return backup.delete_backup(self._api, hv, payload, sleep, clock)
        if kind != "snapshot":
            raise HvFailed(f"proxmox cannot delete a {kind!r} net")
        ref = names.snapshot_name(payload.get("ref"))
        names.node_name(payload.get("where"))
        backup.refuse_active(self._api, hv, "proxmox")
        if ref not in self._snapshot_names(hv):
            return 0  # already gone: a retried prune must not fail forever
        upid = self._api.delete(self._guest_path(hv, "snapshot", ref))
        self._wait_ok(hv, upid, f"delete snapshot {ref}", OTHER_S, sleep, clock)
        return 1

    def revert(self, hv: Hypervisor, payload: dict, sleep: Sleep, clock: Clock) -> None:
        if payload.get("kind") == "backup":
            raise HvFailed(f"restore {payload.get('ref')} from Proxmox")
        ref = names.snapshot_name(payload.get("ref"))
        names.node_name(payload.get("where"))
        status = self._api.get(self._guest_path(hv, "status", "current"))
        state = status.get("status") if isinstance(status, dict) else None
        if state not in ("running", "stopped"):
            raise HvFailed("proxmox returned an unreadable guest status")
        running = state == "running"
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
