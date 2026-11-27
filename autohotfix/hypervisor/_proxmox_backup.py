# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Proxmox backup nets: take by vzdump, find by notes, delete (decisions 0048, 0051).

A finished backup is recorded as ref=<volid>, where=<storage>. A backup whose take did not end
cleanly (or whose volid is unknown) is recorded as ref="notes:<description>", where=<storage>,
incomplete: delete removes every backup of the guest whose notes equal that description, and
refuses while a vzdump task of the guest is still running. The injected clock is monotonic, so
a backup is never picked by time: only by notes (the description is sent as notes-template).
"""

from autohotfix.config.model import Hypervisor
from autohotfix.hypervisor import _proxmox_names as names
from autohotfix.hypervisor.base import Clock, HvFailed, NetFailed, NetTaken, Sleep
from autohotfix.hypervisor.proxmox_api import PveApi, pve_path, wait_pve_task

BACKUP_S, OTHER_S = 3600, 600


def _rows(data: object, what: str) -> list[dict]:
    if not isinstance(data, list) or not all(isinstance(r, dict) for r in data):
        raise HvFailed(f"proxmox returned an unreadable {what}")
    return data


def _content(api: PveApi, hv: Hypervisor, storage: str) -> list[dict]:
    path = pve_path("nodes", hv.node, "storage", storage, "content")
    return _rows(api.get(path, content="backup", vmid=hv.vmid), "backup list")


def take_backup(
    api: PveApi, hv: Hypervisor, description: str, sleep: Sleep, clock: Clock
) -> NetTaken:
    storage = names.storage_id(hv.backup_storage)
    note = names.notes(description)
    marker = NetTaken("backup", names.NOTES_PREFIX + note, storage, True)
    try:
        upid = api.post(
            pve_path("nodes", hv.node, "vzdump"),
            vmid=hv.vmid,
            storage=storage,
            mode="snapshot",
            compress="zstd",
            **{"notes-template": note},
        )
        if not isinstance(upid, str) or not upid.startswith("UPID:"):
            raise HvFailed("proxmox did not return a task id")
    except HvFailed as e:
        raise NetFailed(e.why, marker) from None
    try:
        ok = wait_pve_task(api, str(hv.node), upid, BACKUP_S, sleep, clock)
    except HvFailed as e:
        try:  # stop it, or it keeps running and later writes an unrecorded backup
            api.delete(pve_path("nodes", hv.node, "tasks", upid))
        except HvFailed:
            pass
        raise NetFailed(e.why, marker) from None
    if not ok:
        raise NetFailed("proxmox backup task failed", marker)
    try:
        rows = _content(api, hv, storage)
    except HvFailed as e:
        raise NetFailed(e.why, marker) from None
    mine = [r for r in rows if r.get("vmid") == hv.vmid and r.get("notes") == note]
    if len(mine) != 1:
        raise NetFailed(f"expected one backup with notes {note!r}, found {len(mine)}", marker)
    try:
        return NetTaken(
            "backup", names.volid(mine[0].get("volid"), storage, int(hv.vmid)), storage, False
        )
    except HvFailed as e:
        raise NetFailed(e.why, marker) from None


def _remove(api, hv, storage, vid, sleep, clock) -> None:
    out = api.delete(pve_path("nodes", hv.node, "storage", storage, "content", vid))
    task = isinstance(out, str) and out.startswith("UPID:")
    if task and not wait_pve_task(api, str(hv.node), out, OTHER_S, sleep, clock):
        raise HvFailed(f"proxmox task failed: delete backup {vid}")


def refuse_active(api: PveApi, hv: Hypervisor, what: str, **typefilter: str) -> None:
    """HvFailed while a task of the guest (of `typefilter`, when given) is listed as active:
    a take that has not ended may still create the net (ruling T)."""
    path = pve_path("nodes", hv.node, "tasks")
    if _rows(api.get(path, source="active", vmid=hv.vmid, **typefilter), "task list"):
        raise HvFailed(f"a {what} task of this guest is still running; retry later")


def delete_backup(api: PveApi, hv: Hypervisor, payload: dict, sleep: Sleep, clock: Clock) -> int:
    """How many backups were removed (0: none was there)."""
    storage = names.storage_id(payload.get("where"))
    ref = payload.get("ref")
    if isinstance(ref, str) and ref.startswith(names.NOTES_PREFIX):
        note = names.notes(ref[len(names.NOTES_PREFIX) :])
        refuse_active(api, hv, "backup", typefilter="vzdump")
        wanted = [
            names.volid(r.get("volid"), storage, int(hv.vmid))
            for r in _content(api, hv, storage)
            if r.get("vmid") == hv.vmid and r.get("notes") == note
        ]
    else:
        vid = names.volid(ref, storage, int(hv.vmid))
        listed = {r.get("volid") for r in _content(api, hv, storage)}
        wanted = [vid] if vid in listed else []
    for vid in wanted:
        _remove(api, hv, storage, vid, sleep, clock)
    return len(wanted)
