# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Hyper-V backend: checkpoint and restore over PowerShell and OpenSSH (decisions 0048, 0051).

EXPERIMENTAL: there is no Hyper-V lab; it is tested against fake replies modelled on the cmdlets'
output only.

Net refs: ref=<checkpoint name>, where=<the VM's SnapshotFileLocation>. The VM id is the
lowercase VMId GUID and the checkpoint name is checked before any call. Capacity: one entry per
volume holding a VHD (each checkpoint's .avhdx grows beside its parent), need_snapshot(sum of
those VHDs' virtual sizes), plus the SnapshotFileLocation volume at need_snapshot(0).
"""

import re

from autohotfix.config.model import Hypervisor
from autohotfix.hypervisor import _hyperv_list as lister
from autohotfix.hypervisor.base import (
    Capacity,
    Clock,
    GuestFacts,
    GuestMismatch,
    HvFailed,
    NetFailed,
    NetTaken,
    Sleep,
)
from autohotfix.hypervisor.hyperv_runner import PsRunner
from autohotfix.hypervisor.listing import GuestList
from autohotfix.hypervisor.names import valid_snapshot_name as snapshot_name
from autohotfix.hypervisor.plan import need_snapshot

READ_S, CHECKPOINT_S, REMOVE_S, RESTORE_S = 120, 600, 600, 900
PASSTHROUGH = "VM has passthrough disks that a checkpoint does not cover"
NO_DISKS = "VM reports no disks: a checkpoint would cover nothing"
_GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")
# VMState values whose checkpoint list can be trusted. "Other" and every *Critical state (the
# VM's storage is unreachable) are not: such a VM is never read as "has no checkpoints".
_STATES = frozenset(
    {
        "Running", "Off", "Saved", "Paused", "Starting", "Stopping", "Saving", "Pausing",
        "Resuming", "Reset", "FastSaved", "FastSaving", "Hibernated", "ComponentServicing",
        "ForceShutdown", "ForceReboot",
    }
)  # fmt: skip


def vm_id(hv: Hypervisor) -> str:
    if not isinstance(hv.vm, str) or not _GUID.fullmatch(hv.vm):
        raise HvFailed(f"refusing VM id {hv.vm!r}: not a lowercase VMId GUID")
    return hv.vm


def _get(d: object, key: str, typ: type, what: str):
    v = d.get(key) if isinstance(d, dict) else None
    if not isinstance(v, typ) or (typ is int and (isinstance(v, bool) or v < 0)):
        raise HvFailed(f"hyper-v returned an unreadable {what}")
    return v


def _state(reply: dict) -> str:
    state = _get(reply, "state", str, "VM state")
    if state not in _STATES:
        raise HvFailed(f"hyper-v VM is in state {state!r}; its checkpoints cannot be trusted")
    return state


def _found(reply: dict, uuid: str) -> dict:
    if _get(reply, "found", bool, "VM lookup") is False:
        raise GuestMismatch(f"guest {uuid} not found")
    return reply


def _line(d: object, key: str, what: str) -> str:
    v = _get(d, key, str, what).strip()
    if not v or len(v) > 1024 or _CTRL.search(v):
        raise HvFailed(f"hyper-v returned an unreadable {what}")
    return v


def _where(reply: dict) -> str:
    return _line(reply, "snapshot_location", "snapshot file location")


def _capacity(g: dict, where: str) -> tuple[Capacity, ...]:
    """One entry per distinct VHD volume (the .avhdx grows beside its parent), need from the
    disks' virtual sizes; plus the SnapshotFileLocation volume at the 2 GiB floor unless it is
    one of those volumes. A passthrough disk, or no disk at all, adds an entry that is never
    ok."""
    vols: dict[str, list] = {}  # volume id -> [label, free, total bytes]
    passthrough = False
    for d in _get(g, "disks", list, "disk list"):
        if _get(d, "passthrough", bool, "disk kind"):
            passthrough = True
            continue
        path = _line(d, "path", "VHD path")
        size = _get(d, "size", int, "VHD size")
        vol = _line(d, "volume", "VHD volume id")
        free = _get(d, "volume_free", int, "VHD volume free space")
        label = path.rsplit("\\", 1)[0] or path
        entry = vols.setdefault(vol, [label, free, 0])
        entry[1] = min(entry[1], free)
        entry[2] += size
    caps = [Capacity(lbl, free, need_snapshot(total), True, "") for lbl, free, total in
            vols.values()]  # fmt: skip
    snap_vol = _line(g, "snapshot_volume", "snapshot volume id")
    free = _get(g, "free", int, "free space")
    if snap_vol in vols:
        i = list(vols).index(snap_vol)
        caps[i] = Capacity(caps[i].where, min(caps[i].free, free), caps[i].need_snapshot, True, "")
    else:
        caps.append(Capacity(where, free, need_snapshot(0), True, ""))
    if passthrough:
        caps.append(Capacity("passthrough disk", 0, need_snapshot(0), False, PASSTHROUGH))
    elif not vols:  # the snapshot volume alone would pass plan_net's "no disks" check
        caps.append(Capacity("no disks", 0, need_snapshot(0), False, NO_DISKS))
    return tuple(caps)


def _payload(p: object, verb: str) -> str:
    if not isinstance(p, dict):
        raise HvFailed("hyperv net payload is not a mapping")
    if p.get("kind") != "snapshot":
        raise HvFailed(f"hyperv can only {verb} a snapshot net, not {p.get('kind')!r}")
    return snapshot_name(p.get("ref"))


class HypervBackend:
    kind = "hyperv"
    supports = frozenset({"snapshot"})

    def __init__(self, runner: PsRunner, conn_id: str = "") -> None:
        self._r = runner
        self._conn_id = conn_id

    def list_guests(self) -> GuestList:
        """Read-only (0055); `.skipped` names each VM left out."""
        return lister.list_guests(self._r, self._conn_id)

    def _names(self, uuid: str) -> tuple[str, list[str]]:
        """(state, checkpoint names). Only a found VM in a trusted state whose list was read."""
        reply = _found(self._r.call("list", {"vm": uuid}, READ_S), uuid)
        state = _state(reply)
        snaps = _get(reply, "snapshots", list, "checkpoint list")
        return state, [_get(s, "name", str, "checkpoint name") for s in snaps]

    def guest(self, hv: Hypervisor) -> GuestFacts:
        uuid = vm_id(hv)
        g = _found(self._r.call("guest", {"vm": uuid}, READ_S), uuid)
        running = _state(g) == "Running"
        where = _where(g)
        macs = set()
        for m in _get(g, "macs", list, "MAC list"):
            if not isinstance(m, str):
                raise HvFailed("hyper-v returned an unreadable MAC address")
            if m.strip() and m.strip() != "000000000000":  # dynamic MAC not yet assigned
                macs.add(m.strip())
        return GuestFacts(uuid, where, running, frozenset(macs), _capacity(g, where), None)

    def intent(
        self, hv: Hypervisor, kind: str, name: str, description: str, guest: GuestFacts
    ) -> NetTaken:
        """No I/O: ref=name, where=guest.where, the SnapshotFileLocation `take` reports."""
        if kind != "snapshot":
            raise HvFailed(f"hyperv cannot take a {kind}")
        return NetTaken(kind, snapshot_name(name), guest.where, True)

    def take(
        self, hv: Hypervisor, kind: str, name: str, description: str, sleep: Sleep, clock: Clock
    ) -> NetTaken:
        try:
            if kind != "snapshot":
                raise HvFailed(f"hyperv cannot take a {kind}")
            snapshot_name(name)
            uuid = vm_id(hv)
            if not isinstance(description, str):
                raise HvFailed("snapshot description must be text")
            where = _where(_found(self._r.call("guest", {"vm": uuid}, READ_S), uuid))
            if name in self._names(uuid)[1]:
                raise HvFailed(f"a checkpoint named {name} already exists")
        except HvFailed as e:
            raise NetFailed(e.why) from None
        # From the request on, the checkpoint may exist: every failure is incomplete.
        taken = NetTaken("snapshot", name, where, True)
        try:
            reply = self._r.call("checkpoint", {"vm": uuid, "name": name}, CHECKPOINT_S)
            _found(reply, uuid)
            if _get(reply, "name", str, "checkpoint name") != name:
                raise HvFailed(f"hyper-v created a checkpoint not named {name}")
            count = self._names(uuid)[1].count(name)
        except HvFailed as e:
            raise NetFailed(e.why, taken) from None
        if count != 1:
            raise NetFailed(f"checkpoint {name} is listed {count} times after the request", taken)
        return NetTaken("snapshot", name, where, False)

    def delete(self, hv: Hypervisor, payload: dict, sleep: Sleep, clock: Clock) -> int:
        ref = _payload(payload, "delete")
        uuid = vm_id(hv)
        try:
            _, names = self._names(uuid)
        except GuestMismatch:
            raise HvFailed(f"guest {uuid} not found; its checkpoint list cannot be read") from None
        if names.count(ref) > 1:
            raise HvFailed(f"hyper-v lists more than one checkpoint named {ref}; refusing")
        if ref not in names:
            return 0  # already gone: a retried prune must not fail forever
        reply = self._r.call("remove", {"vm": uuid, "name": ref}, REMOVE_S)
        if _get(_found(reply, uuid), "removed", int, "remove count") != 1:
            raise HvFailed(f"hyper-v did not remove checkpoint {ref}")
        return 1

    def revert(self, hv: Hypervisor, payload: dict, sleep: Sleep, clock: Clock) -> None:
        ref = _payload(payload, "revert")
        uuid = vm_id(hv)
        _, names = self._names(uuid)
        if names.count(ref) != 1:
            raise HvFailed(f"checkpoint {ref} found {names.count(ref)} times on guest {uuid}")
        reply = _found(self._r.call("restore", {"vm": uuid, "name": ref}, RESTORE_S), uuid)
        was = _get(reply, "was_running", bool, "prior power state")
        _get(reply, "started", bool, "start result")
        state = _get(reply, "state", str, "VM state after restore")
        if was and state != "Running":
            raise HvFailed(f"guest {uuid} was running but is {state!r} after the restore")

    def restart_container(self, hv: Hypervisor, sleep: Sleep, clock: Clock) -> None:
        raise HvFailed("hyperv: container restart is not supported")
