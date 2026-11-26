# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Hyper-V backend: checkpoint and restore over PowerShell and OpenSSH (decisions 0048, 0051).

EXPERIMENTAL: there is no Hyper-V lab; it is tested against fake replies modelled on the cmdlets'
output only.

Net refs: ref=<checkpoint name>, where=<the VM's SnapshotFileLocation>. The VM id is the
lowercase VMId GUID and the checkpoint name is checked before any call. Capacity is one entry:
the free bytes of the volume holding SnapshotFileLocation vs need_snapshot(sum of VHD FileSize).
"""

import re

from autohotfix.config.model import Hypervisor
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
from autohotfix.hypervisor.plan import need_snapshot

READ_S, CHECKPOINT_S, REMOVE_S, RESTORE_S = 120, 600, 600, 900
PASSTHROUGH = "VM has passthrough disks that a checkpoint does not cover"
_SNAP = re.compile(r"autohotfix-\d{8}-\d{4}-[0-9a-f]{8}")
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


def snapshot_name(name: object) -> str:
    if not isinstance(name, str) or not _SNAP.fullmatch(name):
        raise HvFailed(f"refusing snapshot name {name!r}: not an autohotfix snapshot name")
    return name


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


def _where(reply: dict) -> str:
    loc = _get(reply, "snapshot_location", str, "snapshot file location").strip()
    if not loc or len(loc) > 1024 or _CTRL.search(loc):
        raise HvFailed("hyper-v returned an unreadable snapshot file location")
    return loc


def _payload(p: object, verb: str) -> str:
    if not isinstance(p, dict):
        raise HvFailed("hyperv net payload is not a mapping")
    if p.get("kind") != "snapshot":
        raise HvFailed(f"hyperv can only {verb} a snapshot net, not {p.get('kind')!r}")
    return snapshot_name(p.get("ref"))


class HypervBackend:
    kind = "hyperv"
    supports = frozenset({"snapshot"})

    def __init__(self, runner: PsRunner) -> None:
        self._r = runner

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
        disks = _get(g, "disks", list, "disk list")
        total, passthrough = 0, False
        for d in disks:
            if _get(d, "passthrough", bool, "disk kind"):
                passthrough = True
            else:
                total += _get(d, "file_size", int, "VHD file size")
        free = _get(g, "free", int, "free space")
        need = need_snapshot(total)
        cap = (
            Capacity(where, 0, need, False, PASSTHROUGH)
            if passthrough
            else Capacity(where, free, need, True, "")
        )
        return GuestFacts(uuid, where, running, frozenset(macs), (cap,), None)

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

    def delete(self, hv: Hypervisor, payload: dict, sleep: Sleep, clock: Clock) -> None:
        ref = _payload(payload, "delete")
        uuid = vm_id(hv)
        try:
            _, names = self._names(uuid)
        except GuestMismatch:
            raise HvFailed(f"guest {uuid} not found; its checkpoint list cannot be read") from None
        if names.count(ref) > 1:
            raise HvFailed(f"hyper-v lists more than one checkpoint named {ref}; refusing")
        if ref not in names:
            return  # already gone: a retried prune must not fail forever
        reply = self._r.call("remove", {"vm": uuid, "name": ref}, REMOVE_S)
        if _get(_found(reply, uuid), "removed", int, "remove count") != 1:
            raise HvFailed(f"hyper-v did not remove checkpoint {ref}")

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
