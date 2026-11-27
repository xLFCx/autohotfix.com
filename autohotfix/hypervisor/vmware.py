# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The VMware vSphere backend over vim25 SOAP: snapshot and revert (decisions 0048, 0051).

EXPERIMENTAL: there is no VMware lab; it is tested against hand-written vim25 responses only.

Net refs: ref=<snapshot name>, where=<datastore name holding the VM's .vmx> (from
config.files.vmPathName), or the first datastore the VM uses when that path is unreadable. The VM
id is the lowercase instanceUuid and the snapshot name is checked before any call.
"""

import re
from collections.abc import Callable

from autohotfix.config.model import Hypervisor
from autohotfix.hypervisor import _vmware_list as lister
from autohotfix.hypervisor import _vmware_props as props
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
from autohotfix.hypervisor.listing import GuestList
from autohotfix.hypervisor.names import valid_snapshot_name as snapshot_name
from autohotfix.hypervisor.vmware_soap import MoRef, VimSession, kid, moref, retrieve
from autohotfix.hypervisor.vmware_soap import wait_vim_task_why as _wait

CREATE_S, REMOVE_S, REVERT_S, POWER_S = 600, 600, 600, 600
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_GUEST_PATHS = [
    "config.hardware.device",
    "config.files.vmPathName",
    "storage.perDatastoreUsage",
    "runtime.powerState",
]
_DS_PATHS = ["summary.name", "summary.freeSpace", "summary.accessible"]


def vm_uuid(hv: Hypervisor) -> str:
    if not isinstance(hv.vm, str) or not _UUID.fullmatch(hv.vm):
        raise HvFailed(f"refusing VM id {hv.vm!r}: not a lowercase instanceUuid")
    return hv.vm


def _payload(p: object) -> None:
    if not isinstance(p, dict):
        raise HvFailed("vmware net payload is not a mapping")


class VmwareBackend:
    kind = "vmware"
    supports = frozenset({"snapshot"})

    def __init__(self, session_factory: Callable[[], VimSession], conn_id: str = "") -> None:
        self._session = session_factory
        self._conn_id = conn_id

    def list_guests(self) -> GuestList:
        """Read-only (0055); `.skipped` names each VM left out."""
        return lister.list_guests(self._session, self._conn_id)

    def _find(self, s: VimSession, uuid: str) -> MoRef:
        assert s.search_index is not None
        reply = s.call("FindByUuid", s.search_index, uuid=uuid, vmSearch=True, instanceUuid=True)
        rv = kid(reply, "returnval")
        if rv is None:
            raise GuestMismatch(f"guest {uuid} not found")
        vm = moref(rv)
        if vm.type != "VirtualMachine":
            raise HvFailed("vmware FindByUuid returned something other than a VM")
        return vm

    def _ok(self, s, task_el, what: str, timeout: float, sleep: Sleep, clock: Clock) -> None:
        ok, msg = _wait(s, moref(kid(task_el, "returnval")), timeout, sleep, clock)
        if not ok:
            raise HvFailed(f"vmware task failed: {what}" + (f" ({msg})" if msg else ""))

    def guest(self, hv: Hypervisor) -> GuestFacts:
        uuid = vm_uuid(hv)
        with self._session() as s:
            vm = self._find(s, uuid)
            p = retrieve(s, vm, _GUEST_PATHS)
            dev = props.parse_devices(p.get("config.hardware.device"))
            running = props.power_state(p) == "poweredOn"
            usage = props.parse_usage(p.get("storage.perDatastoreUsage"))
            caps = tuple(
                props.datastore_capacity(ds, provisioned, retrieve(s, ds, _DS_PATHS), dev)
                for ds, provisioned in usage
            )
        if dev.uncovered - {ds.value for ds, _ in usage}:
            # an independent/RDM disk on a datastore the usage list does not name
            caps += (Capacity("(unlisted datastore)", 0, 0, False, props.UNCOVERED),)
        where = props.config_datastore(p) or (caps[0].where if caps else "")
        return GuestFacts(uuid, where, running, dev.macs, caps, None)

    def intent(
        self, hv: Hypervisor, kind: str, name: str, description: str, guest: GuestFacts
    ) -> NetTaken:
        """No I/O: ref=name, where=guest.where, the same datastore `take` reports (the .vmx
        datastore, else the first datastore the VM uses)."""
        if kind != "snapshot":
            raise HvFailed(f"vmware cannot take a {kind}")
        return NetTaken(kind, snapshot_name(name), guest.where, True)

    def take(
        self, hv: Hypervisor, kind: str, name: str, description: str, sleep: Sleep, clock: Clock
    ) -> NetTaken:
        try:
            if kind != "snapshot":
                raise HvFailed(f"vmware cannot take a {kind}")
            snapshot_name(name)
            uuid = vm_uuid(hv)
            if not isinstance(description, str):
                raise HvFailed("snapshot description must be text")
        except HvFailed as e:
            raise NetFailed(e.why) from None
        taken: NetTaken | None = None
        try:
            with self._session() as s:
                vm = self._find(s, uuid)
                p = retrieve(s, vm, ["config.files.vmPathName", "storage.perDatastoreUsage"])
                where = props.config_datastore(p) or self._first_ds(s, p)
                # From the request on, the snapshot may exist: every failure is incomplete.
                taken = NetTaken("snapshot", name, where, True)
                task = s.call("CreateSnapshot_Task", vm, name=name, description=description,
                              memory=False, quiesce=False)  # fmt: skip
                self._ok(s, task, f"create snapshot {name}", CREATE_S, sleep, clock)
                listed = self._snapshot(s, vm, name)
        except HvFailed as e:
            raise NetFailed(e.why, taken) from None
        if listed is None:
            raise NetFailed(f"snapshot {name} is not in the snapshot list after the task", taken)
        return NetTaken("snapshot", name, where, False)

    def _first_ds(self, s: VimSession, p: dict) -> str:
        usage = props.parse_usage(p.get("storage.perDatastoreUsage"))
        if not usage:
            raise HvFailed("vmware reports no datastore for the VM")
        name = retrieve(s, usage[0][0], ["summary.name"]).get("summary.name")
        if name is None or not (name.text or "").strip():
            raise HvFailed(f"vmware returned no name for datastore {usage[0][0].value}")
        return (name.text or "").strip()

    def _snapshot(self, s: VimSession, vm: MoRef, ref: str) -> MoRef | None:
        """The snapshot by name. An unset tree means "no snapshots" only on a connected VM: an
        inaccessible or orphaned one has `snapshot` unset while its snapshots exist on disk."""
        p = retrieve(s, vm, ["runtime.connectionState", "snapshot"])
        state = props.connection_state(p)
        if state != "connected":
            raise HvFailed(f"vmware VM {vm.value} is {state}; its snapshot list cannot be trusted")
        return props.find_snapshot(p.get("snapshot"), ref)

    def delete(self, hv: Hypervisor, payload: dict, sleep: Sleep, clock: Clock) -> int:
        _payload(payload)
        if payload.get("kind") != "snapshot":
            raise HvFailed(f"vmware cannot delete a {payload.get('kind')!r} net")
        ref = snapshot_name(payload.get("ref"))
        uuid = vm_uuid(hv)
        with self._session() as s:
            vm = self._find(s, uuid)
            snap = self._snapshot(s, vm, ref)
            if snap is None:
                return 0  # already gone: a retried prune must not fail forever
            task = s.call("RemoveSnapshot_Task", snap, removeChildren=False)
            self._ok(s, task, f"remove snapshot {ref}", REMOVE_S, sleep, clock)
        return 1

    def revert(self, hv: Hypervisor, payload: dict, sleep: Sleep, clock: Clock) -> None:
        _payload(payload)
        if payload.get("kind") != "snapshot":
            raise HvFailed(f"vmware can only revert a snapshot net, not {payload.get('kind')!r}")
        ref = snapshot_name(payload.get("ref"))
        uuid = vm_uuid(hv)
        with self._session() as s:
            vm = self._find(s, uuid)
            was_on = props.power_state(retrieve(s, vm, ["runtime.powerState"])) == "poweredOn"
            snap = self._snapshot(s, vm, ref)
            if snap is None:
                raise HvFailed(f"snapshot {ref} not found on guest {uuid}")
            task = s.call("RevertToSnapshot_Task", snap)
            self._ok(s, task, f"revert to {ref}", REVERT_S, sleep, clock)
            if not was_on:
                return
            if props.power_state(retrieve(s, vm, ["runtime.powerState"])) == "poweredOn":
                return  # a snapshot with memory comes back running
            task = s.call("PowerOnVM_Task", vm)
            self._ok(s, task, "power on after revert", POWER_S, sleep, clock)

    def restart_container(self, hv: Hypervisor, sleep: Sleep, clock: Clock) -> None:
        raise HvFailed("vmware: container restart is not supported")
