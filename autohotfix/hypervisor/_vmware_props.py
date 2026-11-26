# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Reading vim25 VirtualMachine properties into backend facts (decisions 0048, 0051). EXPERIMENTAL.

Every shape is checked: a missing or malformed value raises HvFailed, never an AttributeError,
and an unreadable power state is never assumed.
"""

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass

from autohotfix.hypervisor.base import Capacity, HvFailed
from autohotfix.hypervisor.plan import need_snapshot
from autohotfix.hypervisor.vmware_soap import MoRef, kid, kids, local, moref, text, xsi_type

UNCOVERED = "VM has independent/RDM disks that a snapshot does not cover"
_POWER = frozenset({"poweredOn", "poweredOff", "suspended"})
_RDM = "VirtualDiskRawDiskMappingVer1BackingInfo"
_DS_PATH = re.compile(r"\[([^\]]+)\]")


@dataclass(frozen=True)
class Devices:
    macs: frozenset[str]
    uncovered: frozenset[str]  # datastore MoRef values holding an independent/RDM disk
    uncovered_unknown: bool  # an independent/RDM disk whose datastore could not be read


def _int(s: str | None, what: str) -> int:
    try:
        n = int((s or "").strip())
    except ValueError:
        raise HvFailed(f"vmware returned an unreadable {what}") from None
    if n < 0:
        raise HvFailed(f"vmware returned an unreadable {what}")
    return n


def parse_devices(val: ET.Element | None) -> Devices:
    if val is None:
        raise HvFailed("vmware returned no device list for the VM")
    macs: set[str] = set()
    bad: set[str] = set()
    unknown = False
    for dev in val:
        mac = text(dev, "macAddress")
        if mac:  # every VirtualEthernetCard subclass carries macAddress; nothing else does
            macs.add(mac.strip())
        if xsi_type(dev) != "VirtualDisk":
            continue
        backing = kid(dev, "backing")
        if backing is None:
            raise HvFailed("vmware returned a disk without a backing")
        mode = text(backing, "diskMode") or ""
        if xsi_type(backing) == _RDM or mode.startswith("independent_"):
            ds = kid(backing, "datastore")
            if ds is not None and ds.text:
                bad.add(ds.text.strip())
            else:
                unknown = True
    return Devices(frozenset(macs), frozenset(bad), unknown)


def parse_usage(val: ET.Element | None) -> list[tuple[MoRef, int]]:
    """storage.perDatastoreUsage as [(datastore, provisioned bytes)], in the server's order.

    Provisioned = committed + uncommitted: parity with Proxmox's provisioned `size=`, and
    conservative for a thin disk that may still grow.
    """
    if val is None:
        return []
    out = []
    for u in val:
        used = _int(text(u, "committed"), "committed size")
        more = _int(text(u, "uncommitted"), "uncommitted size")
        out.append((moref(kid(u, "datastore")), used + more))
    return out


def datastore_capacity(
    ds: MoRef, provisioned: int, props: dict[str, ET.Element], dev: Devices
) -> Capacity:
    name = (props["summary.name"].text or "").strip() if "summary.name" in props else ""
    if not name:
        raise HvFailed(f"vmware returned no name for datastore {ds.value}")
    need = need_snapshot(provisioned)
    if dev.uncovered_unknown or ds.value in dev.uncovered:
        return Capacity(name, 0, need, False, UNCOVERED)
    acc = props.get("summary.accessible")
    if acc is not None and (acc.text or "").strip() != "true":
        return Capacity(name, 0, need, False, f"datastore {name} is not accessible")
    free = _int(props["summary.freeSpace"].text if "summary.freeSpace" in props else None,
                f"free space for datastore {name}")  # fmt: skip
    return Capacity(name, free, need, True, "")


def power_state(props: dict[str, ET.Element]) -> str:
    val = props.get("runtime.powerState")
    state = (val.text or "").strip() if val is not None else ""
    if state not in _POWER:
        raise HvFailed("vmware returned an unreadable power state")
    return state


def config_datastore(props: dict[str, ET.Element]) -> str | None:
    """The datastore name in config.files.vmPathName ("[datastore1] web1/web1.vmx")."""
    val = props.get("config.files.vmPathName")
    m = _DS_PATH.match((val.text or "").strip()) if val is not None else None
    return m.group(1) if m else None


def connection_state(props: dict[str, ET.Element]) -> str:
    val = props.get("runtime.connectionState")
    state = (val.text or "").strip() if val is not None else ""
    if not state:
        raise HvFailed("vmware returned an unreadable connection state")
    return state


def find_snapshot(val: ET.Element | None, name: str) -> MoRef | None:
    """The snapshot named `name` anywhere in the rootSnapshotList tree; two of them is a refusal."""
    if val is None:
        return None  # an unset `snapshot` property means the VM has no snapshots
    found: list[MoRef] = []
    stack = kids(val, "rootSnapshotList")
    while stack:
        node = stack.pop()
        if local(node.tag) not in ("rootSnapshotList", "childSnapshotList"):
            continue
        if text(node, "name") == name:
            found.append(moref(kid(node, "snapshot")))
        stack.extend(kids(node, "childSnapshotList"))
    if len(found) > 1:
        raise HvFailed(f"vmware lists more than one snapshot named {name}; refusing to choose")
    return found[0] if found else None
