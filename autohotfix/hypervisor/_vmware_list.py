# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Read-only listing of vSphere VMs with their MACs and guest-reported IPs (decision 0055).

EXPERIMENTAL: hand-written vim25 responses only. One RetrievePropertiesEx walks rootFolder ->
childEntity -> Datacenter.vmFolder -> childEntity for every VirtualMachine; the request is built
with ElementTree like every other (0043).
"""

import re
import xml.etree.ElementTree as ET

from autohotfix.hypervisor.base import HvFailed
from autohotfix.hypervisor.listing import (
    GuestList,
    GuestListing,
    all_skipped,
    clean_ips,
    clean_macs,
    clean_name,
)
from autohotfix.hypervisor.vmware_soap import VimSession, kid, kids, moref, text

PATHS = [
    "config.instanceUuid",
    "name",
    "config.hardware.device",
    "guest.net",
    "runtime.powerState",
]
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
MAX_PAGES = 1000


def _walk() -> list[dict]:
    """Folders recurse into folders and into each Datacenter's vmFolder.

    A VM that lives only inside a vApp is not reached by this traversal. That is fail-safe: it is
    simply absent, so a host on it reads "no guest matched", never a wrong match.
    """
    folder, dc = "ahfFolderTS", "ahfDatacenterTS"
    return [
        {"xsi_type": "TraversalSpec", "name": folder, "type": "Folder", "path": "childEntity",
         "skip": False, "selectSet": [{"name": folder}, {"name": dc}]},
        {"xsi_type": "TraversalSpec", "name": dc, "type": "Datacenter", "path": "vmFolder",
         "skip": False, "selectSet": [{"name": folder}]},
    ]  # fmt: skip


def _vm(conn_id: str, objects: ET.Element) -> GuestListing:
    props = {
        text(p, "name"): v for p in kids(objects, "propSet") if (v := kid(p, "val")) is not None
    }

    def val(path: str) -> str:
        el = props.get(path)
        return (el.text or "").strip() if el is not None else ""

    uuid = val("config.instanceUuid").lower()
    if not _UUID.fullmatch(uuid):
        raise HvFailed(f"no instanceUuid (named {clean_name(val('name')) or '?'})")
    macs = [text(d, "macAddress") for d in props.get("config.hardware.device", ())]
    ips = [(i.text or "") for nic in props.get("guest.net", ()) for i in kids(nic, "ipAddress")]
    return GuestListing(
        "vmware",
        conn_id,
        {"vm": uuid},
        clean_name(val("name") or uuid),
        clean_macs([m.strip() for m in macs if m]),
        clean_ips(ips),
        val("runtime.powerState") == "poweredOn",
    )


def _collect(
    conn_id: str, rv: ET.Element, guests: list[GuestListing], skipped: list[str]
) -> str | None:
    for objects in kids(rv, "objects"):
        ref = moref(kid(objects, "obj"))
        if ref.type != "VirtualMachine":
            continue
        try:
            guests.append(_vm(conn_id, objects))
        except HvFailed as e:
            skipped.append(f"vm {ref.value}: {e.why}")
    token = kid(rv, "token")
    return (token.text or "").strip() or None if token is not None else None


def list_guests(session_factory, conn_id: str) -> GuestList:
    guests: list[GuestListing] = []
    skipped: list[str] = []
    with session_factory() as s:
        s: VimSession
        if s.property_collector is None or s.root_folder is None:
            raise HvFailed("vmware session is not logged in")
        spec = {
            "propSet": {"type": "VirtualMachine", "pathSet": PATHS},
            "objectSet": {"obj": s.root_folder, "skip": True, "selectSet": _walk()},
        }
        reply = s.call("RetrievePropertiesEx", s.property_collector, specSet=spec, options={})
        for _ in range(MAX_PAGES):
            rv = kid(reply, "returnval")
            if rv is None:
                break
            token = _collect(conn_id, rv, guests, skipped)
            if token is None:
                break
            reply = s.call("ContinueRetrievePropertiesEx", s.property_collector, token=token)
        else:
            raise HvFailed("vmware returned too many result pages")
    all_skipped(guests, skipped)
    return GuestList(guests, tuple(skipped))
