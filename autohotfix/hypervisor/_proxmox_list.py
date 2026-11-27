# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Read-only listing of Proxmox guests with their MACs and agent IPs (decision 0055)."""

from autohotfix.hypervisor import _proxmox_names as names
from autohotfix.hypervisor._proxmox_disks import parse_macs
from autohotfix.hypervisor.base import HvFailed
from autohotfix.hypervisor.listing import (
    GuestList,
    GuestListing,
    all_skipped,
    clean_ips,
    clean_macs,
    clean_name,
)
from autohotfix.hypervisor.proxmox_api import PveApi, pve_path

_TYPES = ("qemu", "lxc")


def _agent_on(cfg: dict) -> bool:
    """`agent` is `1`, `enabled=1` or either followed by options; `0`/`enabled=0` is off."""
    first = str(cfg.get("agent", "")).split(",")[0].strip()
    return first in ("1", "enabled=1")


def _qemu_ips(api: PveApi, node: str, vmid: int) -> list:
    data = api.get(pve_path("nodes", node, "qemu", vmid, "agent", "network-get-interfaces"))
    result = data.get("result") if isinstance(data, dict) else None
    out = []
    for nic in result if isinstance(result, list) else ():
        for a in nic.get("ip-addresses", ()) if isinstance(nic, dict) else ():
            out.append(a.get("ip-address") if isinstance(a, dict) else None)
    return out


def _lxc_ips(api: PveApi, node: str, vmid: int) -> list:
    data = api.get(pve_path("nodes", node, "lxc", vmid, "interfaces"))
    out = []
    for nic in data if isinstance(data, list) else ():
        for key in ("inet", "inet6"):
            v = nic.get(key) if isinstance(nic, dict) else None
            if isinstance(v, str):
                out.append(v.split("/")[0])
    return out


def _agent_ips(api: PveApi, node: str, vmid: int, gtype: str, cfg: dict) -> frozenset[str]:
    if gtype == "qemu" and not _agent_on(cfg):
        return frozenset()
    try:
        ips = _qemu_ips(api, node, vmid) if gtype == "qemu" else _lxc_ips(api, node, vmid)
    except HvFailed:
        return frozenset()  # an agent that is off or slow is not a reason to drop the guest
    return clean_ips(ips)


def list_guests(api: PveApi, conn_id: str) -> GuestList:
    """Every guest `cluster/resources?type=vm` shows. A guest whose config cannot be read, or
    whose row is unusable, is left out and named in `skipped`; the resources call failing raises."""
    rows = api.get(pve_path("cluster", "resources"), type="vm")
    if not isinstance(rows, list):
        raise HvFailed("proxmox returned an unreadable guest list")
    guests: list[GuestListing] = []
    skipped: list[str] = []
    for row in rows:
        row = row if isinstance(row, dict) else {}
        vmid, gtype = row.get("vmid"), row.get("type")
        try:
            if isinstance(vmid, bool) or not isinstance(vmid, int) or vmid < 0:
                raise HvFailed("unusable vmid")
            if gtype not in _TYPES:
                raise HvFailed(f"unusable guest type {gtype!r}")
            node = names.node_name(row.get("node"))
            cfg = api.get(pve_path("nodes", node, gtype, vmid, "config"))
            if not isinstance(cfg, dict):
                raise HvFailed("unreadable config")
        except HvFailed as e:
            skipped.append(f"{gtype or '?'} {vmid if isinstance(vmid, int) else '?'}: {e.why}")
            continue
        name = row.get("name") or cfg.get("name") or cfg.get("hostname") or str(vmid)
        guests.append(
            GuestListing(
                "proxmox",
                conn_id,
                {"vmid": vmid, "node": node, "guest_type": gtype},
                clean_name(name),
                clean_macs(parse_macs(cfg)),
                _agent_ips(api, node, vmid, gtype, cfg),
                row.get("status") == "running",
            )
        )
    all_skipped(guests, skipped)
    return GuestList(guests, tuple(skipped))
