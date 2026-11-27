# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Read-only listing of Hyper-V VMs with their MACs and guest IPs (decision 0055). EXPERIMENTAL."""

import re

from autohotfix.hypervisor.base import HvFailed
from autohotfix.hypervisor.hyperv_runner import PsRunner
from autohotfix.hypervisor.listing import (
    GuestList,
    GuestListing,
    all_skipped,
    clean_ips,
    clean_macs,
    clean_name,
)

READ_S = 120
_GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _strings(v: object) -> list:
    """PowerShell's JSON turns a one-element array into a bare value."""
    return [v] if isinstance(v, str) else v if isinstance(v, list) else []


def list_guests(runner: PsRunner, conn_id: str) -> GuestList:
    reply = runner.call("list_vms", {}, READ_S)
    rows = reply.get("vms")
    if isinstance(rows, dict):  # a single VM is a bare object in PowerShell's JSON
        rows = [rows]
    if not isinstance(rows, list):
        raise HvFailed("hyper-v returned an unreadable VM list")
    guests: list[GuestListing] = []
    skipped: list[str] = []
    for row in rows:
        row = row if isinstance(row, dict) else {}
        vm = str(row.get("id", "")).strip().lower()
        name = clean_name(row.get("name")) if isinstance(row.get("name"), str) else ""
        if not _GUID.fullmatch(vm):
            skipped.append(f"vm {name or '?'}: unreadable VMId")
            continue
        guests.append(
            GuestListing(
                "hyperv",
                conn_id,
                {"vm": vm},
                name or vm,
                clean_macs(_strings(row.get("macs"))),
                clean_ips(_strings(row.get("ips"))),
                row.get("state") == "Running",
            )
        )
    all_skipped(guests, skipped)
    return GuestList(guests, tuple(skipped))
