# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Generic, pure net planning shared by every backend (decisions 0048, 0051)."""

import re
from dataclasses import dataclass
from typing import Literal

from autohotfix.config.model import Hypervisor
from autohotfix.hypervisor.base import Capacity, GuestFacts

_GIB = 1024**3


def need_snapshot(disk_bytes: int) -> int:
    """0048 rule 3: max(2 GiB, 10% of the guest's disk bytes)."""
    return max(2 * _GIB, disk_bytes // 10)


@dataclass(frozen=True)
class NetPlan:
    kind: Literal["snapshot", "backup", "none"]
    ok: bool
    why: str


def human(n: int, *, up: bool = False) -> str:
    """GiB with one decimal; rounds free DOWN and need UP so a shortfall never reads as equal."""
    tenths = -(-n * 10 // _GIB) if up else n * 10 // _GIB
    return f"{tenths // 10}.{tenths % 10} GiB"


def _space(cap: Capacity) -> str | None:
    if cap.free >= cap.need_snapshot:
        return None
    return (
        f"not enough space on {cap.where}: {human(cap.free)} free, "
        f"needs {human(cap.need_snapshot, up=True)}"
    )


_MAC12 = re.compile(r"[0-9a-f]{12}")


def norm_mac(s: str) -> str | None:
    """Lowercase colon form of 12 hex digits with optional ':' or '-' separators, else None."""
    t = s.strip().lower()
    if re.fullmatch(r"([0-9a-f]{2}[:-]){5}[0-9a-f]{2}", t):
        t = t.replace(":", "").replace("-", "")
    if not _MAC12.fullmatch(t):
        return None
    return ":".join(t[i : i + 2] for i in range(0, 12, 2))


def _norm_set(macs: frozenset[str]) -> frozenset[str]:
    return frozenset(m for m in map(norm_mac, macs) if m is not None)


def _identity(guest: GuestFacts, target_macs: frozenset[str], host_id: str) -> str | None:
    if _norm_set(guest.macs) & _norm_set(target_macs):
        return None
    why = (
        "the backend reports no MAC address"
        if not guest.macs
        else "no MAC address in common with the host"
    )
    return f"guest {guest.ref} does not match host {host_id}: {why}"


identity_problem = _identity  # 0048 rule 1 on its own: the container restart with no net


def plan_net(
    hv: Hypervisor,
    backend_supports: frozenset[str],
    guest: GuestFacts,
    target_macs: frozenset[str],
    *,
    host_id: str,
) -> NetPlan:
    """Decide whether the configured net can be taken; ok=False is needs_you with `why`."""
    kind = hv.pre_risky
    if kind == "none":
        return NetPlan("none", True, "")
    if kind == "backup" and "backup" not in backend_supports:
        return NetPlan(
            "backup", False, "backup nets are Proxmox-only for now; use pre_risky snapshot"
        )
    bad = _identity(guest, target_macs, host_id)
    if bad:
        return NetPlan(kind, False, bad)
    if kind == "snapshot":
        if not guest.capacity:
            return NetPlan(kind, False, f"guest {guest.ref} reports no disks to snapshot")
        for cap in guest.capacity:
            if not cap.snapshot_ok:
                return NetPlan(kind, False, cap.why)
        for cap in guest.capacity:
            short = _space(cap)
            if short:
                return NetPlan(kind, False, short)
        return NetPlan(kind, True, "")
    cap = guest.backup
    if cap is None:
        return NetPlan(kind, False, "no usable backup_storage for this guest")
    if not cap.snapshot_ok:
        return NetPlan(kind, False, cap.why)
    short = _space(cap)
    return NetPlan(kind, short is None, short or "")
