# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Proxmox config parsing: disks, sizes, MACs and snapshot capability (decisions 0048, 0051)."""

import re
from dataclasses import dataclass

from autohotfix.hypervisor.base import Capacity, HvFailed
from autohotfix.hypervisor.plan import need_snapshot, norm_mac

_QEMU_DISK = re.compile(r"(scsi|virtio|sata|ide)\d+|efidisk0|tpmstate0")
_LXC_DISK = re.compile(r"rootfs|mp\d+")
_NET_KEY = re.compile(r"net\d+")
_SIZE = re.compile(r"(\d+)([KMGT]?)")
_UNIT = {"": 1, "K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4}
_ALWAYS = frozenset({"zfspool", "lvmthin", "rbd", "btrfs"})
_FILE_BASED = frozenset({"dir", "nfs", "cifs"})


@dataclass(frozen=True)
class Disk:
    key: str
    storage: str
    volume: str
    size: int
    passthrough: bool = False


def parse_size(text: str) -> int:
    m = _SIZE.fullmatch(text.strip())
    if not m:
        raise HvFailed(f"unreadable disk size {text!r}")
    return int(m.group(1)) * _UNIT[m.group(2)]


def parse_disks(cfg: dict, guest_type: str) -> list[Disk]:
    """Disks that count for a snapshot or backup; cdrom, `none` and bind mounts are skipped."""
    pat = _QEMU_DISK if guest_type == "qemu" else _LXC_DISK
    out = []
    for key in sorted(cfg):
        val = cfg[key]
        if not pat.fullmatch(key) or not isinstance(val, str):
            continue
        first, *opts = val.split(",")
        if first == "none" or "media=cdrom" in opts:
            continue
        size = next((parse_size(o[5:]) for o in opts if o.startswith("size=")), 0)
        if first.startswith("/") and guest_type == "qemu":  # a passthrough device
            out.append(Disk(key, first, first, size, True))
            continue
        if ":" not in first:
            continue
        storage, volume = first.split(":", 1)
        out.append(Disk(key, storage, volume, size))
    return out


def parse_macs(cfg: dict) -> frozenset[str]:
    macs = set()
    for key, val in cfg.items():
        if not _NET_KEY.fullmatch(key) or not isinstance(val, str):
            continue
        for i, part in enumerate(val.split(",")):
            k, _, v = part.partition("=")
            if k in ("hwaddr", "macaddr") or (i == 0 and v):
                mac = norm_mac(v)
                if mac:
                    macs.add(mac)
    return frozenset(macs)


def _capable(disk: Disk, stype: str, guest_type: str) -> bool:
    if stype in _ALWAYS:
        return True
    return stype in _FILE_BASED and guest_type == "qemu" and disk.volume.endswith(".qcow2")


def _not_capable(disk: Disk, stype: str) -> str:
    return (
        f"disk {disk.key} on {disk.storage} ({stype}) cannot be snapshotted; use pre_risky backup"
    )


def _int(v: object) -> int:
    try:
        return int(v)  # type: ignore[call-overload]
    except (TypeError, ValueError, OverflowError):  # inf/1e999 from json (decision 0076 r8)
        raise HvFailed("proxmox returned a non-numeric storage field") from None


def _active(st: dict) -> bool:
    return _int(st.get("active", 0)) == 1 and _int(st.get("enabled", 1)) == 1


def snapshot_capacity(
    disks: list[Disk], storages: list[dict], guest_type: str
) -> tuple[Capacity, ...]:
    by_name = {s.get("storage"): s for s in storages if isinstance(s, dict)}
    out = []
    for name in dict.fromkeys(d.storage for d in disks):
        mine = [d for d in disks if d.storage == name]
        st = by_name.get(name)
        need = need_snapshot(sum(d.size for d in mine))
        if mine[0].passthrough:
            why = (
                f"disk {mine[0].key} on {name} (passthrough) cannot be snapshotted; "
                "use pre_risky backup"
            )
            out.append(Capacity(name, 0, need, False, why))
            continue
        if st is None:
            out.append(Capacity(name, 0, need, False, f"storage {name} not found on the node"))
            continue
        if not _active(st):
            out.append(Capacity(name, 0, need, False, f"storage {name} is not active"))
            continue
        stype = str(st.get("type"))
        bad = next((d for d in mine if not _capable(d, stype, guest_type)), None)
        why = _not_capable(bad, stype) if bad else ""
        out.append(Capacity(name, _int(st.get("avail", 0)), need, bad is None, why))
    return tuple(out)


def backup_capacity(disks: list[Disk], storages: list[dict], name: str | None) -> Capacity | None:
    if not name:
        return None
    need = sum(d.size for d in disks)
    st = next((s for s in storages if isinstance(s, dict) and s.get("storage") == name), None)
    if st is None:
        return Capacity(name, 0, need, False, f"backup storage {name} not found on the node")
    usable = _active(st) and "backup" in str(st.get("content", "")).split(",")
    why = "" if usable else f"backup storage {name} is not active or does not hold backups"
    return Capacity(name, _int(st.get("avail", 0)), need, usable, why)


def backup_targets(disks: list[Disk], storages: list[dict]) -> tuple[Capacity, ...]:
    """Every storage that holds backups, in API order (decision 0075 r1).

    Never raises: guest() runs before every risky change, so a storage with an unreadable
    field (a negative `avail` included) becomes an unusable target, and one without a usable
    name is skipped."""
    need = sum(d.size for d in disks)
    out = []
    for st in storages:
        if not isinstance(st, dict):
            continue
        name = st.get("storage")
        if not isinstance(name, str) or not name:
            continue
        if "backup" not in str(st.get("content", "")).split(","):
            continue
        try:
            usable = _active(st)
            raw = st.get("avail", 0)
            free = _int(raw)
            # a negative count would hide the host's whole row; test the raw value too,
            # int(-0.5) is 0 and would read as a usable empty target
            negative = isinstance(raw, (int, float)) and raw < 0
            if free < 0 or negative:
                raise HvFailed("proxmox returned a negative storage field")
        except (HvFailed, OverflowError):  # inf/1e999 from json: int() overflows
            out.append(
                Capacity(name, 0, need, False, f"storage {name} reports an unreadable field")
            )
            continue
        why = "" if usable else f"backup storage {name} is not active or does not hold backups"
        out.append(Capacity(name, free, need, usable, why))
    return tuple(out)
