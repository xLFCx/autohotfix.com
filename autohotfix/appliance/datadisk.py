# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The appliance's data disk: which disk it is and what is on it (decision 0078 r4).

This module decides whether a disk may be FORMATTED. Formatting a disk that holds someone's data
is the one mistake it must never make, so every case it cannot read with certainty is either
"foreign" (stop, touch nothing) or a DiskProblem (stop, touch nothing). Only a disk with no
partition table, no filesystem signature, no partitions and nothing but zeros in its first and last
MiB is "blank"; `format` re-checks the signature itself and never passes `-F` to mkfs.

Every system tool runs through a LocalRunner; the read-only probe mount and the raw edge read are
injectable, so tests never touch a block device.
"""

from __future__ import annotations

import json
import os
import re
import stat
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Literal

from autohotfix.localrun import LocalRunner

__all__ = [
    "ALLOWED",
    "LABEL",
    "MARKER_NAME",
    "DiskProblem",
    "classify",
    "find",
    "format",
    "mountpoint",
    "root_disk",
]

LABEL = "ahf-data"
MARKER_NAME = ".autohotfix-data"
MARKER_TMP_PREFIX = ".autohotfix-data.new-"
MARKER_RE = re.compile(r"autohotfix-data v2 st_[0-9a-f]{32}\n?")
# 0.1.0's layout (board-owned DATA, state.db and known_hosts at the top): never adopted, never
# converted (ruling P1, decision 0078 r4 amended 2026-12-05)
OLD_MARKER_RE = re.compile(r"autohotfix-data v1 st_[0-9a-f]{32}\n?")
OLD_LAYOUT = (
    "this data disk was made by autohotfix 0.1.0, whose layout this version cannot "
    "use; nothing was changed. Attach a new empty disk"
)
ALLOWED = frozenset(
    {"lost+found", "state", "config", "keys", "secrets", "ssh", "appliance", "tls",
     "appliance-root"}
)  # fmt: skip
EDGE_BYTES = 1 << 20
_TIMEOUT_S = 60.0
_MKFS_TIMEOUT_S = 1800.0
_SKIP_PREFIXES = ("zram", "ram", "loop", "sr", "fd")

Kind = Literal["blank", "ours", "ours-incomplete", "foreign"]


class DiskProblem(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _lsblk(lr: LocalRunner, argv: list[str]) -> list[dict]:
    r = lr.run(argv, timeout=_TIMEOUT_S)
    if r.rc != 0 or r.timed_out:
        raise DiskProblem("cannot read the disk list (lsblk failed)")
    try:
        devs = json.loads(r.stdout)["blockdevices"]
        if not isinstance(devs, list) or not all(isinstance(d, dict) for d in devs):
            raise TypeError
    except (ValueError, KeyError, TypeError):
        raise DiskProblem("cannot read the disk list (lsblk output)") from None
    return devs


def _subtree_has(dev: dict, mountpoint: str) -> bool:
    if dev.get("mountpoint") == mountpoint:
        return True
    kids = dev.get("children") or []
    return any(_subtree_has(k, mountpoint) for k in kids if isinstance(k, dict))


def root_disk(lr: LocalRunner) -> str:
    """The whole disk that holds `/` (its name, e.g. `vda`). DiskProblem when it is not exactly one."""
    devs = _lsblk(lr, ["lsblk", "-J", "-o", "NAME,MOUNTPOINT"])
    hits = [d.get("name") for d in devs if _subtree_has(d, "/")]
    if len(hits) != 1 or not isinstance(hits[0], str) or not hits[0]:
        raise DiskProblem("cannot tell which disk holds the system")
    return hits[0]


def _flag(v) -> bool:
    if isinstance(v, bool):
        return v
    if v in (0, 1, "0", "1"):
        return str(v) == "1"
    raise DiskProblem("cannot read the disk list (removable flag)")


def find(lr: LocalRunner, root_disk: str) -> str | None:
    """`/dev/<name>` of the one whole disk that is not the system disk, not removable and not a
    CD; None when there is none; DiskProblem when there are more, or the system disk is missing
    from the list (then nothing about the list can be trusted)."""
    root = Path(root_disk).name
    devs = _lsblk(lr, ["lsblk", "-J", "-b", "-d", "-o", "NAME,TYPE,SIZE,RM"])
    names = [d.get("name") for d in devs]
    if root not in names:
        raise DiskProblem("cannot tell which disk holds the system")
    out: list[str] = []
    for d in devs:
        name = d.get("name")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9._-]+", name):
            raise DiskProblem("cannot read the disk list (a disk name)")
        if name == root or d.get("type") != "disk" or name.startswith(_SKIP_PREFIXES):
            continue
        if _flag(d.get("rm")):
            continue
        try:
            if int(d.get("size") or 0) <= 0:
                continue
        except (TypeError, ValueError):
            raise DiskProblem("cannot read the disk list (a disk size)") from None
        out.append(name)
    if len(out) > 1:
        raise DiskProblem("more than one extra disk: attach only the autohotfix data disk")
    return f"/dev/{out[0]}" if out else None


def _device(lr: LocalRunner, dev: str) -> dict:
    devs = _lsblk(lr, ["lsblk", "-J", "-o", "NAME,TYPE,MOUNTPOINT", dev])
    if len(devs) != 1:
        raise DiskProblem(f"cannot read {dev} (lsblk output)")
    return devs[0]


def mountpoint(lr: LocalRunner, dev: str) -> str | None:
    """Where `dev` itself (the whole disk, no partition) is mounted, or None."""
    mp = _device(lr, dev).get("mountpoint")
    return mp if isinstance(mp, str) and mp else None


def _blkid(lr: LocalRunner, dev: str) -> tuple[int, dict[str, str]]:
    """(rc, fields) of `blkid -p`: rc 0 found, 2 nothing found, 8 ambivalent. Anything else is a
    DiskProblem: an unreadable disk is never taken for an empty one."""
    r = lr.run(["blkid", "-p", "-o", "export", dev], timeout=_TIMEOUT_S)
    if r.timed_out or r.rc not in (0, 2, 8):
        raise DiskProblem(f"cannot read {dev} (blkid failed)")
    fields: dict[str, str] = {}
    for line in r.stdout.decode(errors="replace").splitlines():
        k, sep, v = line.partition("=")
        if sep:
            fields[k.strip()] = v.strip()
    return r.rc, fields


def _read_edges(dev: str) -> bytes:
    """The first and last MiB of `dev` (read only)."""
    fd = os.open(dev, os.O_RDONLY | os.O_CLOEXEC)
    try:
        size = os.lseek(fd, 0, os.SEEK_END)
        head = os.pread(fd, min(EDGE_BYTES, size), 0)
        tail = os.pread(fd, min(EDGE_BYTES, size), max(0, size - EDGE_BYTES))
    finally:
        os.close(fd)
    return head + tail


def _probe_mount(lr: LocalRunner, dev: str, look: Callable[[Path], Kind]) -> Kind:
    """Mount `dev` read-only (no journal replay) on a temp dir, `look` at it, unmount."""
    d = Path(tempfile.mkdtemp(prefix="ahf-probe-"))
    try:
        argv = ["mount", "-t", "ext4", "-o", "ro,noload,nodev,nosuid,noexec", dev, str(d)]
        r = lr.run(argv, timeout=_TIMEOUT_S)
        if r.rc != 0 or r.timed_out:
            raise DiskProblem(
                f"cannot look inside {dev} (read-only mount failed); "
                "if this disk was just being set up, attach a new empty disk"
            )
        try:
            return look(d)
        finally:
            u = lr.run(["umount", str(d)], timeout=_TIMEOUT_S)
            if u.rc != 0 or u.timed_out:
                raise DiskProblem(f"cannot unmount {dev} after looking inside it")
    finally:
        try:
            d.rmdir()
        except OSError:
            pass


def _files_only(d: Path, ok: Callable[[os.DirEntry], bool]) -> bool:
    with os.scandir(d) as it:
        for e in it:
            if e.is_symlink() or not e.is_file(follow_symlinks=False) or not ok(e):
                return False
    return True


def _empty_known_hosts(e: os.DirEntry) -> bool:
    """firstboot makes it empty: content is a user's."""
    return e.name == "known_hosts" and e.stat(follow_symlinks=False).st_size == 0


_NESTED: dict[str, Callable[[os.DirEntry], bool]] = {
    "state": lambda e: e.name in ("state.db", "state.db-wal", "state.db-shm", "state.db-journal"),
    "config": lambda e: e.name == "state-id",
    "keys": lambda e: False,
    "secrets": lambda e: False,
    "ssh": _empty_known_hosts,
    "appliance": lambda e: e.name == "engine.lock",
    "tls": lambda e: (
        re.fullmatch(r"board-tls\.(key|crt)(\.bak\.\d{8}T\d{6}Z)?", e.name) is not None
        or e.name.startswith(".board-tls-new-")
    ),
    "appliance-root": lambda e: (
        e.name == "readdress.json" or e.name.startswith(".readdress.json.new-")
    ),
}


def only_ours(root: Path) -> bool:
    """True when `root` holds nothing but what an interrupted first boot leaves behind."""
    with os.scandir(root) as it:
        entries = list(it)
    for e in entries:
        if e.is_symlink():
            return False
        if e.name.startswith(MARKER_TMP_PREFIX):
            if not e.is_file(follow_symlinks=False):
                return False
            continue
        if e.name not in ALLOWED:
            return False
        nested = _NESTED.get(e.name)
        ok = e.is_dir(follow_symlinks=False) and (
            nested is None or _files_only(Path(e.path), nested)
        )
        if not ok:
            return False
    return True


def marker_ok(path: Path) -> bool:
    """`path` is a regular file holding this layout's marker (read no-follow, non-blocking,
    bounded). The guard of everything that must not run on an unset or 0.1.0 data disk."""
    from autohotfix.appliance import rootio

    try:
        b = rootio.read_file(path, cap=256)
    except rootio.Unreadable:
        return False
    return b is not None and MARKER_RE.fullmatch(b.decode("ascii", "replace")) is not None


def look(root: Path) -> Kind:
    """What an `ahf-data` filesystem mounted at `root` is: ours, ours-incomplete or foreign. A
    0.1.0 disk (v1 marker) is a DiskProblem: a clear stop, nothing touched (ruling P1)."""
    from autohotfix.appliance import rootio

    root = Path(root)
    m = root / MARKER_NAME
    try:
        try:
            st = os.lstat(m)
        except FileNotFoundError:
            return "ours-incomplete" if only_ours(root) else "foreign"
        if not stat.S_ISREG(st.st_mode):
            return "foreign"
        try:
            b = rootio.read_file(m, cap=256)
        except rootio.Unreadable:
            return "foreign"
        text = (b or b"").decode("ascii", "replace")
    except OSError as e:
        raise DiskProblem(f"cannot read the data disk: {e.strerror or type(e).__name__}") from None
    if OLD_MARKER_RE.fullmatch(text):
        raise DiskProblem(OLD_LAYOUT)
    return "ours" if MARKER_RE.fullmatch(text) else "foreign"


def classify(
    lr: LocalRunner,
    dev: str,
    probe_mount: Callable[[str, Callable[[Path], Kind]], Kind] | None = None,
    read_edges: Callable[[str], bytes] = _read_edges,
) -> Kind:
    """blank / ours / ours-incomplete / foreign (0078 r4). Anything not provably one of the first
    three is foreign. Reads only: a mounted disk is looked at where it is mounted, an unmounted
    one through a read-only probe mount."""
    info = _device(lr, dev)
    kids = info.get("children") or []
    rc, f = _blkid(lr, dev)
    if rc == 8 or kids or "PTTYPE" in f or "PART_ENTRY_SCHEME" in f:
        return "foreign"  # ambivalent signatures, partitions or a partition table
    if rc == 2:
        if f:
            return "foreign"
        try:
            edges = read_edges(dev)
        except OSError as e:
            raise DiskProblem(f"cannot read {dev}: {e.strerror or type(e).__name__}") from None
        if not edges or edges.count(0) != len(edges):
            return "foreign"  # no signature, but not empty: someone's data
        return "blank"
    if f.get("TYPE") != "ext4" or f.get("LABEL") != LABEL:
        return "foreign"
    mp = info.get("mountpoint")
    if isinstance(mp, str) and mp:
        return look(Path(mp))
    if probe_mount is None:
        return _probe_mount(lr, dev, look)
    return probe_mount(dev, look)


def format(lr: LocalRunner, dev: str) -> None:
    """`mkfs.ext4 -L ahf-data -m 1 <dev>` on the whole disk. Re-checks right before that nothing
    is on it (blkid -p finds no signature) and afterwards that the filesystem is there."""
    rc, f = _blkid(lr, dev)
    if rc != 2 or f:
        raise DiskProblem(f"refusing to format {dev}: it is not blank")
    r = lr.run(["mkfs.ext4", "-L", LABEL, "-m", "1", dev], timeout=_MKFS_TIMEOUT_S)
    if r.rc != 0 or r.timed_out:
        raise DiskProblem(f"cannot format {dev} (mkfs.ext4 exit {r.rc})")
    rc, f = _blkid(lr, dev)
    if rc != 0 or f.get("TYPE") != "ext4" or f.get("LABEL") != LABEL:
        raise DiskProblem(f"formatting {dev} did not leave an {LABEL} filesystem")
