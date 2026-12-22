# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Raw-disk leak scan: every allocated byte of a disk image, free blocks included (0078 r10).

A file scan of the mounted image cannot see what a build wrote and then replaced or deleted: the
old text stays in a freed block and ships with the image. This converts each image to raw and
searches the bytes themselves for every denylist entry, and for a `nameserver` line with a private
address (a build machine's resolver file), which needs no denylist.

Not covered: text inside a compressed file or in another encoding than ASCII/UTF-8.

Hits carry the byte offset, never the matched text. A scan that could not run raises DidNotRun.
"""

from __future__ import annotations

import errno
import os
import re
import subprocess
import tarfile
import tempfile
from collections.abc import Iterator
from pathlib import Path

from tools import leak_gate
from tools.leak_gate import DidNotRun, Hit

CHUNK = 8 << 20
CONVERT_TIMEOUT = 1800
RESOLVER_RE = re.compile(rb"nameserver[ \t]+(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
RESOLVER_MAX = 64  # longer than any match of RESOLVER_RE worth reporting
RESOLVER_WHY = "resolver line with a private address"
DENY_WHY = "denylist entry"


def to_raw(src: Path, fmt: str, dst: Path) -> None:
    """`src` as a sparse raw file. The format is given, never probed."""
    argv = ["qemu-img", "convert", "-f", fmt, "-O", "raw", str(src), str(dst)]
    try:
        r = subprocess.run(argv, capture_output=True, timeout=CONVERT_TIMEOUT, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise DidNotRun(f"qemu-img did not run on {src.name}: {type(exc).__name__}") from exc
    if r.returncode != 0:
        raise DidNotRun(f"qemu-img could not convert {src.name} (rc {r.returncode})")


def _extents(fd: int, size: int) -> Iterator[tuple[int, int]]:
    """(start, end) of the data in a sparse file; holes read as zeros and hold nothing."""
    pos = 0
    while pos < size:
        try:
            start = os.lseek(fd, pos, os.SEEK_DATA)
        except OSError as exc:
            if exc.errno == errno.ENXIO:  # only a hole is left
                return
            raise
        end = os.lseek(fd, start, os.SEEK_HOLE)
        yield start, end
        pos = end


def _matches(buf: bytes, deny: list[bytes]) -> Iterator[tuple[int, str]]:
    low = buf.lower()
    for d in deny:
        at = low.find(d)
        while at >= 0:
            yield at, DENY_WHY
            at = low.find(d, at + 1)
    for m in RESOLVER_RE.finditer(low):
        if leak_gate.is_private_ipv4(m.group(1).decode("ascii")):
            yield m.start(), RESOLVER_WHY


def scan_raw(path: Path, deny: list[str], label: str) -> list[Hit]:
    """Hits in a raw image; Hit.line is the byte offset."""
    pats = [d.lower().encode("utf-8") for d in deny if d]
    keep = max([RESOLVER_MAX, *map(len, pats)])  # carried over, so no match is cut by a chunk edge
    found: set[tuple[int, str]] = set()
    try:
        with open(path, "rb", buffering=0) as f:
            for start, end in _extents(f.fileno(), os.fstat(f.fileno()).st_size):
                tail, pos = b"", start
                while pos < end:
                    data = os.pread(f.fileno(), min(CHUNK, end - pos), pos)
                    if not data:
                        raise DidNotRun(f"{label}: short read at byte {pos}")
                    buf, base = tail + data, pos - len(tail)
                    found.update((base + at, why) for at, why in _matches(buf, pats))
                    pos += len(data)
                    tail = buf[-keep:]
    except OSError as exc:
        raise DidNotRun(f"cannot read {label}: {type(exc).__name__}") from exc
    return [Hit(Path(label), at, why) for at, why in sorted(found)]


def _control(tmp: Path, deny: list[str]) -> None:
    """The scan must find a planted entry and a planted resolver line, or its zero means nothing."""
    entry = next((d for d in deny if d), "")
    planted = "nameserver " + ".".join(
        map(str, (10, 1, 2, 3))
    )  # not a literal address: the leak gate
    probe = tmp / "control.raw"
    probe.write_bytes(b"\0" * 4096 + entry.encode("utf-8") + b"\0" + planted.encode() + b"\n")
    want = {RESOLVER_WHY} | ({DENY_WHY} if entry else set())
    got = {h.reason for h in scan_raw(probe, deny, "control")}
    probe.unlink()
    if not want <= got:
        raise DidNotRun("the raw-disk scan did not run (positive control failed)")


def scan_image(src: Path, fmt: str, deny: list[str], label: str | None = None) -> list[Hit]:
    with tempfile.TemporaryDirectory(prefix="ahf-disk-", dir=src.parent) as d:
        tmp = Path(d)
        _control(tmp, deny)
        raw = tmp / "disk.raw"
        to_raw(src, fmt, raw)
        if raw.stat().st_size == 0:
            raise DidNotRun(f"{src.name} converted to an empty disk")
        return scan_raw(raw, deny, label or src.name)


def scan_ova(ova: Path, disks: list[str], deny: list[str]) -> list[Hit]:
    """The named VMDK members of an OVA, each written by us (never extractall)."""
    hits: list[Hit] = []
    try:
        with (
            tarfile.open(ova, "r:") as tar,
            tempfile.TemporaryDirectory(prefix="ahf-ova-", dir=ova.parent) as d,
        ):
            for name in disks:
                f = tar.extractfile(name)
                if f is None:
                    raise DidNotRun(f"{ova.name}: {name} is not a regular file")
                out = Path(d) / "member.vmdk"
                with open(out, "wb") as w:
                    while block := f.read(CHUNK):
                        w.write(block)
                hits += scan_image(out, "vmdk", deny, f"{ova.name}/{name}")
    except (OSError, KeyError, tarfile.TarError) as exc:
        raise DidNotRun(f"cannot read {ova.name}: {type(exc).__name__}") from exc
    return hits
