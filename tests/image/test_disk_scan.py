# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""tools/disk_scan.py: text left in a disk's free space is found, whatever the container format."""

from __future__ import annotations

import io
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

from tools import disk_scan, release
from tools.leak_gate import DidNotRun

NEEDS_QEMU = pytest.mark.skipif(shutil.which("qemu-img") is None, reason="needs qemu-img")
NEEDS_EXT4 = pytest.mark.skipif(
    not all(map(shutil.which, ("qemu-img", "mkfs.ext4", "debugfs"))), reason="needs e2fsprogs"
)
DENY = ["Secret-Site.example"]
PRIVATE = "nameserver " + ".".join(
    map(str, (192, 168, 7, 9))
)  # not a literal address: the leak gate


def raw(path: Path, *parts: tuple[int, bytes], size: int = 32 << 20) -> Path:
    with open(path, "wb") as f:
        f.truncate(size)
        for at, data in parts:
            f.seek(at)
            f.write(data)
    return path


def convert(src: Path, fmt: str, dst: Path, *opts: str) -> Path:
    subprocess.run(
        ["qemu-img", "convert", "-f", "raw", "-O", fmt, *opts, str(src), str(dst)], check=True
    )
    return dst


def test_denylist_entry_is_found_in_any_case_and_never_printed(tmp_path):
    p = raw(tmp_path / "d", (5 << 20, b"\0xx SECRET-site.EXAMPLE yy\0"))
    (hit,) = disk_scan.scan_raw(p, DENY, "d")
    assert hit.line == (5 << 20) + 4 and hit.reason == "denylist entry"
    assert "secret" not in str(hit).lower()


def test_private_resolver_line_needs_no_denylist(tmp_path):
    p = raw(tmp_path / "d", (4096, PRIVATE.encode() + b"\n"), (9000, b"nameserver 1.1.1.1\n"))
    assert [h.line for h in disk_scan.scan_raw(p, [], "d")] == [4096]


@pytest.mark.parametrize("shift", range(-24, 2, 5))
def test_a_match_across_a_chunk_edge_is_found_once(tmp_path, monkeypatch, shift):
    monkeypatch.setattr(disk_scan, "CHUNK", 4096)
    at = 8192 + shift
    p = tmp_path / "d"
    p.write_bytes(b"x" * at + b"secret-site.example" + b"y" * 9000)
    assert [h.line for h in disk_scan.scan_raw(p, DENY, "d")] == [at]


def test_clean_and_empty_disks_have_no_hits(tmp_path):
    assert disk_scan.scan_raw(raw(tmp_path / "a"), DENY, "a") == []
    assert disk_scan.scan_raw(raw(tmp_path / "b", (0, b"hello")), DENY, "b") == []


@NEEDS_QEMU
def test_qcow2_and_ova_disks_are_scanned(tmp_path):
    p = raw(tmp_path / "d", (1 << 20, b"secret-site.example"))
    q = convert(p, "qcow2", tmp_path / "d.qcow2", "-c")  # compressed: a plain grep sees nothing
    assert b"secret-site" not in q.read_bytes()
    assert [h.line for h in disk_scan.scan_image(q, "qcow2", DENY)] == [1 << 20]
    v = convert(p, "vmdk", tmp_path / "d.vmdk", "-o", "subformat=streamOptimized")
    ova = tmp_path / "x.ova"
    with tarfile.open(ova, "w") as tar:
        info = tarfile.TarInfo("d.vmdk")
        info.size = v.stat().st_size
        tar.addfile(info, io.BytesIO(v.read_bytes()))
    (hit,) = disk_scan.scan_ova(ova, ["d.vmdk"], DENY)
    assert hit.line == 1 << 20 and str(hit.path) == "x.ova/d.vmdk"
    with pytest.raises(DidNotRun):
        disk_scan.scan_ova(ova, ["other.vmdk"], DENY)
    assert sorted(x.name for x in tmp_path.iterdir()) == ["d", "d.qcow2", "d.vmdk", "x.ova"]


@NEEDS_EXT4
def test_a_deleted_file_is_still_found_on_ext4(tmp_path):
    """The published-image case: the file is gone from the filesystem, its block is not zeroed."""
    disk, old = tmp_path / "fs", tmp_path / "old"
    old.write_text(PRIVATE + "\n")
    raw(disk)
    subprocess.run(["mkfs.ext4", "-q", "-F", str(disk)], check=True, capture_output=True)
    for cmd in (f"write {old} resolv.conf", "rm resolv.conf"):
        subprocess.run(["debugfs", "-w", "-R", cmd, str(disk)], check=True, capture_output=True)
    ls = subprocess.run(
        ["debugfs", "-R", "ls -p /", str(disk)], check=True, capture_output=True, text=True
    )
    assert "lost+found" in ls.stdout and "resolv.conf" not in ls.stdout
    q = convert(disk, "qcow2", tmp_path / "fs.qcow2")
    assert [h.reason for h in disk_scan.scan_image(q, "qcow2", [])] == [disk_scan.RESOLVER_WHY]


def test_a_scan_that_cannot_run_is_never_clean(tmp_path, monkeypatch):
    bad = tmp_path / "bad.qcow2"
    bad.write_bytes(b"not a qcow2")
    with pytest.raises(DidNotRun):  # refused by qemu-img, or no qemu-img at all
        disk_scan.scan_image(bad, "qcow2", DENY)
    monkeypatch.setattr(disk_scan, "to_raw", lambda _s, _f, dst: dst.write_bytes(b""))
    with pytest.raises(DidNotRun, match="empty disk"):
        disk_scan.scan_image(bad, "qcow2", DENY)
    monkeypatch.setattr(disk_scan, "_matches", lambda _b, _d: iter(()))
    with pytest.raises(DidNotRun, match="positive control"):
        disk_scan.scan_image(bad, "qcow2", DENY)


@NEEDS_QEMU
def test_scan_disk_command_exit_codes(tmp_path, monkeypatch, capsys):
    deny = tmp_path / "deny.txt"
    deny.write_text(DENY[0] + "\n")
    monkeypatch.setenv("AUTOHOTFIX_DENYLIST", str(deny))
    monkeypatch.delenv("AUTOHOTFIX_LEAK_NO_DENYLIST", raising=False)
    clean = convert(raw(tmp_path / "a"), "qcow2", tmp_path / "a.qcow2")
    dirty = convert(raw(tmp_path / "b", (0, b"secret-site.example")), "qcow2", tmp_path / "b.qcow2")
    assert release.main(["scan-disk", str(clean)]) == 0
    assert release.main(["scan-disk", str(dirty)]) == 1
    out = capsys.readouterr()
    assert "leak: b.qcow2:0: denylist entry" in out.out
    assert "secret-site" not in (out.out + out.err).lower()
    assert release.main(["scan-disk", str(tmp_path / "missing.qcow2")]) == 2
    deny.unlink()
    assert release.main(["scan-disk", str(clean)]) == 2
