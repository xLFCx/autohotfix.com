# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""A fake machine for the data disk tests: lsblk, blkid, mkfs.ext4, mount and umount act on
scripted disks; ip / nginx / rc-service answer like a healthy host; openssl really runs (it
writes only under tmp_path). No block device is ever touched."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from autohotfix.localrun import SubprocessRunner
from autohotfix.target._ssh_common import Result

V4 = "192.0.2.50"


@dataclass
class Disk:
    name: str
    content: Path | None = None  # what a mount of this disk shows
    sig: dict | None = None  # blkid -p fields; None = nothing found (rc 2)
    children: list = field(default_factory=list)
    type: str = "disk"
    rm: object = False
    size: int = 8 << 30
    mountpoint: str | None = None
    edges: bytes = b"\0" * 4096
    blkid_rc: int | None = None  # force an rc (8 ambivalent, 4 error)
    blkid_timeout: bool = False


def ahf_sig() -> dict:
    return {"TYPE": "ext4", "LABEL": "ahf-data", "UUID": "1234"}


def _ip(v4):
    one = {"ifname": "eth0",
           "addr_info": [{"family": "inet", "local": v4, "prefixlen": 24, "scope": "global"}]}  # fmt: skip
    return json.dumps([one]).encode(), b"[]"


class Machine:
    def __init__(self, disks: list[Disk], root: str = "vda", v4: str = V4, nginx_t_rc: int = 0,
                 lsblk_fail: str | None = None):  # fmt: skip
        self.disks = {d.name: d for d in disks}
        self.lsblk_fail = lsblk_fail  # "rc" or "timeout"
        self.root = root
        self.calls: list[list[str]] = []
        self.out4, self.out6 = _ip(v4)
        self.nginx_t_rc = nginx_t_rc
        self.real = SubprocessRunner()

    # -- helpers for tests
    def cmds(self, first: str) -> list[list[str]]:
        return [c for c in self.calls if c[0] == first]

    def probe(self, dev, look):
        self.calls.append(["<probe>", dev])
        d = self.disks[Path(dev).name]
        assert d.content is not None, "probe-mounted a disk with no content"
        return look(d.content)

    def edges(self, dev):
        return self.disks[Path(dev).name].edges

    def _lsblk(self, argv):
        if argv == ["lsblk", "-J", "-o", "NAME,MOUNTPOINT"]:
            devs = [{"name": "vda", "mountpoint": None,
                     "children": [{"name": "vda1", "mountpoint": "/boot"},
                                  {"name": "vda3", "mountpoint": "/"}]}]  # fmt: skip
            devs += [{"name": d.name, "mountpoint": d.mountpoint} for d in self.disks.values()]
            return devs
        if argv == ["lsblk", "-J", "-b", "-d", "-o", "NAME,TYPE,SIZE,RM"]:
            devs = [{"name": "vda", "type": "disk", "size": 2 << 30, "rm": False}]
            devs += [{"name": d.name, "type": d.type, "size": d.size, "rm": d.rm}
                     for d in self.disks.values()]  # fmt: skip
            return devs
        if argv[:4] == ["lsblk", "-J", "-o", "NAME,TYPE,MOUNTPOINT"] and len(argv) == 5:
            d = self.disks[Path(argv[4]).name]
            dev = {"name": d.name, "type": d.type, "mountpoint": d.mountpoint}
            if d.children:
                dev["children"] = d.children
            return [dev]
        raise AssertionError(f"unexpected lsblk {argv!r}")

    def run(self, argv, stdin=b"", timeout=30.0, env=None, pass_fds=()):
        argv = list(argv)
        self.calls.append(argv)
        if argv[0] == "openssl":
            return self.real.run(argv, stdin, timeout, env, pass_fds)
        if argv[0] == "lsblk":
            if self.lsblk_fail == "rc":
                return Result(1, b"", b"lsblk: failed")
            if self.lsblk_fail == "timeout":
                return Result(124, b"", b"", timed_out=True)
            return Result(0, json.dumps({"blockdevices": self._lsblk(argv)}).encode(), b"")
        if argv[:4] == ["blkid", "-p", "-o", "export"]:
            d = self.disks[Path(argv[4]).name]
            if d.blkid_timeout:
                return Result(2, b"", b"", timed_out=True)
            if d.blkid_rc is not None:
                return Result(d.blkid_rc, b"", b"")
            if d.sig is None:
                return Result(2, b"", b"")
            return Result(0, "".join(f"{k}={v}\n" for k, v in d.sig.items()).encode(), b"")
        if argv[0] == "mkfs.ext4":
            assert argv[:5] == ["mkfs.ext4", "-L", "ahf-data", "-m", "1"], argv
            d = self.disks[Path(argv[5]).name]
            d.sig = ahf_sig()
            d.edges = b"\x53\xef" * 10
            assert d.content is not None
            (d.content / "lost+found").mkdir(mode=0o700)
            return Result(0, b"", b"")
        if argv[0] == "mount":
            assert argv[:4] == ["mount", "-t", "ext4", "-o"], argv
            src, target = argv[5], argv[6]
            d = self.disks[Path(src).name]
            assert src == f"/dev/{d.name}" and d.sig, f"mount {src}"
            assert d.content is not None and str(d.content) == target, (target, d.content)
            d.mountpoint = target
            return Result(0, b"", b"")
        if argv[:3] == ["ip", "-j", "-4"]:
            return Result(0, self.out4, b"")
        if argv[:3] == ["ip", "-j", "-6"]:
            return Result(0, self.out6, b"")
        if argv == ["nginx", "-t"]:
            if self.nginx_t_rc:
                return Result(1, b"", b"nginx: [emerg] broken\n")
            return Result(0, b"", b"")
        if argv[:2] in (["nginx", "-s"], ["rc-service", "nginx"]):
            return Result(0, b"", b"")
        raise AssertionError(f"unexpected call {argv!r}")
