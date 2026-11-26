# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Proxmox backend over canned PVE 8 responses (decisions 0048, 0051)."""

import pytest

from autohotfix.config.model import Hypervisor
from autohotfix.hypervisor._proxmox_disks import parse_disks, parse_macs, parse_size
from autohotfix.hypervisor.base import GuestMismatch, HvFailed, NetFailed
from autohotfix.hypervisor.plan import plan_net
from autohotfix.hypervisor.proxmox import ProxmoxBackend
from autohotfix.hypervisor.proxmox_api import pve_path

GIB = 1024**3
UPID = "UPID:pve1:0001:0002:0003:task:101:root@pam!ahf:"
MAC = "bc:24:11:00:00:01"
TASK = pve_path("nodes", "pve1", "tasks", UPID, "status")


def hv(vmid=101, node="pve1", gtype="qemu", pre="snapshot", backup="pbs1"):
    return Hypervisor("proxmox", "c", vmid, node, gtype, pre, backup)


def storages(**over):
    base = [
        {
            "storage": "local-zfs",
            "type": "zfspool",
            "avail": 400 * GIB,
            "active": 1,
            "enabled": 1,
            "content": "rootdir,images",
        },
        {
            "storage": "pbs1",
            "type": "pbs",
            "avail": 50 * GIB,
            "active": 1,
            "enabled": 1,
            "content": "backup",
        },
        {
            "storage": "dir1",
            "type": "dir",
            "avail": 50 * GIB,
            "active": 1,
            "enabled": 1,
            "content": "images,rootdir",
        },
    ]
    return base + [over[k] for k in over]


QEMU_CFG = {
    "name": "web1",
    "digest": "0" * 40,
    "net0": f"virtio={MAC.upper()},bridge=vmbr0,firewall=1",
    "ide2": "local-zfs:vm-101-cloudinit,media=cdrom",
    "scsi0": "local-zfs:vm-101-disk-0,discard=on,iothread=1,size=10G",
    "scsi1": "local-zfs:vm-101-disk-1,size=512M",
    "sata0": "none",
}
LXC_CFG = {
    "hostname": "web1",
    "net0": f"name=eth0,bridge=vmbr0,hwaddr={MAC.upper()},ip=dhcp,type=veth",
    "rootfs": "local-zfs:subvol-102-disk-0,size=8G",
    "mp0": "/srv/data,mp=/data",
}


class FakeApi:
    """Routes keyed by (method, path)."""

    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def _do(self, method, path, params):
        self.calls.append((method, path, params))
        v = self.routes[(method, path)]
        if isinstance(v, Exception):
            raise v
        return v

    def get(self, path, **p):
        return self._do("GET", path, p)

    def post(self, path, **p):
        return self._do("POST", path, p)

    def delete(self, path, **p):
        return self._do("DELETE", path, p)

    def paths(self, method):
        return [c[1] for c in self.calls if c[0] == method]


def task_ok(path=TASK):
    return {("GET", path): {"status": "stopped", "exitstatus": "OK"}}


def routes(cfg=QEMU_CFG, vmid=101, gtype="qemu", node="pve1", status="stopped", st=None):
    b = f"/api2/json/nodes/{node}"
    r = {
        ("GET", "/api2/json/cluster/resources"): [
            {"vmid": vmid, "node": node, "type": gtype, "status": status}
        ],
        ("GET", f"{b}/{gtype}/{vmid}/config"): cfg,
        ("GET", f"{b}/storage"): st if st is not None else storages(),
    }
    r.update(task_ok())
    return r


def be(r):
    a = FakeApi(r)
    return ProxmoxBackend(a), a


def nosleep(_):
    pass


def test_guest_facts_qemu():
    b, _ = be(routes())
    g = b.guest(hv())
    assert g.ref == "101" and g.where == "pve1" and not g.running
    assert g.macs == {MAC}
    (cap,) = g.capacity
    assert cap.where == "local-zfs" and cap.snapshot_ok and cap.free == 400 * GIB
    assert cap.need_snapshot == 2 * GIB  # 10% of 10.5G is under the 2 GiB floor
    assert g.backup.where == "pbs1" and g.backup.snapshot_ok
    assert plan_net(hv(), b.supports, g, frozenset({MAC}), host_id="web1").ok


def test_guest_on_other_node_is_needs_you():
    b, _ = be(routes(node="pve2"))
    with pytest.raises(GuestMismatch, match="guest 101 is on pve2, config says pve1"):
        b.guest(hv())


def test_guest_not_found_and_wrong_type():
    b, _ = be(routes(vmid=105))
    with pytest.raises(GuestMismatch, match="guest 101 not found"):
        b.guest(hv())
    b, _ = be(routes(gtype="lxc", cfg=LXC_CFG))
    with pytest.raises(GuestMismatch, match="lxc.*qemu"):
        b.guest(hv())


def test_disk_parsing_qemu():
    d = parse_disks(QEMU_CFG, "qemu")
    assert [(x.key, x.storage, x.size) for x in d] == [
        ("scsi0", "local-zfs", 10 * GIB),
        ("scsi1", "local-zfs", 512 * 1024**2),
    ]
    assert parse_size("4T") == 4 * 1024**4 and parse_size("512M") == 512 * 1024**2
    assert parse_size("32G") == 32 * GIB and parse_size("1048576") == 1048576
    with pytest.raises(HvFailed):
        parse_size("lots")
    extra = {
        "efidisk0": "local-zfs:vm-101-disk-2,size=1M",
        "tpmstate0": "local-zfs:t,size=4M",
        "virtio0": "local-zfs:v,size=1G",
        "unused0": "local-zfs:old",
    }
    assert {x.key for x in parse_disks(extra, "qemu")} == {"efidisk0", "tpmstate0", "virtio0"}


def test_disk_parsing_lxc():
    d = parse_disks(LXC_CFG, "lxc")
    assert [(x.key, x.size) for x in d] == [("rootfs", 8 * GIB)]  # bind mount skipped
    assert parse_macs(LXC_CFG) == {MAC}
    assert parse_macs({"net0": "e1000=AA-BB-CC-00-11-22,bridge=vmbr0", "net1": "garbage"}) == {
        "aa:bb:cc:00:11:22"
    }


@pytest.mark.parametrize(
    ("stype", "vol", "gtype", "ok"),
    [
        ("zfspool", "vm-1-disk-0", "qemu", True),
        ("lvmthin", "vm-1-disk-0", "qemu", True),
        ("rbd", "vm-1-disk-0", "qemu", True),
        ("btrfs", "vm-1-disk-0", "qemu", True),
        ("lvm", "vm-1-disk-0", "qemu", False),
        ("iscsi", "vm-1-disk-0", "qemu", False),
        ("dir", "101/vm-101-disk-0.qcow2", "qemu", True),
        ("nfs", "101/a.qcow2", "qemu", True),
        ("dir", "101/vm-101-disk-0.raw", "qemu", False),
        ("dir", "subvol-102-disk-0", "lxc", False),
    ],
)
def test_snapshot_capable_types(stype, vol, gtype, ok):
    key = "scsi0" if gtype == "qemu" else "rootfs"
    cfg = {key: f"s1:{vol},size=1G", "net0": f"virtio={MAC}"}
    st = [{"storage": "s1", "type": stype, "avail": 100 * GIB, "active": 1, "content": "images"}]
    b, _ = be(routes(cfg=cfg, gtype=gtype, st=st))
    (cap,) = b.guest(hv(gtype=gtype)).capacity
    assert cap.snapshot_ok is ok
    if not ok:
        assert cap.why == (
            f"disk {key} on s1 ({stype}) cannot be snapshotted; use pre_risky backup"
        )


def test_backup_capacity():
    b, _ = be(routes())
    g = b.guest(hv())
    assert g.backup.need_snapshot == 10 * GIB + 512 * 1024**2 and g.backup.free == 50 * GIB
    inactive = [{"storage": "pbs1", "type": "pbs", "avail": 9, "active": 0, "content": "backup"}]
    b, _ = be(routes(st=inactive))
    assert not b.guest(hv()).backup.snapshot_ok
    nocontent = [{"storage": "pbs1", "type": "dir", "avail": 9, "active": 1, "content": "images"}]
    b, _ = be(routes(st=nocontent))
    assert not b.guest(hv()).backup.snapshot_ok
    b, _ = be(routes())
    assert b.guest(hv(backup=None)).backup is None
    assert not plan_net(
        hv(pre="backup", backup=None),
        b.supports,
        b.guest(hv(backup=None)),
        frozenset({MAC}),
        host_id="web1",
    ).ok


def test_take_snapshot_and_verify_listed():
    r = routes()
    snap = "/api2/json/nodes/pve1/qemu/101/snapshot"
    r[("POST", snap)] = UPID
    r[("GET", snap)] = [{"name": "autohotfix-x", "snaptime": 1}, {"name": "current", "parent": "x"}]
    b, a = be(r)
    t = b.take(hv(), "snapshot", "autohotfix-x", "desc", nosleep, lambda: 0.0)
    assert (t.kind, t.ref, t.where, t.incomplete) == ("snapshot", "autohotfix-x", "pve1", False)
    assert a.calls[0][2] == {"snapname": "autohotfix-x", "description": "desc", "vmstate": 0}
    r[("GET", snap)] = [{"name": "current"}]  # task OK but not listed
    with pytest.raises(NetFailed, match="not in the snapshot list") as e:
        b.take(hv(), "snapshot", "autohotfix-x", "d", nosleep, lambda: 0.0)
    assert e.value.taken is None


def test_take_backup_finds_volid():
    r = routes()
    r[("POST", "/api2/json/nodes/pve1/vzdump")] = UPID
    r[("GET", "/api2/json/nodes/pve1/storage/pbs1/content")] = [
        {"volid": "pbs1:backup/vm/101/old", "ctime": 50, "vmid": 101},
        {"volid": "pbs1:backup/vm/101/new", "ctime": 150, "vmid": 101},
        {"volid": "pbs1:backup/vm/101/newer", "ctime": 160, "vmid": 101},
    ]
    b, a = be(r)
    t = b.take(hv(pre="backup"), "backup", "n", "d", nosleep, lambda: 100.0)
    assert (t.ref, t.where, t.incomplete) == ("pbs1:backup/vm/101/newer", "pbs1", False)
    p = a.calls[0][2]
    assert (p["vmid"], p["storage"], p["mode"], p["compress"]) == (101, "pbs1", "snapshot", "zstd")
    r[("GET", "/api2/json/nodes/pve1/storage/pbs1/content")] = []
    with pytest.raises(NetFailed, match="no new backup"):
        b.take(hv(pre="backup"), "backup", "n", "d", nosleep, lambda: 100.0)


def test_task_timeout_returns_incomplete():
    r = routes()
    r[("POST", "/api2/json/nodes/pve1/qemu/101/snapshot")] = UPID
    r[("GET", TASK)] = {"status": "running"}
    ticks = iter(range(0, 100000, 400))
    b, _ = be(r)
    with pytest.raises(NetFailed) as e:
        b.take(hv(), "snapshot", "s1", "d", nosleep, lambda: float(next(ticks)))
    assert e.value.taken.incomplete and e.value.taken.ref == "s1"
    r[("GET", TASK)] = {
        "status": "stopped",
        "exitstatus": "ERROR: boom",
    }
    with pytest.raises(NetFailed) as e:
        b.take(hv(), "snapshot", "s1", "d", nosleep, lambda: 0.0)
    assert e.value.taken is None


def test_delete_and_revert_paths():
    base = "/api2/json/nodes/pve1/lxc/102"
    r = routes(cfg=LXC_CFG, gtype="lxc", vmid=102)
    r[("GET", base + "/snapshot")] = [{"name": "s1"}, {"name": "current"}]
    r[("DELETE", base + "/snapshot/s1")] = UPID
    r[("GET", base + "/status/current")] = {"status": "running"}
    r[("POST", base + "/snapshot/s1/rollback")] = UPID
    r[("POST", base + "/status/start")] = UPID
    r[("DELETE", "/api2/json/nodes/pve1/storage/pbs1/content/pbs1%3Abackup%2Fct%2F102%2Fx")] = None
    h = hv(vmid=102, gtype="lxc")
    b, a = be(r)
    b.delete(h, {"kind": "snapshot", "ref": "s1", "where": "pve1"}, nosleep, lambda: 0.0)
    assert a.paths("DELETE") == [base + "/snapshot/s1"]
    r[("GET", base + "/snapshot")] = [{"name": "current"}]  # already gone: no DELETE
    b.delete(h, {"kind": "snapshot", "ref": "s1", "where": "pve1"}, nosleep, lambda: 0.0)
    assert len(a.paths("DELETE")) == 1
    b.delete(
        h, {"kind": "backup", "ref": "pbs1:backup/ct/102/x", "where": "pbs1"}, nosleep, lambda: 0.0
    )
    assert a.paths("DELETE")[-1].endswith("/storage/pbs1/content/pbs1%3Abackup%2Fct%2F102%2Fx")
    b.revert(h, {"ref": "s1"}, nosleep, lambda: 0.0)
    assert base + "/status/start" in a.paths("POST")  # lxc was running: started after rollback
    # qemu: start=1 on the rollback itself
    q = "/api2/json/nodes/pve1/qemu/101"
    r2 = routes()
    r2[("GET", q + "/status/current")] = {"status": "running"}
    r2[("POST", q + "/snapshot/s1/rollback")] = UPID
    b2, a2 = be(r2)
    b2.revert(hv(), {"ref": "s1"}, nosleep, lambda: 0.0)
    assert [c for c in a2.calls if c[0] == "POST"][-1][2] == {"start": 1}
    r2[("GET", q + "/status/current")] = {"status": "stopped"}
    b2.revert(hv(), {"ref": "s1"}, nosleep, lambda: 0.0)
    assert [c for c in a2.calls if c[0] == "POST"][-1][2] == {}


def test_restart_container_path():
    base = "/api2/json/nodes/pve1/lxc/102"
    r = routes(cfg=LXC_CFG, gtype="lxc", vmid=102)
    r[("POST", base + "/status/reboot")] = UPID
    b, a = be(r)
    b.restart_container(hv(vmid=102, gtype="lxc"), nosleep, lambda: 0.0)
    assert a.paths("POST") == [base + "/status/reboot"]
    with pytest.raises(HvFailed, match="not a container"):
        b.restart_container(hv(), nosleep, lambda: 0.0)
