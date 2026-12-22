# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Proxmox backend over canned PVE 8 responses (decisions 0048, 0051)."""

import pytest

from autohotfix.config.model import Hypervisor
from autohotfix.hypervisor._proxmox_disks import parse_disks, parse_macs, parse_size
from autohotfix.hypervisor.base import GuestMismatch, HvFailed, NetFailed, NetTaken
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


SNAP = "autohotfix-20261126-1030-0123abcd"
NOTE = "autohotfix run-20261126000000-1-1"
B = "/api2/json/nodes/pve1"
NOW = 1795721192.0  # epoch-like; the production clock is monotonic and must not matter
PBS_VOL = "pbs1:backup/vm/101/2026-11-26T10:00:00Z"


def clk(v=0.0):
    return lambda: v


def test_take_snapshot_and_verify_listed():
    r = routes()
    snap = B + "/qemu/101/snapshot"
    r[("POST", snap)] = UPID
    r[("GET", snap)] = [{"name": SNAP, "snaptime": 1}, {"name": "current", "parent": SNAP}]
    b, a = be(r)
    t = b.take(hv(), "snapshot", SNAP, "autohotfix desc", nosleep, clk())
    assert (t.kind, t.ref, t.where, t.incomplete) == ("snapshot", SNAP, "pve1", False)
    assert a.calls[0][2] == {"snapname": SNAP, "description": "autohotfix desc", "vmstate": 0}
    r[("GET", snap)] = [{"name": "current"}]  # task OK but not listed
    with pytest.raises(NetFailed, match="not in the snapshot list") as e:
        b.take(hv(), "snapshot", SNAP, "d", nosleep, clk())
    assert e.value.taken == NetTaken("snapshot", SNAP, "pve1", True)


def test_snapshot_failures_after_post_are_incomplete():
    snap = B + "/qemu/101/snapshot"
    inc = NetTaken("snapshot", SNAP, "pve1", True)
    cases = {
        "post": {("POST", snap): HvFailed("HTTP 500")},
        "task": {("POST", snap): UPID, ("GET", TASK): {"status": "stopped", "exitstatus": "ERROR"}},
        "list": {("POST", snap): UPID, ("GET", snap): HvFailed("boom")},
        "shape": {("POST", snap): UPID, ("GET", snap): None},
        "wait": {("POST", snap): UPID, ("GET", TASK): HvFailed("boom")},
    }
    for label, over in cases.items():
        r = routes()
        r.update(over)
        b, _ = be(r)
        ticks = iter(range(0, 10**6, 50))  # the clock moves: failed status reads are bounded
        with pytest.raises(NetFailed) as e:
            b.take(hv(), "snapshot", SNAP, "d", nosleep, lambda t=ticks: float(next(t)))
        assert e.value.taken == inc, label


def test_one_failed_status_read_does_not_stop_a_backup():
    """decision 0050 (2026-12-22): the running task is not deleted and its backup is kept."""
    r = backup_routes([{"volid": PBS_VOL, "vmid": 101, "notes": NOTE}])
    b, a = be(r)
    real, left = a.get, [HvFailed("timed out")]

    def get(path, **p):
        if path == TASK and left:
            raise left.pop()
        return real(path, **p)

    a.get = get
    t = b.take(hv(pre="backup"), "backup", "n", NOTE, nosleep, clk())
    assert t.incomplete is False and a.paths("DELETE") == []


def test_take_refuses_bad_names_before_any_call():
    b, a = be({})
    for bad in ("../x", "autohotfix-1", "x; rm", ""):
        with pytest.raises(NetFailed):
            b.take(hv(), "snapshot", bad, "d", nosleep, clk())
    for bad in ("a{{b}}", "a\\b", "a\nb", ""):
        with pytest.raises(NetFailed):
            b.take(hv(pre="backup"), "backup", "n", bad, nosleep, clk())
    assert a.calls == []


@pytest.mark.parametrize(
    "bad", ["web1", "autohotfix ", "autohotfix a b", "autohotfix {{guestname}}"]
)
def test_notes_requires_the_appliance_prefix(bad):
    """decision 0048 (ruling D): prune matches notes exactly, so a bare name must be impossible."""
    from autohotfix.hypervisor._proxmox_names import notes

    with pytest.raises(HvFailed):
        notes(bad)
    b, a = be({})
    with pytest.raises(NetFailed):
        b.take(hv(pre="backup"), "backup", "n", bad, nosleep, clk())
    assert a.calls == []
    assert notes(NOTE) == NOTE


def backup_routes(rows):
    r = routes()
    r[("POST", B + "/vzdump")] = UPID
    r[("GET", B + "/storage/pbs1/content")] = rows
    return r


def test_take_backup_finds_volid_by_notes_not_time():
    foreign = {
        "volid": "pbs1:backup/vm/101/2026-11-27T10:00:00Z",
        "ctime": 1795800000,
        "vmid": 101,
        "notes": "operator backup",
    }
    older = {
        "volid": "pbs1:backup/vm/101/2026-01-01T00:00:00Z",
        "ctime": 1767225600,
        "vmid": 101,
        "notes": "autohotfix other",
    }
    mine = {"volid": PBS_VOL, "ctime": 1795721100, "vmid": 101, "notes": NOTE}
    b, a = be(backup_routes([older, mine, foreign]))
    t = b.take(hv(pre="backup"), "backup", "n", NOTE, nosleep, clk(12.0))  # monotonic-like clock
    assert (t.ref, t.where, t.incomplete) == (PBS_VOL, "pbs1", False)
    p = a.calls[0][2]
    assert (p["vmid"], p["storage"], p["mode"], p["compress"]) == (101, "pbs1", "snapshot", "zstd")
    assert p["notes-template"] == NOTE
    assert a.calls[-1][2] == {"content": "backup", "vmid": 101}


@pytest.mark.parametrize("rows", [[], "dup", None])
def test_take_backup_ambiguous_or_failed_listing_is_incomplete_notes_ref(rows):
    mine = {"volid": PBS_VOL, "vmid": 101, "notes": NOTE}
    if rows == "dup":
        rows = [mine, {**mine, "volid": "pbs1:backup/vm/101/2026-11-26T11:00:00Z"}]
    r = backup_routes(rows)
    if rows is None:
        r[("GET", B + "/storage/pbs1/content")] = HvFailed("boom")
    b, _ = be(r)
    with pytest.raises(NetFailed) as e:
        b.take(hv(pre="backup"), "backup", "n", NOTE, nosleep, clk())
    assert e.value.taken == NetTaken("backup", "notes:" + NOTE, "pbs1", True)


def test_backup_deadline_stops_task_and_records_notes_ref():
    r = backup_routes([])
    r[("GET", TASK)] = {"status": "running"}
    r[("DELETE", pve_path("nodes", "pve1", "tasks", UPID))] = None
    ticks = iter(range(0, 10**6, 2000))
    b, a = be(r)
    with pytest.raises(NetFailed) as e:
        b.take(hv(pre="backup"), "backup", "n", NOTE, nosleep, lambda: float(next(ticks)))
    assert e.value.taken == NetTaken("backup", "notes:" + NOTE, "pbs1", True)
    assert pve_path("nodes", "pve1", "tasks", UPID) in a.paths("DELETE")


def test_backup_post_error_is_incomplete():
    r = backup_routes([])
    r[("POST", B + "/vzdump")] = HvFailed("HTTP 500")
    b, _ = be(r)
    with pytest.raises(NetFailed) as e:
        b.take(hv(pre="backup"), "backup", "n", NOTE, nosleep, clk())
    assert e.value.taken.incomplete


def test_task_timeout_returns_incomplete():
    r = routes()
    r[("POST", B + "/qemu/101/snapshot")] = UPID
    r[("GET", TASK)] = {"status": "running"}
    ticks = iter(range(0, 100000, 400))
    b, _ = be(r)
    with pytest.raises(NetFailed) as e:
        b.take(hv(), "snapshot", SNAP, "d", nosleep, lambda: float(next(ticks)))
    assert e.value.taken.incomplete and e.value.taken.ref == SNAP


def test_delete_and_revert_paths():
    base = B + "/lxc/102"
    r = routes(cfg=LXC_CFG, gtype="lxc", vmid=102)
    r[("GET", base + "/snapshot")] = [{"name": SNAP}, {"name": "current"}]
    r[("DELETE", base + "/snapshot/" + SNAP)] = UPID
    r[("GET", B + "/tasks")] = []
    r[("GET", base + "/status/current")] = {"status": "running"}
    r[("POST", base + "/snapshot/" + SNAP + "/rollback")] = UPID
    r[("POST", base + "/status/start")] = UPID
    h = hv(vmid=102, gtype="lxc")
    b, a = be(r)
    snap = {"kind": "snapshot", "ref": SNAP, "where": "pve1"}
    assert b.delete(h, snap, nosleep, clk()) == 1  # ruling T: how many it removed
    assert a.paths("DELETE") == [base + "/snapshot/" + SNAP]
    r[("GET", base + "/snapshot")] = [{"name": "current"}]  # already gone: no DELETE
    assert b.delete(h, snap, nosleep, clk()) == 0
    assert len(a.paths("DELETE")) == 1
    b.revert(h, snap, nosleep, clk())
    assert base + "/status/start" in a.paths("POST")  # lxc was running: started after rollback
    q = B + "/qemu/101"
    r2 = routes()
    r2[("GET", q + "/status/current")] = {"status": "running"}
    r2[("POST", q + "/snapshot/" + SNAP + "/rollback")] = UPID
    b2, a2 = be(r2)
    last_post = lambda: [c for c in a2.calls if c[0] == "POST"][-1][2]
    b2.revert(hv(), snap, nosleep, clk())
    assert last_post() == {"start": 1}
    r2[("GET", q + "/status/current")] = {"status": "stopped"}
    b2.revert(hv(), snap, nosleep, clk())
    assert last_post() == {}
    r2[("GET", q + "/status/current")] = {"status": "weird"}
    with pytest.raises(HvFailed, match="unreadable guest status"):
        b2.revert(hv(), snap, nosleep, clk())


def test_snapshot_delete_refused_while_a_task_of_the_guest_is_active():
    """ruling T (decision 0048 rule 5): a snapshot take may still be running: the delete is
    refused (HvFailed: did_not_run, retried) while any active task of the vmid is listed;
    nothing is read or deleted after that answer."""
    q = B + "/qemu/101"
    r = routes()
    r[("GET", B + "/tasks")] = [{"upid": UPID, "type": "qmsnapshot", "id": "101"}]
    r[("GET", q + "/snapshot")] = [{"name": "current"}]
    b, a = be(r)
    snap = {"kind": "snapshot", "ref": SNAP, "where": "pve1"}
    with pytest.raises(HvFailed, match="still running"):
        b.delete(hv(), snap, nosleep, clk())
    assert a.paths("DELETE") == [] and q + "/snapshot" not in a.paths("GET")
    (call,) = [c for c in a.calls if c[1] == B + "/tasks"]
    assert call[2] == {"source": "active", "vmid": 101}
    r[("GET", B + "/tasks")] = []
    assert b.delete(hv(), snap, nosleep, clk()) == 0


def test_delete_revert_refuse_bad_refs_before_any_call():
    b, a = be({})
    for bad in (
        {"kind": "snapshot", "ref": "../x", "where": "pve1"},
        {"kind": "snapshot", "ref": SNAP, "where": "pve1/../x"},
        {"kind": "backup", "ref": "pbs1:backup/vm/999/2026-11-26T10:00:00Z", "where": "pbs1"},
        {"kind": "backup", "ref": PBS_VOL, "where": "other1"},
        {"kind": "backup", "ref": "pbs1:backup/../x", "where": "pbs1"},
        {"kind": "bogus", "ref": SNAP, "where": "pve1"},
    ):
        with pytest.raises(HvFailed):
            b.delete(hv(), bad, nosleep, clk())
    with pytest.raises(HvFailed):
        b.revert(hv(), {"kind": "snapshot", "ref": "x y", "where": "pve1"}, nosleep, clk())
    with pytest.raises(HvFailed, match="restore .* from Proxmox"):
        b.revert(hv(), {"kind": "backup", "ref": PBS_VOL, "where": "pbs1"}, nosleep, clk())
    assert a.calls == []


def test_failed_delete_and_revert_tasks_raise():
    q = B + "/qemu/101"
    r = routes()
    bad = {"status": "stopped", "exitstatus": "ERROR: x"}
    r[("GET", q + "/snapshot")] = [{"name": SNAP}]
    r[("DELETE", q + "/snapshot/" + SNAP)] = UPID
    r[("GET", B + "/tasks")] = []
    r[("GET", q + "/status/current")] = {"status": "stopped"}
    r[("POST", q + "/snapshot/" + SNAP + "/rollback")] = UPID
    r[("GET", TASK)] = bad
    b, _ = be(r)
    snap = {"kind": "snapshot", "ref": SNAP, "where": "pve1"}
    with pytest.raises(HvFailed, match="task failed"):
        b.delete(hv(), snap, nosleep, clk())
    with pytest.raises(HvFailed, match="task failed"):
        b.revert(hv(), snap, nosleep, clk())


def test_backup_delete_by_volid_is_idempotent():
    c = B + "/storage/pbs1/content"
    r = routes()
    r[("GET", c)] = []
    b, a = be(r)
    pay = {"kind": "backup", "ref": PBS_VOL, "where": "pbs1"}
    assert b.delete(hv(pre="backup"), pay, nosleep, clk()) == 0
    assert a.paths("DELETE") == []
    r[("GET", c)] = [{"volid": PBS_VOL, "vmid": 101}]
    r[("DELETE", pve_path("nodes", "pve1", "storage", "pbs1", "content", PBS_VOL))] = None
    assert b.delete(hv(pre="backup"), pay, nosleep, clk()) == 1
    assert len(a.paths("DELETE")) == 1


def test_prune_of_incomplete_backup_waits_for_task_then_deletes_matches():
    c = B + "/storage/pbs1/content"
    tasks = B + "/tasks"
    other = "pbs1:backup/vm/101/2026-11-27T10:00:00Z"
    r = routes()
    r[("GET", tasks)] = [{"upid": UPID}]
    r[("GET", c)] = [
        {"volid": PBS_VOL, "vmid": 101, "notes": NOTE},
        {"volid": other, "vmid": 101, "notes": "operator"},
    ]
    r[("DELETE", pve_path("nodes", "pve1", "storage", "pbs1", "content", PBS_VOL))] = None
    pay = {"kind": "backup", "ref": "notes:" + NOTE, "where": "pbs1"}
    b, a = be(r)
    with pytest.raises(HvFailed, match="still running"):
        b.delete(hv(pre="backup"), pay, nosleep, clk())
    assert a.paths("DELETE") == []
    r[("GET", tasks)] = []
    assert b.delete(hv(pre="backup"), pay, nosleep, clk()) == 1
    assert a.paths("DELETE") == [pve_path("nodes", "pve1", "storage", "pbs1", "content", PBS_VOL)]
    r[("GET", c)] = []  # zero matches: no-op
    assert b.delete(hv(pre="backup"), pay, nosleep, clk()) == 0
    assert len(a.paths("DELETE")) == 1


def test_dir_storage_volid_shape_accepted():
    from autohotfix.hypervisor._proxmox_names import volid

    ok = "dir1:backup/vzdump-lxc-101-2026_11_26-11_26_32.tar.zst"
    assert volid(ok, "dir1", 101) == ok
    for bad in (
        "dir1:backup/vzdump-lxc-102-2026_11_26-11_26_32.tar.zst",
        "dir1:backup/vzdump-lxc-101-2026_11_26-11_26_32.exe",
        "dir1:backup/vzdump-lxc-101-2026_11_26-11_26_32.tar.zst/x",
    ):
        with pytest.raises(HvFailed):
            volid(bad, "dir1", 101)


def test_passthrough_disk_is_not_capable_and_counts_for_backup():
    cfg = {**QEMU_CFG, "scsi2": "/dev/disk/by-id/ata-DISK1,size=100G"}
    b, _ = be(routes(cfg=cfg))
    g = b.guest(hv())
    bad = [c for c in g.capacity if not c.snapshot_ok]
    assert bad[0].why == (
        "disk scsi2 on /dev/disk/by-id/ata-DISK1 (passthrough) cannot be snapshotted;"
        " use pre_risky backup"
    )
    assert g.backup.need_snapshot == 110 * GIB + 512 * 1024**2
    assert (
        parse_disks({"mp0": "/srv,mp=/d", "rootfs": "local-zfs:s,size=1G"}, "lxc")[0].key
        == "rootfs"
    )


def test_inactive_storage_is_not_ok_with_clear_reason():
    st = [{"storage": "local-zfs", "type": "zfspool", "avail": 1, "active": 0, "content": "images"}]
    b, _ = be(routes(st=st))
    (cap,) = b.guest(hv()).capacity
    assert not cap.snapshot_ok and cap.why == "storage local-zfs is not active"


def test_unreadable_shapes_raise_hvfailed():
    for bad in (None, {"a": 1}, "x"):
        r = routes()
        r[("GET", "/api2/json/cluster/resources")] = bad
        b, _ = be(r)
        with pytest.raises(HvFailed, match="unreadable"):
            b.guest(hv())
    st = [{"storage": "local-zfs", "type": "zfspool", "avail": "lots", "active": 1}]
    b, _ = be(routes(st=st))
    with pytest.raises(HvFailed):
        b.guest(hv())
    r = routes()
    r[("GET", B + "/storage")] = None
    b, _ = be(r)
    with pytest.raises(HvFailed):
        b.guest(hv())


def test_guest_propagates_api_failure():
    r = routes()
    r[("GET", "/api2/json/cluster/resources")] = HvFailed("HTTP 500")
    b, _ = be(r)
    with pytest.raises(HvFailed, match="HTTP 500"):
        b.guest(hv())


def test_restart_container_path():
    base = B + "/lxc/102"
    r = routes(cfg=LXC_CFG, gtype="lxc", vmid=102)
    r[("POST", base + "/status/reboot")] = UPID
    b, a = be(r)
    b.restart_container(hv(vmid=102, gtype="lxc"), nosleep, clk())
    assert a.paths("POST") == [base + "/status/reboot"]
    with pytest.raises(HvFailed, match="not a container"):
        b.restart_container(hv(), nosleep, clk())


def test_intent_makes_no_call_and_predicts_the_take():
    """decision 0048, ruling F: intent() is pure (zero API calls). A snapshot's ref/where equal
    what take returns; a backup's are the notes marker take records when it does not end
    cleanly (prune deletes a backup by that marker)."""
    from autohotfix.hypervisor.base import GuestFacts

    facts = GuestFacts("101", "pve1", True, frozenset({MAC}), (), None)
    r = routes()
    snap = B + "/qemu/101/snapshot"
    r[("POST", snap)] = UPID
    r[("GET", snap)] = [{"name": SNAP}]
    b, a = be(r)
    pred = b.intent(hv(), "snapshot", SNAP, "autohotfix desc", facts)
    assert a.calls == []
    t = b.take(hv(), "snapshot", SNAP, "autohotfix desc", nosleep, clk())
    assert pred == NetTaken("snapshot", t.ref, t.where, True)
    b2, a2 = be(backup_routes([]))
    pred = b2.intent(hv(pre="backup"), "backup", "n", NOTE, facts)
    assert a2.calls == []
    with pytest.raises(NetFailed) as e:
        b2.take(hv(pre="backup"), "backup", "n", NOTE, nosleep, clk())
    assert pred == e.value.taken == NetTaken("backup", "notes:" + NOTE, "pbs1", True)
    with pytest.raises(HvFailed):
        b.intent(hv(), "snapshot", "bad; name", "d", facts)


# --- list_guests (decision 0055) ---------------------------------------------------------------

B = "/api2/json/nodes/pve1"
RES = "/api2/json/cluster/resources"
MAC2 = "bc:24:11:00:00:02"


def list_routes(over=None):
    r = {
        ("GET", RES): [
            {"vmid": 101, "node": "pve1", "type": "qemu", "name": "web1", "status": "running"},
            {"vmid": 102, "node": "pve1", "type": "lxc", "name": "ct1", "status": "running"},
        ],
        ("GET", f"{B}/qemu/101/config"): {**QEMU_CFG, "agent": "1,fstrim_cloned_disks=1"},
        ("GET", f"{B}/qemu/101/agent/network-get-interfaces"): {
            "result": [
                {"name": "lo", "ip-addresses": [{"ip-address": "127.0.0.1"}]},
                {
                    "name": "eth0",
                    "hardware-address": MAC,
                    "ip-addresses": [
                        {"ip-address": "192.0.2.10", "ip-address-type": "ipv4"},
                        {"ip-address": "2001:DB8::10", "ip-address-type": "ipv6"},
                    ],
                },
            ]
        },
        ("GET", f"{B}/lxc/102/config"): {**LXC_CFG, "hostname": "ct1"},
        ("GET", f"{B}/lxc/102/interfaces"): [
            {"name": "eth0", "hwaddr": MAC2, "inet": "192.0.2.11/24", "inet6": "2001:db8::11/64"}
        ],
    }
    r.update(over or {})
    return r


def test_proxmox_list_parses_qemu_and_lxc():
    api = FakeApi(list_routes())
    got = ProxmoxBackend(api, conn_id="pve1").list_guests()
    web, ct = got
    assert (web.kind, web.conn, web.name, web.running) == ("proxmox", "pve1", "web1", True)
    assert web.ref == {"vmid": 101, "node": "pve1", "guest_type": "qemu"}
    assert web.macs == {MAC} and web.agent_ips == {"192.0.2.10", "127.0.0.1", "2001:db8::10"}
    assert ct.ref == {"vmid": 102, "node": "pve1", "guest_type": "lxc"}
    assert ct.macs == {MAC} and ct.agent_ips == {"192.0.2.11", "2001:db8::11"}
    assert got.skipped == ()
    assert {c[0] for c in api.calls} == {"GET"}  # read-only


def test_proxmox_agent_failure_keeps_guest():
    r = list_routes(
        {
            ("GET", f"{B}/qemu/101/agent/network-get-interfaces"): HvFailed("HTTP 500"),
            ("GET", f"{B}/lxc/102/interfaces"): HvFailed("HTTP 500"),
        }
    )
    web, ct = ProxmoxBackend(FakeApi(r), conn_id="pve1").list_guests()
    assert web.macs == {MAC} and web.agent_ips == frozenset()
    assert ct.macs == {MAC} and ct.agent_ips == frozenset()


def test_proxmox_agent_fetched_only_when_enabled():
    for line in (None, "0", "enabled=0,type=virtio", "fstrim_cloned_disks=1"):
        cfg = {**QEMU_CFG} if line is None else {**QEMU_CFG, "agent": line}
        r = list_routes({("GET", f"{B}/qemu/101/config"): cfg})
        del r[("GET", f"{B}/qemu/101/agent/network-get-interfaces")]  # KeyError if it is called
        assert ProxmoxBackend(FakeApi(r)).list_guests()[0].agent_ips == frozenset()
    cfg = {**QEMU_CFG, "agent": "enabled=1"}
    r = list_routes({("GET", f"{B}/qemu/101/config"): cfg})
    assert "192.0.2.10" in ProxmoxBackend(FakeApi(r)).list_guests()[0].agent_ips


def test_proxmox_config_failure_skips_that_guest_and_records_it():
    r = list_routes({("GET", f"{B}/qemu/101/config"): HvFailed("HTTP 403")})
    got = ProxmoxBackend(FakeApi(r)).list_guests()
    assert [x.name for x in got] == ["ct1"]
    assert len(got.skipped) == 1 and "101" in got.skipped[0] and "HTTP 403" in got.skipped[0]


def test_proxmox_resources_failure_raises():
    with pytest.raises(HvFailed):
        ProxmoxBackend(FakeApi(list_routes({("GET", RES): HvFailed("HTTP 500")}))).list_guests()
    with pytest.raises(HvFailed, match="unreadable"):
        ProxmoxBackend(FakeApi(list_routes({("GET", RES): {"not": "a list"}}))).list_guests()


def test_proxmox_list_skips_rows_it_cannot_path_safely():
    bad = [
        {"vmid": 103, "node": "../x", "type": "qemu", "name": "evil", "status": "running"},
        {"vmid": True, "node": "pve1", "type": "qemu", "name": "b", "status": "running"},
        {"vmid": 104, "node": "pve1", "type": "storage", "name": "s", "status": "running"},
    ]
    good = list_routes()[("GET", RES)][:1]
    r = list_routes({("GET", RES): bad + good})
    got = ProxmoxBackend(FakeApi(r)).list_guests()
    assert [x.name for x in got] == ["web1"] and len(got.skipped) == 3


def test_proxmox_zero_mac_dropped_and_name_cleaned():
    cfg = {**QEMU_CFG, "net1": "virtio=00:00:00:00:00:00,bridge=vmbr0"}
    rows = [{"vmid": 101, "node": "pve1", "type": "qemu", "name": "w\x1b[0m" + "n" * 100,
             "status": "running"}]  # fmt: skip
    r = list_routes({("GET", RES): rows, ("GET", f"{B}/qemu/101/config"): cfg})
    (g,) = ProxmoxBackend(FakeApi(r)).list_guests()
    assert g.macs == {MAC} and len(g.name) == 64 and "\x1b" not in g.name


def test_proxmox_every_guest_skipped_is_a_failure_not_an_empty_list():
    r = list_routes(
        {
            ("GET", f"{B}/qemu/101/config"): HvFailed("HTTP 500"),
            ("GET", f"{B}/lxc/102/config"): HvFailed("HTTP 500"),
        }
    )
    with pytest.raises(HvFailed, match="every guest's details failed to read"):
        ProxmoxBackend(FakeApi(r)).list_guests()
    assert tuple(ProxmoxBackend(FakeApi(list_routes({("GET", RES): []}))).list_guests()) == ()


# --- backup_targets (decision 0075 r1) ---


def _targets(st, h=None, cfg=QEMU_CFG):
    b, a = be(routes(cfg=cfg, st=st))
    return b.guest(h or hv()).backup_targets, a


def test_guest_fills_backup_targets_from_same_storage_list():
    b, a = be(routes())
    g = b.guest(hv())
    # one request per call, as before: resources, config, storage
    assert len(a.calls) == 3
    assert [c.where for c in g.backup_targets] == ["pbs1"]
    dirs = [*storages(), {**storages()[2], "storage": "dir2", "content": "images,backup"}]
    targets, a = _targets(dirs)
    assert len(a.calls) == 3
    assert [c.where for c in targets] == ["pbs1", "dir2"]  # zfspool and images-only dir excluded
    assert all(c.snapshot_ok and c.why == "" for c in targets)
    assert targets[0].free == 50 * GIB


def test_backup_target_inactive_is_unusable_with_why():
    st = [{"storage": "pbs1", "type": "pbs", "avail": 9, "active": 0, "content": "backup"}]
    (t,), _ = _targets(st)
    assert not t.snapshot_ok
    assert t.why == "backup storage pbs1 is not active or does not hold backups"


def test_backup_target_unreadable_field_is_unusable_and_guest_does_not_raise():
    st = [
        {"storage": "pbs1", "type": "pbs", "avail": "x", "active": 1, "content": "backup"},
        {"storage": "pbs2", "type": "pbs", "avail": 5, "active": "y", "content": "backup"},
        {"storage": 7, "type": "pbs", "avail": 5, "active": 1, "content": "backup"},
        {"storage": "", "type": "pbs", "avail": 5, "active": 1, "content": "backup"},
        {"storage": "ok", "type": "pbs", "avail": 5, "active": 1, "content": "backup"},
    ]
    targets, _ = _targets(st, hv(backup=None))
    assert [c.where for c in targets] == ["pbs1", "pbs2", "ok"]
    need = 10 * GIB + 512 * 1024**2
    for c in targets[:2]:
        assert (c.free, c.need_snapshot, c.snapshot_ok) == (0, need, False)
        assert c.why == f"storage {c.where} reports an unreadable field"
    assert targets[2].snapshot_ok


def test_backup_target_need_is_sum_of_disk_sizes():
    (t,), _ = _targets(storages()[1:2])
    assert t.need_snapshot == 10 * GIB + 512 * 1024**2


def test_guest_facts_backup_targets_defaults_to_empty():
    from autohotfix.hypervisor.base import GuestFacts

    assert GuestFacts("1", "w", True, frozenset(), (), None).backup_targets == ()


@pytest.mark.parametrize("field", ["avail", "active"])
def test_backup_target_infinite_field_is_unusable_and_guest_does_not_raise(field):
    st = [{"storage": "pbs1", "type": "pbs", "avail": 5, "active": 1, "content": "backup"}]
    st[0][field] = float("inf")
    (t,), _ = _targets(st, hv(backup=None))
    assert (t.free, t.snapshot_ok) == (0, False)
    assert t.why == "storage pbs1 reports an unreadable field"


@pytest.mark.parametrize("avail", [-1, "-5", -(10**20)])
def test_backup_target_negative_avail_is_unreadable_target(avail):
    """A negative `avail` is an unusable target with the unreadable-field why (final review
    M2), not a stored negative count that would hide the host's whole row on /setup. The
    engine's own capacity checks are unchanged."""
    st = [
        {"storage": "pbs1", "type": "pbs", "avail": avail, "active": 1, "content": "backup"},
        {"storage": "ok", "type": "pbs", "avail": 0, "active": 1, "content": "backup"},
    ]
    (t, ok), _ = _targets(st, hv(backup=None))
    assert (t.free, t.snapshot_ok) == (0, False)
    assert t.why == "storage pbs1 reports an unreadable field"
    assert (ok.free, ok.snapshot_ok, ok.why) == (0, True, "")


# --- non-finite storage numbers (decision 0076 r8) ---


def _st_with(name, **over):
    st = storages()
    (row,) = [s for s in st if s["storage"] == name]
    row.update(over)
    return st


@pytest.mark.parametrize("field,val", [("avail", float("inf")), ("active", 1e999)])
def test_inf_on_disk_storage_is_hvfailed(field, val):
    b, _ = be(routes(st=_st_with("local-zfs", **{field: val})))
    with pytest.raises(HvFailed, match="non-numeric storage field"):
        b.guest(hv())


@pytest.mark.parametrize("field,val", [("avail", float("inf")), ("active", 1e999)])
def test_inf_on_configured_backup_storage_is_hvfailed(field, val):
    b, _ = be(routes(st=_st_with("pbs1", **{field: val})))
    with pytest.raises(HvFailed, match="non-numeric storage field"):
        b.guest(hv())


def test_inf_on_other_backup_target_is_unusable():
    st = [
        *storages(),
        {"storage": "pbs2", "type": "pbs", "avail": 1e999, "active": 1, "content": "backup"},
    ]
    targets, _ = _targets(st)
    bad = next(c for c in targets if c.where == "pbs2")
    assert bad.snapshot_ok is False
    assert bad.why == "storage pbs2 reports an unreadable field"


@pytest.mark.parametrize("avail", [-0.5, -0.0001])
def test_fractional_negative_avail_unusable(avail):
    st = [{"storage": "pbs1", "type": "pbs", "avail": avail, "active": 1, "content": "backup"}]
    (t,), _ = _targets(st, hv(backup=None))
    assert (t.free, t.snapshot_ok) == (0, False)
    assert t.why == "storage pbs1 reports an unreadable field"
