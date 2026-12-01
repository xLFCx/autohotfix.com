# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The VMware backend over hand-written vim25 responses, EXPERIMENTAL (decisions 0048, 0051)."""

import pytest

from autohotfix.config.model import Hypervisor
from autohotfix.hypervisor._vmware_props import UNCOVERED
from autohotfix.hypervisor.base import GuestMismatch, HvFailed, NetFailed, NetTaken
from autohotfix.hypervisor.plan import need_snapshot, plan_net
from autohotfix.hypervisor.vmware import VmwareBackend
from autohotfix.hypervisor.vmware_soap import VimSession
from tests.hypervisor.vmware_fake import (
    FakeHttps,
    base_routes,
    fault,
    fixture,
    objects_router,
    props,
    reply,
    task,
    task_state,
)

GIB = 1024**3
UUID = "4210c0de-0000-4000-8000-000000000042"
NAME = "autohotfix-20261126-0300-0a1b2c3d"
VM = '<returnval type="VirtualMachine">42</returnval>'
SNAP = {"kind": "snapshot", "ref": NAME, "where": "datastore1"}


def hv(vm=UUID, pre="snapshot"):
    return Hypervisor("vmware", "esx1", None, None, None, pre, None, vm)


def ds(name, free=200 * GIB, accessible="true", obj="datastore-11"):
    return props(obj, "Datastore", summary__name=name, summary__freeSpace=str(free),
                 summary__accessible=accessible)  # fmt: skip


def power(state):
    return props("42", "VirtualMachine", runtime__powerState=state)


def conn(state="connected"):
    """The VM with no `snapshot` property set, in the given connection state."""
    return props("42", "VirtualMachine", runtime__connectionState=state)


def be(vm_props=None, find=VM, **extra):
    objs = {
        "42": vm_props if vm_props is not None else fixture("vm_props.xml"),
        "datastore-11": ds("datastore1"),
        "datastore-12": ds("datastore2", 30 * GIB, obj="datastore-12"),
        "task-1": task_state("success"),
    }
    objs.update(extra.pop("objs", {}))
    routes = {
        **base_routes(),
        "FindByUuid": reply("FindByUuid", find),
        "RetrievePropertiesEx": objects_router(objs),
        "CreateSnapshot_Task": reply("CreateSnapshot_Task", task("task-1")),
        "RemoveSnapshot_Task": reply("RemoveSnapshot_Task", task("task-1")),
        "RevertToSnapshot_Task": reply("RevertToSnapshot_Task", task("task-1")),
        "PowerOnVM_Task": reply("PowerOnVM_Task", task("task-1")),
        **extra,
    }
    f = FakeHttps(routes)
    return VmwareBackend(lambda: VimSession(f, "ahf@vsphere.local", "pw-1"), conn_id="esx1"), f


def nosleep(_):
    pass


def clock():
    return 0.0


def test_soap_values_are_escaped():
    """decision 0051 rule 4: a description is escaped by ElementTree; a bad name is refused first."""
    b, f = be(objs={"42": [fixture("vm_props.xml"), fixture("snapshot_tree.xml")]})
    b.take(hv(), "snapshot", NAME, 'pre <apt> & "risky"', nosleep, clock)
    create = next(c for c in f.calls if c["method"] == "CreateSnapshot_Task")
    assert b"pre &lt;apt&gt; &amp; " in create["body"] and b"<apt>" not in create["body"]
    for bad in ("autohotfix-2026-x", 'autohotfix-20261126-0300-0a1b2c3"<', NAME.upper(), None):
        b, f = be()
        with pytest.raises(NetFailed, match="not an autohotfix snapshot name") as e:
            b.take(hv(), "snapshot", bad, "d", nosleep, clock)
        assert e.value.taken is None and f.calls == []
        with pytest.raises(HvFailed, match="not an autohotfix snapshot name"):
            b.delete(hv(), {**SNAP, "ref": bad}, nosleep, clock)
        assert f.calls == []
    for bad_vm in (UUID.upper(), "42", None):
        b, f = be()
        with pytest.raises(HvFailed, match="not a lowercase instanceUuid"):
            b.guest(hv(vm=bad_vm))
        assert f.calls == []


def test_find_by_uuid_none_is_guestmismatch():
    """decision 0051: FindByUuid(instanceUuid=true, vmSearch=true); no VM is GuestMismatch."""
    b, f = be(find="")
    with pytest.raises(GuestMismatch, match=f"guest {UUID} not found"):
        b.guest(hv())
    find = f.calls[2]
    assert find["method"] == "FindByUuid" and find["this"] == ("SearchIndex", "ha-searchindex")
    assert f.arg(2, "uuid") == UUID and f.arg(2, "datacenter") is None
    assert f.arg(2, "vmSearch") == "true" and f.arg(2, "instanceUuid") == "true"
    assert f.methods()[-1] == "Logout"
    b, _ = be(find='<returnval type="HostSystem">ha-host</returnval>')
    with pytest.raises(HvFailed, match="other than a VM"):
        b.guest(hv())


def test_macs_and_capacity_from_properties():
    """decisions 0048, 0051: MACs from the NICs, committed per datastore vs its freeSpace."""
    b, _ = be()
    g = b.guest(hv())
    assert g.ref == UUID and g.where == "datastore1" and g.running and g.backup is None
    assert g.backup_targets == ()
    assert g.macs == {"00:50:56:AB:CD:01", "00:50:56:ab:cd:02"}
    d1, d2 = g.capacity
    assert (d1.where, d1.free, d1.need_snapshot, d1.snapshot_ok) == (
        "datastore1",
        200 * GIB,
        need_snapshot(60 * GIB),  # provisioned: 50 GiB committed + 10 GiB uncommitted
        True,
    )
    assert (d2.where, d2.free, d2.need_snapshot) == ("datastore2", 30 * GIB, 2 * GIB)
    assert plan_net(hv(), b.supports, g, frozenset({"00-50-56-ab-cd-01"}), host_id="web1").ok
    assert b.supports == {"snapshot"} and b.kind == "vmware"
    small = be(objs={"datastore-11": ds("datastore1", 1 * GIB)})[0].guest(hv())
    why = plan_net(hv(), b.supports, small, frozenset({"00:50:56:ab:cd:01"}), host_id="w").why
    assert why.startswith("not enough space on datastore1: 1.0 GiB free")
    off = be(objs={"datastore-12": ds("datastore2", accessible="false", obj="datastore-12")})[
        0
    ].guest(hv())
    assert off.capacity[1].why == "datastore datastore2 is not accessible"


def _vm(old, new):
    return fixture("vm_props.xml").replace(old.encode(), new.encode())


@pytest.mark.parametrize(
    "vm_props",
    [
        _vm("<diskMode>persistent<", "<diskMode>independent_persistent<"),
        _vm("<diskMode>persistent<", "<diskMode>independent_nonpersistent<"),
        _vm("VirtualDiskFlatVer2BackingInfo", "VirtualDiskRawDiskMappingVer1BackingInfo"),
    ],
)
def test_independent_disk_not_capable(vm_props):
    """decision 0048: an independent or RDM disk makes its datastore not snapshot-capable."""
    b, _ = be(vm_props)
    g = b.guest(hv())
    d1, d2 = g.capacity
    assert not d1.snapshot_ok and d1.why == UNCOVERED and d2.snapshot_ok
    assert UNCOVERED == "VM has independent/RDM disks that a snapshot does not cover"
    plan = plan_net(hv(), b.supports, g, frozenset({"00:50:56:ab:cd:01"}), host_id="web1")
    assert not plan.ok and plan.why == UNCOVERED


def test_independent_disk_on_unlisted_datastore_not_capable():
    """decision 0048: an uncovered disk is refused even when the usage list omits its datastore."""
    vm = _vm("<diskMode>persistent<", "<diskMode>independent_persistent<").replace(
        b">datastore-11</datastore>\n              <diskMode>",
        b">datastore-99</datastore><diskMode>",
    )
    g = be(vm)[0].guest(hv())
    assert [c.snapshot_ok for c in g.capacity] == [True, True, False]
    assert g.capacity[-1].why == UNCOVERED


def test_unreadable_shapes_are_hvfailed():
    """decision 0048: bad shapes and an unreadable power state raise HvFailed, never a default."""
    for vm in (
        _vm("poweredOn", "sleepy"),
        _vm("<committed>53687091200", "<committed>lots"),
        _vm('<datastore type="Datastore">datastore-12', "<datastore>"),
        _vm('<backing xsi:type="VirtualDiskFlatVer2BackingInfo">', "<nobacking>").replace(
            b"</backing>\n            <capacityInBytes>", b"</nobacking><capacityInBytes>"
        ),
    ):
        with pytest.raises(HvFailed):
            be(vm)[0].guest(hv())
    b, _ = be(power("poweredOn"))
    with pytest.raises(HvFailed, match="no device list"):
        b.guest(hv())


def test_create_remove_revert_snapshot_tasks():
    """decision 0051: CreateSnapshot_Task, RemoveSnapshot_Task, RevertToSnapshot_Task + PowerOn."""
    b, f = be(objs={"42": [fixture("vm_props.xml"), fixture("snapshot_tree.xml")]})
    t = b.take(hv(), "snapshot", NAME, "autohotfix change", nosleep, clock)
    assert t == NetTaken("snapshot", NAME, "datastore1", False)
    i = f.methods().index("CreateSnapshot_Task")
    assert f.calls[i]["this"] == ("VirtualMachine", "42")
    assert [f.arg(i, k) for k in ("name", "description", "memory", "quiesce")] == [
        NAME,
        "autohotfix change",
        "false",
        "false",
    ]
    assert f.methods()[-1] == "Logout"

    b, f = be(objs={"42": fixture("snapshot_tree.xml")})
    assert b.delete(hv(), SNAP, nosleep, clock) == 1  # ruling T: how many it removed
    i = f.methods().index("RemoveSnapshot_Task")
    assert f.calls[i]["this"] == ("VirtualMachineSnapshot", "42-snapshot-2")
    assert f.arg(i, "removeChildren") == "false"
    b, f = be(objs={"42": conn()})  # connected, no `snapshot` property: already gone
    assert b.delete(hv(), SNAP, nosleep, clock) == 0
    assert "RemoveSnapshot_Task" not in f.methods()

    tree = fixture("snapshot_tree.xml")
    b, f = be(objs={"42": [power("poweredOn"), tree, power("poweredOff")]})
    b.revert(hv(), SNAP, nosleep, clock)
    m = f.methods()
    assert m.index("RevertToSnapshot_Task") < m.index("PowerOnVM_Task")
    assert f.calls[m.index("RevertToSnapshot_Task")]["this"][1] == "42-snapshot-2"
    for before, after in (("poweredOff", "poweredOff"), ("poweredOn", "poweredOn")):
        b, f = be(objs={"42": [power(before), tree, power(after)]})
        b.revert(hv(), SNAP, nosleep, clock)
        assert "PowerOnVM_Task" not in f.methods()
    b, f = be(objs={"42": [power("poweredOn"), conn()]})
    with pytest.raises(HvFailed, match="not found"):
        b.revert(hv(), SNAP, nosleep, clock)
    assert "RevertToSnapshot_Task" not in f.methods()
    b, f = be()
    with pytest.raises(HvFailed, match="only revert a snapshot"):
        b.revert(hv(), {"kind": "backup", "ref": NAME}, nosleep, clock)
    with pytest.raises(HvFailed, match="not supported"):
        b.restart_container(hv(), nosleep, clock)
    assert f.calls == []


def test_absent_snapshot_tree_needs_a_connected_vm():
    """decision 0048: an unset or unreadable snapshot list is trusted only on a connected VM."""
    for state in ("inaccessible", "orphaned", "disconnected", "invalid"):
        b, f = be(objs={"42": conn(state)})
        with pytest.raises(HvFailed, match=f"is {state}"):
            b.delete(hv(), SNAP, nosleep, clock)
        assert "RemoveSnapshot_Task" not in f.methods()
        b, f = be(objs={"42": [power("poweredOn"), conn(state)]})
        with pytest.raises(HvFailed, match=f"is {state}"):
            b.revert(hv(), SNAP, nosleep, clock)
        b, _ = be(objs={"42": [fixture("vm_props.xml"), conn(state)]})
        with pytest.raises(NetFailed, match=f"is {state}") as e:
            b.take(hv(), "snapshot", NAME, "d", nosleep, clock)
        assert e.value.taken.incomplete
    b, f = be(objs={"42": power("poweredOn")})  # no connectionState at all
    with pytest.raises(HvFailed, match="connection state"):
        b.delete(hv(), SNAP, nosleep, clock)
    missing = reply(
        "RetrievePropertiesEx",
        '<returnval><objects><obj type="VirtualMachine">42</obj><propSet>'
        "<name>runtime.connectionState</name><val>connected</val></propSet><missingSet>"
        "<path>snapshot</path><fault><localizedMessage>denied</localizedMessage></fault>"
        "</missingSet></objects></returnval>",
    )
    b, f = be(objs={"42": missing})
    with pytest.raises(HvFailed, match="could not read snapshot"):
        b.delete(hv(), SNAP, nosleep, clock)
    assert "RemoveSnapshot_Task" not in f.methods()


def test_non_dict_payload_is_hvfailed():
    """decision 0048: a malformed ledger payload is HvFailed, never AttributeError."""
    b, f = be()
    for bad in (None, "snapshot", [SNAP]):
        with pytest.raises(HvFailed, match="payload"):
            b.delete(hv(), bad, nosleep, clock)
        with pytest.raises(HvFailed, match="payload"):
            b.revert(hv(), bad, nosleep, clock)
    assert f.calls == []


def test_duplicate_snapshot_names_refused():
    """decision 0048: two snapshots with our name is a refusal, never a guess."""
    tree = fixture("snapshot_tree.xml").replace(b"before-upgrade", NAME.encode())
    b, f = be(objs={"42": tree})
    with pytest.raises(HvFailed, match="more than one snapshot"):
        b.delete(hv(), SNAP, nosleep, clock)
    assert "RemoveSnapshot_Task" not in f.methods()


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


def test_task_error_and_deadline():
    """decisions 0048, 0051: after the create request every failure is an incomplete NetFailed."""
    pre = fixture("vm_props.xml")
    incomplete = NetTaken("snapshot", NAME, "datastore1", True)
    b, _ = be(objs={"42": pre, "task-1": task_state("error", "Insufficient disk space")})
    with pytest.raises(NetFailed, match=r"create snapshot .*\(Insufficient disk space\)") as e:
        b.take(hv(), "snapshot", NAME, "d", nosleep, clock)
    assert e.value.taken == incomplete
    c = Clock()
    b, _ = be(objs={"42": pre, "task-1": task_state("running")})
    with pytest.raises(NetFailed, match="deadline") as e:
        b.take(hv(), "snapshot", NAME, "d", c.sleep, c)
    assert e.value.taken == incomplete and c.t == 600.0
    b, _ = be(objs={"42": [pre, conn()]})  # task ok, snapshot not listed
    with pytest.raises(NetFailed, match="not in the snapshot list") as e:
        b.take(hv(), "snapshot", NAME, "d", nosleep, clock)
    assert e.value.taken == incomplete
    b, _ = be(CreateSnapshot_Task=fault("TaskInProgress"))
    with pytest.raises(NetFailed, match="TaskInProgress") as e:
        b.take(hv(), "snapshot", NAME, "d", nosleep, clock)
    assert e.value.taken == incomplete
    b, f = be(FindByUuid=fault("NotAuthenticated"))  # before the create: nothing to prune
    with pytest.raises(NetFailed, match="NotAuthenticated") as e:
        b.take(hv(), "snapshot", NAME, "d", nosleep, clock)
    assert e.value.taken is None and "CreateSnapshot_Task" not in f.methods()
    b, _ = be(objs={"42": fixture("snapshot_tree.xml"), "task-1": task_state("error", "busy")})
    with pytest.raises(HvFailed, match=r"remove snapshot .*\(busy\)"):
        b.delete(hv(), SNAP, nosleep, clock)


def test_intent_makes_no_call_and_predicts_the_take():
    """decision 0048, ruling F: intent() is pure (no SOAP call); ref and where (the guest's
    .vmx datastore) equal what take returns."""
    b, f = be()
    g = b.guest(hv())
    n = len(f.calls)
    pred = b.intent(hv(), "snapshot", NAME, "autohotfix change", g)
    assert len(f.calls) == n
    b2, _ = be(objs={"42": [fixture("vm_props.xml"), fixture("snapshot_tree.xml")]})
    t = b2.take(hv(), "snapshot", NAME, "autohotfix change", nosleep, clock)
    assert pred == NetTaken("snapshot", t.ref, t.where, True)
    with pytest.raises(HvFailed):
        b.intent(hv(), "backup", NAME, "d", g)


# --- list_guests (decision 0055) ---------------------------------------------------------------


def vm_obj(obj, uuid, name, macs, ips, state="poweredOn"):
    devs = "".join(
        f'<VirtualDevice xsi:type="VirtualVmxnet3"><key>4000</key><macAddress>{m}</macAddress>'
        "</VirtualDevice>"
        for m in macs
    )
    nics = "".join(f"<ipAddress>{i}</ipAddress>" for i in ips)
    uuid_set = (
        f"<propSet><name>config.instanceUuid</name><val>{uuid}</val></propSet>" if uuid else ""
    )
    return (
        f'<objects><obj type="VirtualMachine">{obj}</obj>{uuid_set}'
        f"<propSet><name>name</name><val>{name}</val></propSet>"
        f'<propSet><name>config.hardware.device</name><val xsi:type="ArrayOfVirtualDevice">{devs}</val></propSet>'
        f'<propSet><name>guest.net</name><val xsi:type="ArrayOfGuestNicInfo"><GuestNicInfo>{nics}</GuestNicInfo></val></propSet>'
        f"<propSet><name>runtime.powerState</name><val>{state}</val></propSet></objects>"
    )


def list_be(*objs, token=None, more=()):
    first = "".join(objs) + (f"<token>{token}</token>" if token else "")
    routes = {
        **base_routes(),
        "RetrievePropertiesEx": reply("RetrievePropertiesEx", f"<returnval>{first}</returnval>"),
    }
    if more:
        routes["ContinueRetrievePropertiesEx"] = reply(
            "ContinueRetrievePropertiesEx", f"<returnval>{''.join(more)}</returnval>"
        )
    f = FakeHttps(routes)
    return VmwareBackend(lambda: VimSession(f, "ahf@vsphere.local", "pw-1"), conn_id="esx1"), f


def test_vmware_list_guests():
    uuid2 = "4210c0de-0000-4000-8000-000000000043"
    b, f = list_be(
        vm_obj("42", UUID.upper(), "web1", ["00:50:56:AB:CD:01"], ["192.0.2.10", "2001:db8::1"]),
        vm_obj("43", uuid2, "db1", [], [], state="poweredOff"),
        vm_obj("44", None, "orphan", ["00:50:56:AB:CD:09"], []),
    )
    got = b.list_guests()
    web, db = got
    assert web.ref == {"vm": UUID} and (web.kind, web.conn, web.name) == ("vmware", "esx1", "web1")
    assert web.macs == {"00:50:56:ab:cd:01"} and web.agent_ips == {"192.0.2.10", "2001:db8::1"}
    assert web.running and db.ref == {"vm": uuid2} and not db.running
    assert len(got.skipped) == 1 and "orphan" in got.skipped[0]
    m = f.methods()
    assert m == ["RetrieveServiceContent", "Login", "RetrievePropertiesEx", "Logout"]
    paths = {e.text for e in f.calls[2]["el"].iter("{urn:vim25}pathSet")}
    assert paths == {"config.instanceUuid", "name", "config.hardware.device", "guest.net",
                     "runtime.powerState"}  # fmt: skip


def test_vmware_list_follows_the_paging_token():
    uuid2 = "4210c0de-0000-4000-8000-000000000043"
    b, f = list_be(
        vm_obj("42", UUID, "web1", [], []), token="t1", more=[vm_obj("43", uuid2, "db1", [], [])]
    )
    assert [g.name for g in b.list_guests()] == ["web1", "db1"]
    assert f.arg(3, "token") == "t1"


def test_vmware_list_fault_is_hvfailed():
    f = FakeHttps({**base_routes(), "RetrievePropertiesEx": fault("no access")})
    b = VmwareBackend(lambda: VimSession(f, "ahf@vsphere.local", "pw-1"), conn_id="esx1")
    with pytest.raises(HvFailed, match="no access"):
        b.list_guests()


def test_vmware_list_vm_with_propsets_lacking_val_is_kept():
    uuid2 = "4210c0de-0000-4000-8000-000000000043"
    odd = (
        f'<objects><obj type="VirtualMachine">42</obj>'
        f"<propSet><name>config.instanceUuid</name><val>{UUID}</val></propSet>"
        "<propSet><name>guest.net</name></propSet>"
        "<propSet><name>name</name><val>odd</val></propSet></objects>"
    )
    b, _ = list_be(odd, vm_obj("43", uuid2, "db1", ["00:50:56:AB:CD:02"], []))
    odd_vm, db = b.list_guests()
    assert odd_vm.macs == frozenset() and odd_vm.agent_ips == frozenset() and odd_vm.name == "odd"
    assert db.macs == {"00:50:56:ab:cd:02"}


def test_vmware_list_every_vm_skipped_is_a_failure():
    b, _ = list_be(vm_obj("44", None, "a", [], []), vm_obj("45", None, "b", [], []))
    with pytest.raises(HvFailed, match="every guest's details failed to read"):
        b.list_guests()


def test_vmware_list_envelope_declares_the_xsi_type_prefix():
    b, f = list_be(vm_obj("42", UUID, "web1", [], []))
    b.list_guests()
    body = f.calls[2]["body"].decode()
    assert 'xsi:type="vim25:TraversalSpec"' in body
    assert 'xmlns:vim25="urn:vim25"' in body
