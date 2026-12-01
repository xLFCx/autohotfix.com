# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Hyper-V backend over a fake ssh `run`, EXPERIMENTAL (decisions 0043, 0048, 0050, 0051).

Replies are modelled on what the scripts build from Get-VM, Get-VMNetworkAdapter (MacAddress is
bare 12 hex), Get-VHD (FileSize), Get-VMSnapshot and Get-Volume (SizeRemaining). No real ssh.
"""

import base64
import json
import subprocess

import pytest

from autohotfix.config.model import Hypervisor, HypervisorConn
from autohotfix.hypervisor.base import GuestMismatch, HvFailed, NetFailed, NetTaken
from autohotfix.hypervisor.hyperv import NO_DISKS, PASSTHROUGH, HypervBackend
from autohotfix.hypervisor.hyperv_runner import MAX_OUTPUT, PsRunner
from autohotfix.hypervisor.hyperv_scripts import SCRIPTS
from autohotfix.hypervisor.plan import need_snapshot, plan_net

GIB = 1024**3
GUID = "6f1e2d3c-0000-4000-8000-0000000000ab"
NAME = "autohotfix-20261126-0300-0a1b2c3d"
OTHER = "autohotfix-20261125-0300-ffffffff"
LOC = "C:\\ProgramData\\Microsoft\\Windows\\Hyper-V"
SNAP = {"kind": "snapshot", "ref": NAME, "where": LOC}
CONN = HypervisorConn("hv1", "hyperv", None, None, None, "hv1.example", "ahf", None)
KEY, KH = "/etc/autohotfix/secrets/hyperv-hv1.key", "/var/lib/autohotfix/run/known_hosts"


def hv(vm=GUID):
    return Hypervisor("hyperv", "hv1", None, None, None, "snapshot", None, vm)


VOL_C = "\\\\?\\Volume{0a0b0c0d-0000-4000-8000-00000000000c}\\"
VOL_D = "\\\\?\\Volume{0a0b0c0d-0000-4000-8000-00000000000d}\\"


def disk(name, size, vol=VOL_D, free=500 * GIB, folder="D:\\VMs\\web1"):
    """One VHD as the guest script reports it: virtual Size, its volume and that volume's free."""
    return {"path": f"{folder}\\{name}.vhdx", "passthrough": False, "size": size,
            "volume": vol, "volume_free": free}  # fmt: skip


def guest_reply(**kw):
    r = {
        "ok": True,
        "found": True,
        "state": "Running",
        "snapshot_location": LOC,
        "macs": ["00155D0A0B0C", "000000000000"],
        "snapshot_volume": VOL_C,
        "disks": [disk("os", 40 * GIB), disk("data", 20 * GIB)],
        "free": 200 * GIB,
    }
    r.update(kw)
    return r


def listing(*names, state="Off"):
    snaps = [{"name": n, "id": f"0000000{i}-0000-4000-8000-000000000000"} for i, n in
             enumerate(names)]  # fmt: skip
    return {"ok": True, "found": True, "state": state, "snapshots": snaps}


def proc(reply=None, rc=0, stdout=None, stderr=b""):
    if stdout is None:
        stdout = (
            (b"WARNING: noise\r\n" + json.dumps(reply).encode() + b"\r\n\r\n") if reply else b""
        )
    return subprocess.CompletedProcess([], rc, stdout, stderr)


def script_of(argv):
    text = base64.b64decode(argv[-1]).decode("utf-16-le")
    return next(k for k, v in SCRIPTS.items() if v == text)


class FakeRun:
    """subprocess.run stand-in: replies[script_id] is a list consumed in order."""

    def __init__(self, **replies):
        self.replies = {k: list(v) for k, v in replies.items()}
        self.calls = []

    def __call__(self, argv, **kw):
        sid = script_of(argv)
        self.calls.append((sid, argv, kw))
        r = self.replies[sid].pop(0)
        if isinstance(r, BaseException):
            raise r
        return r if isinstance(r, subprocess.CompletedProcess) else proc(r)

    def ids(self):
        return [c[0] for c in self.calls]

    def inputs(self, i):
        return json.loads(self.calls[i][2]["input"])


def be(**replies):
    f = FakeRun(**replies)
    return HypervBackend(PsRunner(CONN, KEY, KH, run=f), conn_id="hv1"), f


def nosleep(_):
    pass


def clock():
    return 0.0


HOSTILE = [
    {"vm": GUID},
    {"vm": "'; Remove-VM -Force; '", "name": "$(Stop-Computer)"},
    {"vm": '\u202e`n"@\r\nexit 0', "name": "x" * 5000, "extra": ["a", {"b": None}]},
]


@pytest.mark.parametrize("inputs", HOSTILE)
@pytest.mark.parametrize("sid", sorted(SCRIPTS))
def test_powershell_inputs_never_in_script_text(sid, inputs):
    """decisions 0043, 0051 rule 3: the encoded command is exactly SCRIPTS[id]; inputs only on stdin."""
    f = FakeRun(**{sid: [{"ok": True}]})
    PsRunner(CONN, KEY, KH, run=f).call(sid, inputs, 30)
    (_, argv, kw), = f.calls  # fmt: skip
    assert base64.b64decode(argv[-1]).decode("utf-16-le") == SCRIPTS[sid]
    assert json.loads(kw["input"]) == inputs
    for v in json.dumps(inputs).split('"'):
        if len(v) > 3:
            assert all(v not in a for a in argv)
    text = SCRIPTS[sid]
    assert text.startswith("$ErrorActionPreference = 'Stop'\n")
    assert "$in = [Console]::In.ReadToEnd() | ConvertFrom-Json" in text
    assert text.rstrip().endswith("$out | ConvertTo-Json -Compress -Depth 6")
    assert "try {" in text and "} catch {" in text and "{" not in text.split("$out |")[-1]
    # cmd.exe caps a command line at 8191 characters
    assert len(" ".join(argv[argv.index("powershell.exe") :])) < 8000


def test_argv_shape_strict_host_key():
    """decisions 0043, 0050: strict host keys, the run's known_hosts, user and addr as own words."""
    f = FakeRun(list=[listing()])
    PsRunner(CONN, KEY, KH, connect_timeout=7, run=f).call("list", {"vm": GUID}, 30)
    (_, argv, kw), = f.calls  # fmt: skip
    assert argv[0] == "ssh"
    opts = [argv[i + 1] for i, a in enumerate(argv) if a == "-o"]
    assert "BatchMode=yes" in opts and "StrictHostKeyChecking=yes" in opts
    assert f"UserKnownHostsFile={KH}" in opts and "ConnectTimeout=7" in opts
    assert not any("accept-new" in a or a == "StrictHostKeyChecking=no" for a in argv)
    assert argv[argv.index("-i") + 1] == KEY
    i = argv.index("--")
    assert argv[i - 2 : i + 2] == ["-l", "ahf", "--", "hv1.example"]
    assert argv[i + 2 : -1] == [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
    ]
    assert kw["capture_output"] and kw["timeout"] > 30 and kw["env"].keys() == {"PATH"}
    for bad in (
        HypervisorConn("hv1", "hyperv", None, None, None, "-oProxyCommand=x", "ahf", None),
        HypervisorConn("hv1", "hyperv", None, None, None, "hv1.example", "-x", None),
        HypervisorConn("hv1", "hyperv", None, None, None, "a b.example", "ahf", None),
        HypervisorConn("hv1", "hyperv", None, None, None, None, "ahf", None),
        HypervisorConn("hv1", "vmware", "https://esx1.example", None, "u", None, None, None),
    ):
        with pytest.raises(HvFailed):
            PsRunner(bad, KEY, KH, run=f)
    with pytest.raises(HvFailed, match="unsafe character"):
        PsRunner(CONN, "/k ey", KH, run=f)


def test_hyperv_unknown_host_key_is_did_not_run():
    """decisions 0050, 0051 rule 5: rc 255 is HvFailed before any write; a host key names itself."""
    err = b"No ED25519 host key is known for hv1.example\r\nHost key verification failed.\r\n"
    b, f = be(guest=[proc(rc=255, stderr=err)])
    with pytest.raises(HvFailed, match="host key verification failed for hv1.example"):
        b.guest(hv())
    b, f = be(guest=[proc(rc=255, stderr=b"ssh: connect to host hv1.example port 22: refused")])
    with pytest.raises(HvFailed, match="cannot reach Hyper-V host hv1.example"):
        b.guest(hv())
    b, f = be(guest=[proc(rc=255, stderr=err)])
    with pytest.raises(NetFailed) as e:
        b.take(hv(), "snapshot", NAME, "d", nosleep, clock)
    assert e.value.taken is None and f.ids() == ["guest"]


def test_guest_facts_from_json():
    """decisions 0048, 0051: MACs, snapshot location, VHD FileSize sum vs the volume's free space."""
    b, f = be(guest=[guest_reply()])
    g = b.guest(hv())
    assert f.inputs(0) == {"vm": GUID}
    assert (g.ref, g.where, g.running, g.backup) == (GUID, LOC, True, None)
    assert g.backup_targets == ()
    assert g.macs == {"00155D0A0B0C"}
    vhd, snapvol = g.capacity
    assert (vhd.where, vhd.free, vhd.need_snapshot, vhd.snapshot_ok) == (
        "D:\\VMs\\web1", 500 * GIB, need_snapshot(60 * GIB), True)  # fmt: skip
    assert (snapvol.where, snapvol.free, snapvol.need_snapshot, snapvol.snapshot_ok) == (
        LOC, 200 * GIB, need_snapshot(0), True)  # fmt: skip
    assert b.kind == "hyperv" and b.supports == {"snapshot"}
    assert plan_net(hv(), b.supports, g, frozenset({"00:15:5d:0a:0b:0c"}), host_id="web1").ok
    disks = [{"path": "", "passthrough": True}, *guest_reply()["disks"]]
    g = be(guest=[guest_reply(disks=disks, state="Off")])[0].guest(hv())
    assert not g.running and [c.why for c in g.capacity if not c.snapshot_ok] == [PASSTHROUGH]
    plan = plan_net(hv(), b.supports, g, frozenset({"00:15:5d:0a:0b:0c"}), host_id="web1")
    assert not plan.ok and plan.why == PASSTHROUGH
    with pytest.raises(HvFailed, match="container restart is not supported"):
        b.restart_container(hv(), nosleep, clock)


def test_vm_not_found_is_guestmismatch():
    """decision 0048 rule 1: no VM with the VMId is GuestMismatch; a bad id is refused first."""
    b, _ = be(guest=[{"ok": True, "found": False}])
    with pytest.raises(GuestMismatch, match=f"guest {GUID} not found"):
        b.guest(hv())
    for bad in (GUID.upper(), "{" + GUID + "}", "web1", None):
        b, f = be()
        with pytest.raises(HvFailed, match="not a lowercase VMId GUID"):
            b.guest(hv(bad))
        assert f.calls == []


@pytest.mark.parametrize(
    "bad",
    [
        {"state": "OffCritical"},
        {"state": "Other"},
        {"state": 3},
        {"free": "lots"},
        {"free": True},
        {"macs": "00155D0A0B0C"},
        {"macs": [None]},
        {"disks": [{"path": "x", "passthrough": False}]},
        {"disks": [{**disk("os", GIB), "size": -1}]},
        {"disks": [{**disk("os", GIB), "size": None}]},
        {"disks": [{**disk("os", GIB), "volume": ""}]},
        {"disks": [{**disk("os", GIB), "volume": None}]},
        {"disks": [{**disk("os", GIB), "volume_free": "x"}]},
        {"snapshot_volume": None},
        {"snapshot_volume": ""},
        {"disks": ["x"]},
        {"snapshot_location": None},
        {"snapshot_location": "C:\\a\nb"},
        {"found": None},
    ],
)
def test_unreadable_shapes_are_hvfailed(bad):
    """decision 0048: bad shapes and an unreadable state raise HvFailed, never Key/TypeError."""
    b, _ = be(guest=[guest_reply(**bad)])
    with pytest.raises(HvFailed):
        b.guest(hv())


def test_checkpoint_then_listed():
    """decision 0051 rule 3: guest + list before, Checkpoint-VM, then exactly one listed."""
    b, f = be(guest=[guest_reply()], list=[listing(OTHER), listing(OTHER, NAME)],
              checkpoint=[{"ok": True, "found": True, "name": NAME, "id": "x"}])  # fmt: skip
    t = b.take(hv(), "snapshot", NAME, "autohotfix change", nosleep, clock)
    assert t == NetTaken("snapshot", NAME, LOC, False)
    assert f.ids() == ["guest", "list", "checkpoint", "list"]
    assert f.inputs(2) == {"vm": GUID, "name": NAME}
    assert (
        "Checkpoint-VM -VM $vm -SnapshotName ([string]$in.name) -Passthru" in SCRIPTS["checkpoint"]
    )
    # an existing checkpoint of that name is refused before the request
    b, f = be(guest=[guest_reply()], list=[listing(NAME)])
    with pytest.raises(NetFailed, match="already exists") as e:
        b.take(hv(), "snapshot", NAME, "d", nosleep, clock)
    assert e.value.taken is None and "checkpoint" not in f.ids()
    for bad in ("autohotfix-2026-x", NAME.upper(), None):
        b, f = be()
        with pytest.raises(NetFailed, match="not an autohotfix snapshot name") as e:
            b.take(hv(), "snapshot", bad, "d", nosleep, clock)
        assert e.value.taken is None and f.calls == []
    with pytest.raises(NetFailed, match="cannot take a backup"):
        be()[0].take(hv(), "backup", NAME, "d", nosleep, clock)


@pytest.mark.parametrize(
    "after",
    [
        {"checkpoint": [{"ok": False, "error": "The operation failed."}]},
        {"checkpoint": [subprocess.TimeoutExpired("ssh", 600)]},
        {"checkpoint": [proc(rc=255)]},
        {"checkpoint": [{"ok": True, "found": True, "name": OTHER, "id": "x"}]},
        {"checkpoint": [{"ok": True, "found": True, "name": NAME}], "list2": listing()},
        {"checkpoint": [{"ok": True, "found": True, "name": NAME}], "list2": listing(NAME, NAME)},
        {"checkpoint": [{"ok": True, "found": True, "name": NAME}], "list2": proc(stdout=b"junk")},
    ],
)
def test_failure_after_request_is_incomplete(after):
    """decision 0048 rule 5: any failure after the checkpoint request is NetTaken(incomplete)."""
    lists = [listing()] + ([after.pop("list2")] if "list2" in after else [])
    b, _ = be(guest=[guest_reply()], list=lists, **after)
    with pytest.raises(NetFailed) as e:
        b.take(hv(), "snapshot", NAME, "d", nosleep, clock)
    assert e.value.taken == NetTaken("snapshot", NAME, LOC, True)


def test_remove_and_restore():
    """decision 0051 rule 3: remove by exact name after a list; restore exactly one checkpoint."""
    b, f = be(list=[listing(OTHER, NAME)], remove=[{"ok": True, "found": True, "removed": 1}])
    assert b.delete(hv(), SNAP, nosleep, clock) == 1  # ruling T: how many it removed
    assert f.ids() == ["list", "remove"] and f.inputs(1) == {"vm": GUID, "name": NAME}
    assert "-ceq $n" in SCRIPTS["remove"] and "-IncludeAllChildSnapshots" not in SCRIPTS["remove"]
    # absent after a good listing: idempotent no-op
    b, f = be(list=[listing(OTHER)])
    assert b.delete(hv(), SNAP, nosleep, clock) == 0
    assert f.ids() == ["list"]
    b, f = be(list=[listing(OTHER, NAME, state="Off")],
              restore=[{"ok": True, "found": True, "was_running": False, "started": False,
                        "state": "Off"}])  # fmt: skip
    b.revert(hv(), SNAP, nosleep, clock)
    assert f.ids() == ["list", "restore"] and f.inputs(1) == {"vm": GUID, "name": NAME}
    assert "Restore-VMSnapshot -VMSnapshot $m[0] -Confirm:$false" in SCRIPTS["restore"]
    with pytest.raises(HvFailed, match="found 0 times"):
        be(list=[listing(OTHER)])[0].revert(hv(), SNAP, nosleep, clock)


@pytest.mark.parametrize(
    "reply",
    [
        {"ok": True, "found": False},
        {"ok": True, "found": True, "state": "OffCritical", "snapshots": []},
        {"ok": True, "found": True, "state": "Off"},
        {"ok": True, "found": True, "state": "Off", "snapshots": [{"id": "x"}]},
        {"ok": False, "error": "Access denied"},
        proc(stdout=b"not json"),
    ],
)
def test_delete_absent_only_after_a_readable_list(reply):
    """decision 0048: "gone" needs a found VM in a trusted state and a read list, else HvFailed."""
    b, f = be(list=[reply])
    with pytest.raises(HvFailed):
        b.delete(hv(), SNAP, nosleep, clock)
    assert f.ids() == ["list"]


def test_delete_and_revert_refuse_bad_payloads():
    """decision 0048: a non-dict or non-snapshot payload, or a bad ref, is refused before a call."""
    for p in (None, ["snapshot"], {**SNAP, "kind": "backup"}, {**SNAP, "ref": "x; y"}):
        b, f = be()
        with pytest.raises(HvFailed):
            b.delete(hv(), p, nosleep, clock)
        with pytest.raises(HvFailed):
            b.revert(hv(), p, nosleep, clock)
        assert f.calls == []
    b, _ = be(list=[listing(NAME, NAME)])
    with pytest.raises(HvFailed, match="more than one"):
        b.delete(hv(), SNAP, nosleep, clock)


def test_restore_starts_if_was_running():
    """decision 0051 rule 3: the script starts a VM that was running; Python checks it is Running."""
    text = SCRIPTS["restore"]
    assert text.index("$was = ") < text.index("Restore-VMSnapshot") < text.index("Start-VM")
    assert "if ($was -and [string]$vm.State -ne 'Running')" in text
    ok = {"ok": True, "found": True, "was_running": True, "started": True, "state": "Running"}
    b, _ = be(list=[listing(NAME, state="Running")], restore=[ok])
    b.revert(hv(), SNAP, nosleep, clock)
    bad = {**ok, "state": "Off"}
    b, _ = be(list=[listing(NAME, state="Running")], restore=[bad])
    with pytest.raises(HvFailed, match="was running but is 'Off'"):
        b.revert(hv(), SNAP, nosleep, clock)
    b, _ = be(list=[listing(NAME, state="Running")], restore=[{**ok, "was_running": "yes"}])
    with pytest.raises(HvFailed, match="prior power state"):
        b.revert(hv(), SNAP, nosleep, clock)


@pytest.mark.parametrize(
    "p",
    [
        proc(stdout=b"Get-VM : something\r\n"),
        proc(stdout=b""),
        proc(stdout=b'["ok"]\n'),
        proc(stdout=b'{"ok": "true"}\n'),
        proc({"ok": False, "error": "Hyper-V was unable to find\x1b[31m it"}),
        proc({"ok": True, "found": True}, rc=1),
        proc(stdout=b'{"ok": true}' + b" " * MAX_OUTPUT),
        subprocess.TimeoutExpired("ssh", 150),
    ],
)
def test_bad_json_or_ok_false_is_hvfailed(p):
    """decisions 0043, 0051: a non-JSON last line, ok:false, a timeout or huge output is HvFailed."""
    f = FakeRun(list=[p])
    with pytest.raises(HvFailed) as e:
        PsRunner(CONN, KEY, KH, run=f).call("list", {"vm": GUID}, 30)
    assert "\x1b" not in e.value.why
    with pytest.raises(HvFailed, match="unknown Hyper-V script"):
        PsRunner(CONN, KEY, KH, run=f).call("Remove-VM", {}, 30)


def test_capacity_per_vhd_volume():
    """decision 0048 rule 3: the .avhdx grows beside each parent VHD, so every VHD volume is
    checked (need from its disks' virtual sizes) plus the SnapshotFileLocation volume (2 GiB)."""
    full = [disk("os", 40 * GIB, free=1 * GIB), disk("data", 20 * GIB, vol=VOL_C, free=200 * GIB,
                                                       folder="C:\\VMs")]  # fmt: skip
    g = be(guest=[guest_reply(disks=full)])[0].guest(hv())
    plan = plan_net(hv(), frozenset({"snapshot"}), g, frozenset({"00:15:5d:0a:0b:0c"}), host_id="w")
    assert not plan.ok and plan.why.startswith("not enough space on D:\\VMs\\web1: 1.0 GiB free")
    # the snapshot volume C: is the same volume as the data disk: counted once
    assert [(c.where, c.need_snapshot) for c in g.capacity] == [
        ("D:\\VMs\\web1", need_snapshot(40 * GIB)), ("C:\\VMs", need_snapshot(20 * GIB))]  # fmt: skip
    roomy = be(guest=[guest_reply()])[0].guest(hv())
    assert plan_net(
        hv(), frozenset({"snapshot"}), roomy, frozenset({"00155d0a0b0c"}), host_id="w"
    ).ok
    one = be(guest=[guest_reply(snapshot_volume=VOL_D, free=500 * GIB)])[0].guest(hv())
    assert [(c.where, c.need_snapshot) for c in one.capacity] == [
        ("D:\\VMs\\web1", need_snapshot(60 * GIB))]  # fmt: skip
    small_snap = be(guest=[guest_reply(free=1 * GIB)])[0].guest(hv())
    assert not plan_net(hv(), frozenset({"snapshot"}), small_snap, frozenset({"00155d0a0b0c"}),
                        host_id="w").ok  # fmt: skip
    assert "[int64]$v.Size" in SCRIPTS["guest"] and "FileSize" not in SCRIPTS["guest"]
    assert "Storage\\Get-Volume -FilePath $_.Path" in SCRIPTS["guest"]


def test_bom_prefixed_reply_parses():
    """decision 0051 rule 3: Windows PowerShell may put a UTF-8 BOM before redirected stdout."""
    f = FakeRun(list=[proc(stdout=b"\xef\xbb\xbf" + json.dumps(listing(NAME)).encode() + b"\r\n")])
    assert (
        PsRunner(CONN, KEY, KH, run=f).call("list", {"vm": GUID}, 30)["snapshots"][0]["name"]
        == NAME
    )
    f = FakeRun(list=[proc(stdout="\ufeff".encode() + b'{"ok": true}\n')])
    assert PsRunner(CONN, KEY, KH, run=f).call("list", {"vm": GUID}, 30) == {"ok": True}
    head = SCRIPTS["list"].split("$in = ")[0]
    assert "New-Object System.Text.UTF8Encoding $false" in head
    assert head.index("try {") < head.index("OutputEncoding")
    assert "[System.Text.Encoding]::UTF8" not in SCRIPTS["list"]


def test_intent_makes_no_call_and_predicts_the_take():
    """decision 0048, ruling F: intent() is pure (no PowerShell call); ref and where (the
    SnapshotFileLocation of the re-read guest) equal what take returns."""
    b, f = be(guest=[guest_reply(), guest_reply()], list=[listing(OTHER), listing(OTHER, NAME)],
              checkpoint=[{"ok": True, "found": True, "name": NAME, "id": "x"}])  # fmt: skip
    g = b.guest(hv())
    n = len(f.calls)
    pred = b.intent(hv(), "snapshot", NAME, "autohotfix change", g)
    assert len(f.calls) == n
    t = b.take(hv(), "snapshot", NAME, "autohotfix change", nosleep, clock)
    assert pred == NetTaken("snapshot", t.ref, t.where, True)
    with pytest.raises(HvFailed):
        b.intent(hv(), "snapshot", "x'; Remove-VM", "d", g)


def test_vm_with_no_disks_is_refused():
    """decision 0048 rule 3: a VM that reports no disks has nothing a checkpoint covers (or
    its disk list was read wrong): the capacity carries an entry that is never ok, so the
    plan is refused, never a checkpoint of nothing."""
    g = be(guest=[guest_reply(disks=[])])[0].guest(hv())
    plan = plan_net(hv(), frozenset({"snapshot"}), g, frozenset({"00155d0a0b0c"}), host_id="w")
    assert not plan.ok and plan.why == NO_DISKS


def test_hyperv_list_guests():
    """decisions 0051, 0055: one fixed script, JSON on stdin only; MACs normalised, zeros dropped."""
    vm2 = "6f1e2d3c-0000-4000-8000-0000000000ac"
    reply = {
        "ok": True,
        "vms": [
            {"id": GUID.upper(), "name": "web1", "state": "Running",
             "macs": ["00155D0A0B0C", "000000000000"], "ips": ["192.0.2.10", "2001:DB8::1", ""]},
            {"id": vm2, "name": "db1", "state": "Off", "macs": "00155D0A0B0D", "ips": []},
            {"id": "not-a-guid", "name": "bad", "state": "Off", "macs": [], "ips": []},
        ],
    }  # fmt: skip
    b, f = be(list_vms=[reply])
    got = b.list_guests()
    assert f.ids() == ["list_vms"] and f.inputs(0) == {}
    web, db = got
    assert web.ref == {"vm": GUID} and (web.kind, web.conn, web.name) == ("hyperv", "hv1", "web1")
    assert web.macs == {"00:15:5d:0a:0b:0c"} and web.running
    assert web.agent_ips == {"192.0.2.10", "2001:db8::1"}
    assert db.ref == {"vm": vm2} and db.macs == {"00:15:5d:0a:0b:0d"} and not db.running
    assert len(got.skipped) == 1 and "bad" in got.skipped[0]


def test_hyperv_list_failure_is_hvfailed():
    b, _ = be(list_vms=[{"ok": True, "vms": "nope"}])
    with pytest.raises(HvFailed):
        b.list_guests()


def test_hyperv_list_every_vm_skipped_is_a_failure():
    b, _ = be(list_vms=[{"ok": True, "vms": [{"id": "x", "name": "a"}, {"id": "y"}]}])
    with pytest.raises(HvFailed, match="every guest's details failed to read"):
        b.list_guests()
