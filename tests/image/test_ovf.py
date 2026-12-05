# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The OVA's OVF template and tar layout (decision 0078 r9)."""

from __future__ import annotations

import hashlib
import tarfile
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from tools import release

TEMPLATE = Path(__file__).resolve().parents[2] / "image" / "ova" / "autohotfix.ovf.in"
NS = {
    "ovf": "http://schemas.dmtf.org/ovf/envelope/1",
    "rasd": "http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData",
    "vssd": "http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_VirtualSystemSettingData",
    "vmw": "http://www.vmware.com/schema/ovf",
}
OV = "{" + NS["ovf"] + "}"
VMW = "{" + NS["vmw"] + "}"
SYS, DATA = 2 << 30, 8 << 30


def render(version: str = "1.2.3") -> str:
    return release.render_ovf(TEMPLATE.read_text(), version, SYS, DATA, 111111, 2222)


def items(root: ET.Element) -> list[dict[str, str]]:
    out = []
    for it in root.iterfind(".//ovf:VirtualHardwareSection/ovf:Item", NS):
        out.append({c.tag.split("}")[1]: (c.text or "") for c in it})
    return out


def test_ovf_valid_xml_two_disks_bios_e1000():
    text = render()
    assert "@" not in text
    root = ET.fromstring(text)
    files = root.findall("ovf:References/ovf:File", NS)
    assert [f.get(OV + "href") for f in files] == [
        "autohotfix-1.2.3-system.vmdk",
        "autohotfix-1.2.3-data.vmdk",
    ]
    assert [f.get(OV + "size") for f in files] == ["111111", "2222"]
    disks = root.findall("ovf:DiskSection/ovf:Disk", NS)
    assert [d.get(OV + "capacity") for d in disks] == [str(SYS), str(DATA)]
    assert [d.get(OV + "capacityAllocationUnits") for d in disks] == ["byte", "byte"]
    assert all("streamOptimized" in d.get(OV + "format") for d in disks)
    assert [d.get(OV + "fileRef") for d in disks] == [f.get(OV + "id") for f in files]

    vs = root.find("ovf:VirtualSystem", NS)
    assert vs is not None
    vtype = vs.find(".//vssd:VirtualSystemType", NS).text
    assert vtype.split() == ["vmx-13", "virtualbox-2.2"]
    hw = items(root)
    by_type: dict[str, list[dict[str, str]]] = {}
    for it in hw:
        by_type.setdefault(it["ResourceType"], []).append(it)
    assert [i["VirtualQuantity"] for i in by_type["3"]] == ["2"]  # 2 vCPU
    mem = by_type["4"]
    assert len(mem) == 1 and mem[0]["VirtualQuantity"] == "2048"
    assert mem[0]["AllocationUnits"] == "byte * 2^20"
    nics = by_type["10"]
    assert len(nics) == 1 and nics[0]["ResourceSubType"] == "E1000"
    # one disk controller, both disks on it, system first
    ctrls = [i for i in hw if i["ResourceType"] in ("6", "20")]
    assert len(ctrls) == 1
    cid = ctrls[0]["InstanceID"]
    hd = by_type["17"]
    assert [d["Parent"] for d in hd] == [cid, cid]
    assert [d["AddressOnParent"] for d in hd] == ["0", "1"]
    assert [d["HostResource"] for d in hd] == [f"ovf:/disk/{d.get(OV + 'diskId')}" for d in disks]
    ids = [i["InstanceID"] for i in hw]
    assert len(ids) == len(set(ids))
    fw = [
        c
        for c in root.iterfind(".//ovf:VirtualHardwareSection/vmw:Config", NS)
        if c.get(VMW + "key") == "firmware"
    ]
    assert [c.get(VMW + "value") for c in fw] == ["bios"]
    assert "efi" not in text.lower()

    members = release.ova_members("1.2.3")
    assert members == [
        "autohotfix-1.2.3.ovf",
        "autohotfix-1.2.3.mf",
        "autohotfix-1.2.3-system.vmdk",
        "autohotfix-1.2.3-data.vmdk",
    ]
    assert members[0].endswith(".ovf")


def test_render_refuses_bad_version_and_leftover_placeholders():
    with pytest.raises(ValueError):
        release.render_ovf(TEMPLATE.read_text(), "1.2", SYS, DATA, 1, 1)
    with pytest.raises(ValueError):
        release.render_ovf(TEMPLATE.read_text() + "<!-- @OTHER@ -->", "1.2.3", SYS, DATA, 1, 1)


def ova_cmd(d: Path) -> list[str]:
    return [
        "ova", str(d), "--version", "1.2.3", "--template", str(TEMPLATE),
        "--system-size", str(SYS), "--data-size", str(DATA),
    ]  # fmt: skip


def test_write_ova_order_and_manifest(tmp_path):
    for name in ("system", "data"):
        (tmp_path / f"autohotfix-1.2.3-{name}.vmdk").write_bytes(name.encode() * 10)
    ova = tmp_path / "autohotfix-1.2.3.ova"
    assert release.main(ova_cmd(tmp_path)) == 0
    with tarfile.open(ova) as tar:
        names = tar.getnames()
        assert names == release.ova_members("1.2.3")
        for m in tar.getmembers():
            assert m.mtime == 0 and m.uid == 0 and m.gid == 0 and m.mode == 0o644
        blobs = {n: tar.extractfile(n).read() for n in names}
    ovf = blobs[names[0]]
    assert ET.fromstring(ovf) is not None
    assert b'ovf:size="60"' in ovf and b'ovf:size="40"' in ovf
    mf = blobs[names[1]].decode().splitlines()
    want = [f"SHA256({n})= {hashlib.sha256(blobs[n]).hexdigest()}" for n in names if n != names[1]]
    assert mf == want
    first = ova.read_bytes()
    ova.unlink()
    assert release.main(ova_cmd(tmp_path)) == 0
    assert ova.read_bytes() == first  # deterministic tar
    assert len(first) % 512 == 0


def test_ova_refuses_to_overwrite(tmp_path):
    for name in ("system", "data"):
        (tmp_path / f"autohotfix-1.2.3-{name}.vmdk").write_bytes(b"x")
    (tmp_path / "autohotfix-1.2.3.ova").write_bytes(b"old")
    assert release.main(ova_cmd(tmp_path)) == 2
    assert (tmp_path / "autohotfix-1.2.3.ova").read_bytes() == b"old"
