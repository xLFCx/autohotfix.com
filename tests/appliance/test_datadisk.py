# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Which disk is the data disk and what is on it (decision 0078 r4). Foreign unless proven."""

from __future__ import annotations

import os

import pytest

from autohotfix.appliance import datadisk
from autohotfix.appliance.datadisk import DiskProblem
from tests.appliance._disk_fx import Disk, Machine, ahf_sig

SID = "st_" + "a" * 32


def _tree(root, *names):
    root.mkdir(parents=True, exist_ok=True)
    for n in names:
        p = root / n
        if n.endswith("/"):
            p.mkdir(parents=True, exist_ok=True)
        else:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b"x")
    return root


# ------------------------------------------------------------------ find / root_disk


def test_root_disk_is_the_disk_holding_slash():
    assert datadisk.root_disk(Machine([])) == "vda"


def test_find_one_extra_disk():
    assert datadisk.find(Machine([Disk("vdb")]), "vda") == "/dev/vdb"


def test_find_none():
    assert datadisk.find(Machine([]), "vda") is None


def test_find_two_extra_disks_is_a_problem():
    with pytest.raises(DiskProblem) as e:
        datadisk.find(Machine([Disk("vdb"), Disk("vdc")]), "vda")
    assert e.value.reason == "more than one extra disk: attach only the autohotfix data disk"


def test_find_skips_removable_cd_zram_and_empty():
    m = Machine([Disk("sr0", type="rom"), Disk("sdb", rm="1"), Disk("sdc", rm=True),
                 Disk("zram0"), Disk("vdc", size=0), Disk("vdb", rm="0")])  # fmt: skip
    assert datadisk.find(m, "/dev/vda") == "/dev/vdb"


def test_find_refuses_when_the_system_disk_is_not_listed():
    with pytest.raises(DiskProblem):
        datadisk.find(Machine([Disk("vdb")]), "sda")


def test_find_unreadable_removable_flag_is_a_problem():
    with pytest.raises(DiskProblem):
        datadisk.find(Machine([Disk("vdb", rm="maybe")]), "vda")


# ------------------------------------------------------------------ classify


def _classify(m, name="vdb"):
    return datadisk.classify(m, f"/dev/{name}", m.probe, read_edges=m.edges)


def test_blank():
    assert _classify(Machine([Disk("vdb")])) == "blank"


def test_no_signature_but_data_is_foreign():
    assert _classify(Machine([Disk("vdb", edges=b"\0" * 100 + b"\x01")])) == "foreign"


@pytest.mark.parametrize(
    "disk",
    [
        Disk("vdb", sig={"PTTYPE": "gpt", "PTUUID": "x"}),
        Disk("vdb", sig={"PTTYPE": "dos"}),
        Disk("vdb", children=[{"name": "vdb1", "type": "part"}]),  # partitions, no signature
        Disk("vdb", sig={"TYPE": "xfs", "LABEL": "ahf-data"}),
        Disk("vdb", sig={"TYPE": "ext4", "LABEL": "backup"}),
        Disk("vdb", sig={"TYPE": "ext4"}),
        Disk("vdb", sig={"TYPE": "LVM2_member"}),
        Disk("vdb", blkid_rc=8),  # ambivalent: two signatures
    ],
)
def test_foreign_signatures(disk):
    m = Machine([disk])
    assert _classify(m) == "foreign"
    assert not m.cmds("<probe>") and not m.cmds("mount") and not m.cmds("mkfs.ext4")


@pytest.mark.parametrize("rc", [1, 4, 127])
def test_unreadable_disk_is_a_problem_never_blank(rc):
    with pytest.raises(DiskProblem):
        _classify(Machine([Disk("vdb", blkid_rc=rc)]))


def test_ours(tmp_path):
    c = _tree(tmp_path / "d", "lost+found/", "state/state.db", "config/state-id", "my-own-file")
    (c / ".autohotfix-data").write_text(f"autohotfix-data v2 {SID}\n")
    assert _classify(Machine([Disk("vdb", content=c, sig=ahf_sig())])) == "ours"


def test_marker_with_other_text_is_foreign(tmp_path):
    c = _tree(tmp_path / "d", "lost+found/")
    (c / ".autohotfix-data").write_text("hello\n")
    assert _classify(Machine([Disk("vdb", content=c, sig=ahf_sig())])) == "foreign"


def test_marker_symlink_is_foreign(tmp_path):
    c = _tree(tmp_path / "d", "lost+found/", "x")
    os.symlink("x", c / ".autohotfix-data")
    assert _classify(Machine([Disk("vdb", content=c, sig=ahf_sig())])) == "foreign"


def test_ours_incomplete_only_allowed_names(tmp_path):
    c = _tree(tmp_path / "d", "lost+found/", "state/state.db", "state/state.db-wal",
              "state/state.db-shm", "config/state-id", "keys/", "secrets/", "ssh/known_hosts",
              "appliance/engine.lock", "tls/board-tls.key", "tls/board-tls.crt",
              "tls/.board-tls-new-0123.key", "appliance-root/readdress.json",
              "appliance-root/.readdress.json.new-0123")  # fmt: skip
    (c / "ssh/known_hosts").write_bytes(b"")  # firstboot makes it empty; anything in it is a user's
    assert _classify(Machine([Disk("vdb", content=c, sig=ahf_sig())])) == "ours-incomplete"


def test_ours_incomplete_rollback_journal_allowed(tmp_path):
    c = _tree(tmp_path / "d", "lost+found/", "state/state.db", "state/state.db-journal")
    assert _classify(Machine([Disk("vdb", content=c, sig=ahf_sig())])) == "ours-incomplete"


def test_nonempty_known_hosts_is_foreign(tmp_path):
    c = _tree(tmp_path / "d", "lost+found/", "ssh/known_hosts")  # _tree writes b"x"
    assert _classify(Machine([Disk("vdb", content=c, sig=ahf_sig())])) == "foreign"


def test_probe_mount_failure_line(tmp_path):
    class M(Machine):
        def run(self, argv, *a, **k):
            if argv[0] == "mount":
                self.calls.append(list(argv))
                from autohotfix.target._ssh_common import Result

                return Result(32, b"", b"wrong fs type")
            return super().run(argv, *a, **k)

    m = M([Disk("vdb", content=tmp_path, sig=ahf_sig())])
    with pytest.raises(DiskProblem) as e:
        datadisk.classify(m, "/dev/vdb", None, read_edges=m.edges)
    assert e.value.reason.endswith("if this disk was just being set up, attach a new empty disk")


def test_ours_incomplete_just_lost_and_found(tmp_path):
    c = _tree(tmp_path / "d", "lost+found/")
    assert _classify(Machine([Disk("vdb", content=c, sig=ahf_sig())])) == "ours-incomplete"


@pytest.mark.parametrize(
    "extra",
    ["photos/", "notes.txt", "config/v1.json", "keys/id_ed25519", "secrets/board-password",
     "appliance/job-run.json", "config/sub/", "ssh/known_hosts/", "ssh/other", "tls/x",
     "appliance-root/patch.json", "state/other.db", "state/sub/", "secrets/board-tls.key"],
)  # fmt: skip
def test_label_without_marker_and_anything_else_is_foreign(tmp_path, extra):
    c = _tree(tmp_path / "d", "lost+found/", "state/state.db", "config/state-id", extra)
    assert _classify(Machine([Disk("vdb", content=c, sig=ahf_sig())])) == "foreign"


@pytest.mark.parametrize("name", ["secrets", "state", "tls", "appliance-root", "ssh"])
def test_symlink_in_tree_is_foreign(tmp_path, name):
    c = _tree(tmp_path / "d", "lost+found/")
    os.symlink("/etc", c / name)
    assert _classify(Machine([Disk("vdb", content=c, sig=ahf_sig())])) == "foreign"


def test_symlink_inside_a_subdir_is_foreign(tmp_path):
    c = _tree(tmp_path / "d", "lost+found/", "state/")
    os.symlink("/etc/passwd", c / "state/state.db")
    assert _classify(Machine([Disk("vdb", content=c, sig=ahf_sig())])) == "foreign"


# ------------------------------------------------------------------ the 0.1.0 layout (ruling P1)


def test_old_layout_disk_with_v1_marker_is_a_clear_stop(tmp_path):
    """Ruling P1: no migration. A 0.1.0 disk (v1 marker, board-owned DATA, state.db at the top)
    stops with a clear reason and nothing is touched; it is never adopted or half-converted."""
    c = _tree(tmp_path / "d", "lost+found/", "state.db", "config/state-id", "known_hosts",
              "secrets/board-tls.key", "appliance/patch.json")  # fmt: skip
    (c / ".autohotfix-data").write_text(f"autohotfix-data v1 {SID}\n")
    with pytest.raises(DiskProblem) as e:
        _classify(Machine([Disk("vdb", content=c, sig=ahf_sig())]))
    assert "0.1.0" in e.value.reason and "nothing was changed" in e.value.reason


def test_old_layout_disk_without_a_marker_is_foreign(tmp_path):
    """An interrupted 0.1.0 first boot (state.db and known_hosts at the top) is not resumed."""
    c = _tree(tmp_path / "d", "lost+found/", "state.db", "config/state-id")
    assert _classify(Machine([Disk("vdb", content=c, sig=ahf_sig())])) == "foreign"
    c2 = _tree(tmp_path / "d2", "lost+found/", "known_hosts")
    (c2 / "known_hosts").write_bytes(b"")
    assert _classify(Machine([Disk("vdb", content=c2, sig=ahf_sig())])) == "foreign"


def test_marker_ok_reads_only_the_v2_marker(tmp_path):
    m = tmp_path / ".autohotfix-data"
    assert not datadisk.marker_ok(m)
    m.write_text(f"autohotfix-data v1 {SID}\n")
    assert not datadisk.marker_ok(m)
    m.write_text(f"autohotfix-data v2 {SID}\n")
    assert datadisk.marker_ok(m)
    m.unlink()
    os.mkfifo(m)
    assert not datadisk.marker_ok(m)  # never blocks


def test_mounted_disk_is_looked_at_where_it_is_mounted(tmp_path):
    c = _tree(tmp_path / "d", "lost+found/")
    (c / ".autohotfix-data").write_text(f"autohotfix-data v2 {SID}\n")
    m = Machine([Disk("vdb", content=c, sig=ahf_sig(), mountpoint=str(c))])
    assert _classify(m) == "ours"
    assert not m.cmds("<probe>")


# ------------------------------------------------------------------ format


def test_format_runs_exact_mkfs(tmp_path):
    m = Machine([Disk("vdb", content=_tree(tmp_path / "d"))])
    datadisk.format(m, "/dev/vdb")
    assert m.cmds("mkfs.ext4") == [["mkfs.ext4", "-L", "ahf-data", "-m", "1", "/dev/vdb"]]
    assert "-F" not in m.cmds("mkfs.ext4")[0]


@pytest.mark.parametrize("disk", [Disk("vdb", sig={"PTTYPE": "gpt"}), Disk("vdb", sig=ahf_sig()),
                                  Disk("vdb", blkid_rc=8)])  # fmt: skip
def test_format_refuses_anything_not_blank(disk):
    m = Machine([disk])
    with pytest.raises(DiskProblem):
        datadisk.format(m, "/dev/vdb")
    assert not m.cmds("mkfs.ext4")
