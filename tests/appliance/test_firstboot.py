# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""First boot (decision 0078 r4, r5; rulings R2, R11): format only a blank disk, resume an
interrupted first boot, adopt our disk, stop at anything else with nothing touched."""

from __future__ import annotations

import os
import stat
from datetime import UTC, datetime
from pathlib import Path

import pytest

from autohotfix import cli
from autohotfix.appliance import firstboot, layout
from autohotfix.board import tls
from autohotfix.state import pairing
from autohotfix.state.check import check_state
from autohotfix.state.init import init_state
from tests.appliance._disk_fx import Disk, Machine, ahf_sig

HOST = "autohotfix"


class World:
    def __init__(self, tmp_path, monkeypatch):
        self.L = layout.under(tmp_path / "root")
        self.L.DATA.mkdir(parents=True)
        self.conf = tmp_path / "root/etc/nginx/http.d/autohotfix.conf"
        self.conf.parent.mkdir(parents=True)
        self.chowned: list[tuple[Path, str, str]] = []
        self.inits: list[Path] = []

        def counting_init(state, by, cfg):
            self.inits.append(Path(state))
            return init_state(state, by, cfg)

        monkeypatch.setattr(firstboot, "init_state", counting_init)

    def chown(self, path, user=firstboot.BOARD_USER, group=firstboot.BOARD_USER):
        self.chowned.append((Path(path), user, group))

    def go(self, m: Machine) -> int:
        return firstboot.run(self.L, m, HOST, conf_path=self.conf, chown=self.chown,
                             probe_mount=m.probe, read_edges=m.edges)  # fmt: skip

    def stop(self) -> str:
        return (self.L.CONSOLE_RUN / "stop.txt").read_text()

    def snapshot(self):
        out = {}
        for top, dirs, files in os.walk(self.L.DATA):
            for n in [*dirs, *files]:
                p = Path(top) / n
                st = os.lstat(p)
                body = p.read_bytes() if stat.S_ISREG(st.st_mode) else None
                out[str(p)] = (st.st_mode, st.st_mtime_ns, st.st_size, body)
        out["<conf>"] = self.conf.read_bytes() if self.conf.exists() else None
        return out


@pytest.fixture
def w(tmp_path, monkeypatch):
    return World(tmp_path, monkeypatch)


def _blank(w):
    return Machine([Disk("vdb", content=w.L.DATA)])


def _mode(p):
    return stat.S_IMODE(os.lstat(p).st_mode)


def _assert_untouched(w, m, before):
    assert not m.cmds("mkfs.ext4"), "a non-blank disk was formatted"
    assert not m.cmds("mount"), "a stopped disk was mounted read-write"
    assert w.inits == []
    assert w.snapshot() == before


# ------------------------------------------------------------------ blank


def test_blank_formats_and_sets_up_marker_last(w):
    m = _blank(w)
    assert w.go(m) == 0
    L = w.L
    # call order: classify (blkid) -> mkfs -> mount by label -> TLS (openssl, nginx)
    firsts = [c[0] for c in m.calls]
    assert firsts.index("blkid") < firsts.index("mkfs.ext4") < firsts.index("mount")
    assert firsts.index("mount") < firsts.index("openssl") < firsts.index("nginx")
    assert m.cmds("mkfs.ext4") == [["mkfs.ext4", "-L", "ahf-data", "-m", "1", "/dev/vdb"]]
    assert m.cmds("mount") == [["mount", "-t", "ext4", "-o", "nodev,nosuid,noexec",
                                "LABEL=ahf-data", str(L.DATA)]]  # fmt: skip
    assert w.inits == [L.STATE]
    assert check_state(L.STATE, L.CONFIG) == ""
    sid = pairing.dir_id(L.CONFIG)
    assert L.MARKER.read_text() == f"autohotfix-data v1 {sid}\n"
    # modes per layout (0078 r4, R11)
    assert _mode(L.DATA) == 0o750
    for p in (L.CONFIG, L.KEYS, L.SECRETS):
        assert _mode(p) == 0o700
    assert _mode(L.STATUS_DIR) == 0o750
    assert _mode(L.KNOWN_HOSTS) == 0o600 and _mode(L.ENGINE_LOCK) == 0o600
    assert _mode(L.RUN) == 0o2750
    assert (L.RUN, "autohotfix", "nginx") in w.chowned
    # everything under DATA (but lost+found) given to autohotfix
    owned = {p for p, u, g in w.chowned if (u, g) == ("autohotfix", "autohotfix")}
    for top, dirs, files in os.walk(L.DATA):
        if Path(top) == L.DATA:
            dirs.remove("lost+found")
        for n in [*dirs, *files]:
            if Path(top) / n != L.MARKER:
                assert Path(top) / n in owned, f"{n} not chowned"
    assert L.DATA in owned
    # the marker is chowned under its temp name, before the rename makes it visible
    assert any(p.name.startswith(".autohotfix-data.new-") for p in owned)
    # TLS made, no claim code (R2)
    assert tls.read_cert(L.SECRETS).ips == ("192.0.2.50",)
    assert not any("claim-reset" in c for c in m.calls)
    assert not (L.SECRETS / "board-claim").exists()
    # the marker is the newest file of all
    mt = os.lstat(L.MARKER).st_mtime_ns
    for top, _dirs, files in os.walk(L.DATA):
        for n in files:
            assert os.lstat(Path(top) / n).st_mtime_ns <= mt, n
    assert not (L.CONSOLE_RUN / "stop.txt").exists()


# ------------------------------------------------------------------ ours


def _make_ours(w):
    m = _blank(w)
    assert w.go(m) == 0
    w.inits.clear()
    w.chowned.clear()
    return m


def test_ours_adopted_no_init_no_new_claim(w, tmp_path):
    _make_ours(w)
    before_crt = (w.L.SECRETS / tls.CRT_NAME).read_bytes()
    # the disk moved to a new VM: not mounted yet, a new address
    m = Machine([Disk("vdb", content=w.L.DATA, sig=ahf_sig(), edges=b"\x01")], v4="192.0.2.77")
    assert w.go(m) == 0
    assert not m.cmds("mkfs.ext4")
    assert m.cmds("mount") == [["mount", "-t", "ext4", "-o", "nodev,nosuid,noexec",
                                "LABEL=ahf-data", str(w.L.DATA)]]  # fmt: skip
    assert w.inits == []
    assert not any("claim-reset" in c for c in m.calls)
    assert tls.read_cert(w.L.SECRETS).ips == ("192.0.2.77",)  # readdress ran
    assert (w.L.SECRETS / tls.CRT_NAME).read_bytes() != before_crt
    assert _mode(w.L.RUN) == 0o2750


def test_second_run_is_noop(w):
    _make_ours(w)
    before = w.snapshot()
    m = Machine([Disk("vdb", content=w.L.DATA, sig=ahf_sig(), mountpoint=str(w.L.DATA))])
    assert w.go(m) == 0
    assert w.snapshot() == before
    assert not m.cmds("mkfs.ext4") and not m.cmds("mount") and not m.cmds("openssl")
    assert not m.cmds("nginx")
    assert w.inits == []


def test_ours_readdress_failure_still_adopts(w, capsys):
    _make_ours(w)
    m = Machine([Disk("vdb", content=w.L.DATA, sig=ahf_sig(), mountpoint=str(w.L.DATA))],
                v4="192.0.2.77", nginx_t_rc=1)  # fmt: skip
    assert w.go(m) == 0
    assert "nginx -t failed" in capsys.readouterr().err
    assert not (w.L.CONSOLE_RUN / "stop.txt").exists()


# ------------------------------------------------------------------ interrupted first boot


def _interrupted(w, *, with_tls=True):
    """What a power loss after init (and TLS) but before the marker leaves on the disk."""
    L = w.L
    (L.DATA / "lost+found").mkdir(mode=0o700)
    init_state(L.STATE, "firstboot", L.CONFIG)
    for d in (L.KEYS, L.SECRETS, L.STATUS_DIR):
        d.mkdir(mode=0o700)
    if with_tls:
        tls.init(L.SECRETS, ["autohotfix"], ["192.0.2.50"], 30, False, Machine([]).real,
                 datetime.now(UTC))  # fmt: skip
    (L.DATA / ".autohotfix-data.new-123").write_text("autohotfix-data v1 st_")


def test_resume_after_interrupted_first_boot(w):
    _interrupted(w)
    sid = pairing.dir_id(w.L.CONFIG)
    m = Machine([Disk("vdb", content=w.L.DATA, sig=ahf_sig(), edges=b"\x01")])
    assert w.go(m) == 0
    assert not m.cmds("mkfs.ext4")
    assert w.inits == []  # state.db pairs: no second init
    assert w.L.MARKER.read_text() == f"autohotfix-data v1 {sid}\n"
    assert not list(w.L.DATA.glob(".autohotfix-data.new-*"))
    assert _mode(w.L.SECRETS) == 0o700 and _mode(w.L.ENGINE_LOCK) == 0o600


def test_resume_before_init_runs_init(w):
    (w.L.DATA / "lost+found").mkdir(mode=0o700)
    w.L.CONFIG.mkdir(mode=0o700)
    m = Machine([Disk("vdb", content=w.L.DATA, sig=ahf_sig(), edges=b"\x01")])
    assert w.go(m) == 0
    assert w.inits == [w.L.STATE] and w.L.MARKER.exists()


def test_interrupted_inside_init_stops_and_deletes_nothing(w):
    (w.L.DATA / "lost+found").mkdir(mode=0o700)
    w.L.STATE.write_bytes(b"")  # power lost right after init created the file
    m = Machine([Disk("vdb", content=w.L.DATA, sig=ahf_sig(), edges=b"\x01")])
    assert w.go(m) == 2
    assert w.L.STATE.exists() and w.L.STATE.read_bytes() == b""
    assert not w.L.MARKER.exists() and w.inits == []
    assert "cannot resume" in w.stop()


# ------------------------------------------------------------------ stop, touch nothing


def test_label_without_marker_and_foreign_file_is_foreign(w):
    _interrupted(w)
    (w.L.DATA / "family-photos").mkdir()
    (w.L.DATA / "family-photos/2019.jpg").write_bytes(b"\xff\xd8")
    before = w.snapshot()
    m = Machine([Disk("vdb", content=w.L.DATA, sig=ahf_sig(), edges=b"\x01")])
    assert w.go(m) == 3
    _assert_untouched(w, m, before)
    assert w.stop() == (
        "disk /dev/vdb holds data that is not autohotfix's: nothing was changed. "
        "Attach an empty disk or an autohotfix data disk\n"
    )


def test_partition_table_is_foreign_never_formatted(w):
    before = w.snapshot()
    m = Machine([Disk("vdb", sig={"PTTYPE": "gpt"},
                      children=[{"name": "vdb1", "type": "part"}])])  # fmt: skip
    assert w.go(m) == 3
    _assert_untouched(w, m, before)
    assert "/dev/vdb holds data that is not autohotfix's" in w.stop()


@pytest.mark.parametrize(
    "disk",
    [
        Disk("vdb", sig={"TYPE": "ntfs", "LABEL": "Data"}),
        Disk("vdb", sig={"TYPE": "ext4", "LABEL": "ahf-data2"}),
        Disk("vdb", edges=b"\0\0\x07"),  # no signature, not empty
        Disk("vdb", blkid_rc=8),
    ],
)
def test_other_foreign_disks_never_formatted(w, disk):
    before = w.snapshot()
    m = Machine([disk])
    assert w.go(m) == 3
    _assert_untouched(w, m, before)


@pytest.mark.parametrize("kind", ["ours", "ours-incomplete"])
def test_ours_and_incomplete_never_formatted(w, kind):
    if kind == "ours":
        _make_ours(w)
    else:
        _interrupted(w)
    m = Machine([Disk("vdb", content=w.L.DATA, sig=ahf_sig(), edges=b"\x01")])
    assert w.go(m) == 0
    assert not m.cmds("mkfs.ext4")


def test_unreadable_disk_stops(w):
    before = w.snapshot()
    m = Machine([Disk("vdb", blkid_rc=4)])
    assert w.go(m) == 3
    _assert_untouched(w, m, before)
    assert w.stop() == "cannot read /dev/vdb (blkid failed)\n"


def test_absent_disk_stops_with_reason(w):
    m = Machine([])
    assert w.go(m) == 3
    assert w.stop() == firstboot.NO_DISK + "\n"
    assert "\n" not in firstboot.NO_DISK
    assert _mode(w.L.CONSOLE_RUN) == 0o700 and _mode(w.L.CONSOLE_RUN / "stop.txt") == 0o600
    assert not m.cmds("mkfs.ext4") and not m.cmds("mount")
    assert _mode(w.L.RUN) == 0o2750  # RUN is made on every boot


def test_two_extra_disks_stops(w):
    m = Machine([Disk("vdb"), Disk("vdc")])
    assert w.go(m) == 3
    assert w.stop() == "more than one extra disk: attach only the autohotfix data disk\n"
    assert not m.cmds("blkid") and not m.cmds("mkfs.ext4") and not m.cmds("mount")


def test_disk_mounted_elsewhere_stops(w, tmp_path):
    _make_ours(w)
    m = Machine([Disk("vdb", content=w.L.DATA, sig=ahf_sig(), mountpoint=str(w.L.DATA))])
    m.disks["vdb"].mountpoint = str(tmp_path / "elsewhere")
    (tmp_path / "elsewhere").symlink_to(w.L.DATA)  # same content, other mount point
    assert w.go(m) == 3
    assert "is mounted at" in w.stop()


def test_stop_file_cleared_after_success(w):
    assert w.go(Machine([])) == 3
    assert w.go(_blank(w)) == 0
    assert not (w.L.CONSOLE_RUN / "stop.txt").exists()


def test_setup_failure_no_marker_then_resumes(w):
    m = Machine([Disk("vdb", content=w.L.DATA)], nginx_t_rc=1)
    assert w.go(m) == 2
    assert not w.L.MARKER.exists()
    assert w.stop().startswith("TLS setup failed: nginx -t failed")
    m2 = Machine([Disk("vdb", content=w.L.DATA, sig=ahf_sig(), mountpoint=str(w.L.DATA))])
    assert w.go(m2) == 0
    assert not m2.cmds("mkfs.ext4") and w.inits == [w.L.STATE]
    assert w.L.MARKER.exists()


def test_cli_firstboot_registered(monkeypatch):
    seen = []
    monkeypatch.setattr(firstboot, "main", lambda L, lr, host: seen.append((L, host)) or 7)
    assert cli.main(["appliance", "firstboot"]) == 7
    assert seen and seen[0][0] is layout
