# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""First boot (decision 0078 r4, r5; rulings R2, R11): format only a blank disk, resume an
interrupted first boot, adopt our disk, stop at anything else with nothing touched. The layout
of r4 amended 2026-12-05 (launch review B4 / r9 C1): DATA root's, the board's things in its own
subdirectories, root's TLS pair and status in root's; a link where a directory belongs stops."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import stat
import threading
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

    def chown(self, path, user=firstboot.BOARD_USER, group=firstboot.BOARD_USER, *, fd=None,
              dir_fd=None):  # fmt: skip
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


def _v2(sid):
    return f"autohotfix-data v2 {sid}\n"


def _assert_untouched(w, m, before, *, mounted=False):
    """Nothing on the disk changed. `mounted`: the decision needed the disk mounted (R14 reads
    the state DB through SQLite, WAL included) — still no file written, renamed or removed."""
    assert not m.cmds("mkfs.ext4"), "a non-blank disk was formatted"
    if not mounted:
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
                                "/dev/vdb", str(L.DATA)]]  # fmt: skip
    assert w.inits == [L.STATE]
    assert check_state(L.STATE, L.CONFIG) == ""
    sid = pairing.dir_id(L.CONFIG)
    assert L.MARKER.read_text() == _v2(sid)
    # owners and modes per layout (0078 r4 amended 2026-12-05, R11)
    assert _mode(L.DATA) == 0o750
    assert (L.DATA, "root", "autohotfix") in w.chowned  # root's: the board renames nothing here
    for name, mode in layout.BOARD_DIRS:
        assert _mode(L.DATA / name) == mode, name
        assert (L.DATA / name, "autohotfix", "autohotfix") in w.chowned, name
    for name, mode in layout.ROOT_DIRS:
        assert _mode(L.DATA / name) == mode, name
        assert (L.DATA / name, "root", "autohotfix") in w.chowned, name
    assert _mode(L.KNOWN_HOSTS) == 0o600 and _mode(L.ENGINE_LOCK) == 0o600
    assert _mode(L.RUN) == 0o2750
    assert (L.RUN, "autohotfix", "nginx") in w.chowned
    # the board's directories and everything in them are the board's; nothing else is
    board = {p for p, u, g in w.chowned if u == "autohotfix"}
    for name, _mode_ in layout.BOARD_DIRS:
        for top, dirs, files in os.walk(L.DATA / name):
            for n in [*dirs, *files]:
                assert Path(top) / n in board, f"{n} not chowned"
    for p in board:
        assert p == L.RUN or p.relative_to(L.DATA).parts[0] in dict(layout.BOARD_DIRS), p
    assert {p.name for p in L.DATA.iterdir()} == {
        "lost+found",
        ".autohotfix-data",
        *dict(layout.BOARD_DIRS),
        *dict(layout.ROOT_DIRS),
    }
    # the marker is owned under its temp name, before the rename makes it visible
    assert any(
        p.name.startswith(".autohotfix-data.new-") and (u, g) == ("root", "autohotfix")
        for p, u, g in w.chowned
    )
    assert _mode(L.MARKER) == 0o640
    # the TLS pair is root's, in root's tls/ (never secrets/)
    assert _mode(L.TLS_DIR / tls.KEY_NAME) == 0o600
    assert _mode(L.TLS_DIR / tls.CRT_NAME) == 0o640
    assert list(L.SECRETS.iterdir()) == []
    # TLS made, no claim code (R2)
    assert tls.read_cert(L.TLS_DIR).ips == ("192.0.2.50",)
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
    before_crt = (w.L.TLS_DIR / tls.CRT_NAME).read_bytes()
    # the disk moved to a new VM: not mounted yet, a new address
    m = Machine([Disk("vdb", content=w.L.DATA, sig=ahf_sig(), edges=b"\x01")], v4="192.0.2.77")
    assert w.go(m) == 0
    assert not m.cmds("mkfs.ext4")
    assert m.cmds("mount") == [["mount", "-t", "ext4", "-o", "nodev,nosuid,noexec",
                                "/dev/vdb", str(w.L.DATA)]]  # fmt: skip
    assert w.inits == []
    assert not any("claim-reset" in c for c in m.calls)
    assert tls.read_cert(w.L.TLS_DIR).ips == ("192.0.2.77",)  # readdress ran
    assert (w.L.TLS_DIR / tls.CRT_NAME).read_bytes() != before_crt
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
    # R15: a console-visible one-line warning, cleared by the next success
    warn = (w.L.CONSOLE_RUN / "warn.txt").read_text()
    assert warn.endswith("\n") and warn.count("\n") == 1 and "nginx -t failed" in warn
    assert _mode(w.L.CONSOLE_RUN / "warn.txt") == 0o600
    m2 = Machine([Disk("vdb", content=w.L.DATA, sig=ahf_sig(), mountpoint=str(w.L.DATA))],
                 v4="192.0.2.77")  # fmt: skip
    assert w.go(m2) == 0
    assert not (w.L.CONSOLE_RUN / "warn.txt").exists()


# ------------------------------------------------------------------ interrupted first boot


def _interrupted(w, *, with_tls=True):
    """What a power loss after init (and TLS) but before the marker leaves on the disk."""
    L = w.L
    (L.DATA / "lost+found").mkdir(mode=0o700)
    L.STATE_DIR.mkdir(mode=0o700)
    init_state(L.STATE, "firstboot", L.CONFIG)
    for d in (L.KEYS, L.SECRETS, L.SSH_DIR, L.STATUS_DIR, L.TLS_DIR, L.ROOT_STATUS):
        d.mkdir(mode=0o700)
    if with_tls:
        tls.init(L.TLS_DIR, ["autohotfix"], ["192.0.2.50"], 30, False, Machine([]).real,
                 datetime.now(UTC))  # fmt: skip
    (L.DATA / ".autohotfix-data.new-123").write_text("autohotfix-data v2 st_")


def test_resume_after_interrupted_first_boot(w):
    _interrupted(w)
    sid = pairing.dir_id(w.L.CONFIG)
    m = Machine([Disk("vdb", content=w.L.DATA, sig=ahf_sig(), edges=b"\x01")])
    assert w.go(m) == 0
    assert not m.cmds("mkfs.ext4")
    assert w.inits == []  # state.db pairs: no second init
    assert w.L.MARKER.read_text() == _v2(sid)
    assert not list(w.L.DATA.glob(".autohotfix-data.new-*"))
    assert _mode(w.L.SECRETS) == 0o700 and _mode(w.L.ENGINE_LOCK) == 0o600
    assert _mode(w.L.DATA) == 0o750 and (w.L.DATA, "root", "autohotfix") in w.chowned


def test_resume_before_init_runs_init(w):
    (w.L.DATA / "lost+found").mkdir(mode=0o700)
    w.L.CONFIG.mkdir(mode=0o700)
    m = Machine([Disk("vdb", content=w.L.DATA, sig=ahf_sig(), edges=b"\x01")])
    assert w.go(m) == 0
    assert w.inits == [w.L.STATE] and w.L.MARKER.exists()


def _ahf(w):
    return Machine([Disk("vdb", content=w.L.DATA, sig=ahf_sig(), edges=b"\x01")])


def _empty_ledger_db(p, *, table=True):
    con = sqlite3.connect(p)
    if table:
        con.execute("CREATE TABLE ledger (id INTEGER PRIMARY KEY, kind TEXT, payload TEXT)")
    else:
        con.execute("CREATE TABLE other (x)")
    con.commit()
    con.close()


def _leftover(w, shape):
    """What a power cut inside init leaves (R14)."""
    L = w.L
    (L.DATA / "lost+found").mkdir(mode=0o700)
    L.STATE_DIR.mkdir(mode=0o700)
    if shape == "zero":
        L.STATE.write_bytes(b"")
    elif shape == "zero+journal":
        L.STATE.write_bytes(b"")
        (L.STATE_DIR / "state.db-journal").write_bytes(b"")
    elif shape == "zero+id":
        L.STATE.write_bytes(b"")
        L.CONFIG.mkdir(mode=0o700)
        pairing.write_dir_id(L.CONFIG, pairing.new_id())
    elif shape == "no-row+wal+id":
        _empty_ledger_db(L.STATE)
        (L.STATE_DIR / "state.db-wal").write_bytes(b"")
        (L.STATE_DIR / "state.db-shm").write_bytes(b"")
        L.CONFIG.mkdir(mode=0o700)
        pairing.write_dir_id(L.CONFIG, pairing.new_id())
    elif shape == "no-ledger":
        _empty_ledger_db(L.STATE, table=False)
    else:
        raise AssertionError(shape)


@pytest.mark.parametrize("shape", ["zero", "zero+journal", "zero+id", "no-row+wal+id", "no-ledger"])
def test_power_cut_inside_init_resumes(w, shape):
    _leftover(w, shape)
    m = _ahf(w)
    assert w.go(m) == 0
    assert not m.cmds("mkfs.ext4")
    assert w.inits == [w.L.STATE]
    assert check_state(w.L.STATE, w.L.CONFIG) == ""
    assert not (w.L.STATE_DIR / "state.db-journal").exists()
    assert w.L.MARKER.read_text() == _v2(pairing.dir_id(w.L.CONFIG))


def _dq_row_unpaired(w):  # a state_init row, but config/state-id names another DB
    L = w.L
    (L.DATA / "lost+found").mkdir(mode=0o700)
    L.STATE_DIR.mkdir(mode=0o700)
    init_state(L.STATE, "firstboot", L.CONFIG)
    os.unlink(L.CONFIG / "state-id")
    pairing.write_dir_id(L.CONFIG, pairing.new_id())


def _dq_other_rows(w):  # ledger rows of another kind: someone used this DB
    L = w.L
    (L.DATA / "lost+found").mkdir(mode=0o700)
    L.STATE_DIR.mkdir(mode=0o700)
    _empty_ledger_db(L.STATE)
    con = sqlite3.connect(L.STATE)
    con.execute("INSERT INTO ledger (kind, payload) VALUES ('config_bootstrap', '{}')")
    con.commit()
    con.close()


def _dq_garbage(w):  # not a database at all
    (w.L.DATA / "lost+found").mkdir(mode=0o700)
    w.L.STATE_DIR.mkdir(mode=0o700)
    w.L.STATE.write_bytes(b"my thesis, chapter 1\n")


def _dq_id_without_db(w):  # config/state-id, no state.db: not what init leaves
    (w.L.DATA / "lost+found").mkdir(mode=0o700)
    w.L.CONFIG.mkdir(mode=0o700)
    pairing.write_dir_id(w.L.CONFIG, pairing.new_id())


def _dq_wal_without_db(w):
    (w.L.DATA / "lost+found").mkdir(mode=0o700)
    w.L.STATE_DIR.mkdir(mode=0o700)
    (w.L.STATE_DIR / "state.db-wal").write_bytes(b"x")


@pytest.mark.parametrize(
    "make", [_dq_row_unpaired, _dq_other_rows, _dq_garbage, _dq_id_without_db, _dq_wal_without_db]
)
def test_unprovable_leftovers_stop_untouched(w, make):
    make(w)
    before = w.snapshot()
    m = _ahf(w)
    assert w.go(m) == 3
    _assert_untouched(w, m, before, mounted=True)
    line = w.stop()
    assert line.count("\n") == 1 and line.rstrip("\n").endswith("attach a new empty disk")


def _dq_extra_config(w):
    _leftover(w, "zero+id")
    (w.L.CONFIG / "v1.json").write_text("{}")


def _dq_user_key(w):
    _leftover(w, "zero")
    w.L.KEYS.mkdir(mode=0o700)
    (w.L.KEYS / "id_ed25519").write_text("a user key\n")


def _dq_known_hosts(w):
    _leftover(w, "zero")
    w.L.SSH_DIR.mkdir(mode=0o700)
    w.L.KNOWN_HOSTS.write_text("host1 ssh-ed25519 AAAA\n")


def _dq_user_secret(w):
    _leftover(w, "zero")
    w.L.SECRETS.mkdir(mode=0o700)
    (w.L.SECRETS / "smtp-password").write_text("x")


def _wal_crash_copy(w, tmp_path, mutate):
    """A real init DB (WAL mode) changed by `mutate` with checkpoints off, copied to the disk
    WHILE the connection is open: state.db + a non-empty -wal and NO -shm, as a power cut leaves
    it. config/state-id names that DB."""
    src = tmp_path / "src"
    src.mkdir()
    init_state(src / "state.db", "firstboot", src / "cfg")
    con = sqlite3.connect(src / "state.db")
    try:
        con.execute("PRAGMA wal_autocheckpoint = 0")
        mutate(con)
        con.commit()
        (w.L.DATA / "lost+found").mkdir(mode=0o700)
        w.L.STATE_DIR.mkdir(mode=0o700)
        shutil.copyfile(src / "state.db", w.L.STATE)
        shutil.copyfile(src / "state.db-wal", w.L.STATE_DIR / "state.db-wal")
    finally:
        con.close()
    assert (w.L.STATE_DIR / "state.db-wal").stat().st_size > 0
    assert not (w.L.STATE_DIR / "state.db-shm").exists()
    w.L.CONFIG.mkdir(mode=0o700)
    pairing.write_dir_id(w.L.CONFIG, pairing.dir_id(src / "cfg"))


def _copies_left(w):
    run_parent = w.L.RUN.parent
    return [p for p in run_parent.iterdir() if p.name.startswith("autohotfix-dbcopy-")]


def test_wal_db_with_other_rows_stops_untouched_no_shm(w, tmp_path):
    def other_row(con):
        con.execute(
            "INSERT INTO ledger (at, kind, host_id, payload) VALUES ('x', 'config_bootstrap', NULL, '{}')"
        )

    _wal_crash_copy(w, tmp_path, other_row)
    before = w.snapshot()
    m = _ahf(w)
    assert w.go(m) == 3
    _assert_untouched(w, m, before, mounted=True)
    assert not (w.L.STATE_DIR / "state.db-shm").exists()
    assert "holds data" in w.stop() and w.stop().rstrip("\n").endswith("attach a new empty disk")
    assert _copies_left(w) == []


def test_wal_db_with_only_init_rows_paired_resumes(w, tmp_path):
    _wal_crash_copy(w, tmp_path, lambda con: con.execute("PRAGMA user_version = 7"))
    sid = pairing.dir_id(w.L.CONFIG)
    m = _ahf(w)
    assert w.go(m) == 0
    assert w.inits == []  # paired: no second init
    assert w.L.MARKER.read_text() == _v2(sid)
    assert _copies_left(w) == []


def test_leftover_removal_unlinks_state_id_first(w, monkeypatch):
    _leftover(w, "no-row+wal+id")
    events = []
    real_unlink, real_fsync = firstboot._unlink_at, firstboot._fsync_fd
    monkeypatch.setattr(
        firstboot,
        "_unlink_at",
        lambda fd, p: (events.append(("unlink", str(p))), real_unlink(fd, p))[1],
    )
    monkeypatch.setattr(
        firstboot,
        "_fsync_fd",
        lambda fd, d: (events.append(("fsync", str(d))), real_fsync(fd, d))[1],
    )
    assert w.go(_ahf(w)) == 0
    events = [(k, Path(n).name) for k, n in events if n.startswith(str(w.L.DATA))]
    i_id = events.index(("unlink", "state-id"))
    i_cfg = events.index(("fsync", "config"))
    i_db = events.index(("unlink", "state.db"))
    i_wal = events.index(("unlink", "state.db-wal"))
    assert i_id < i_cfg < i_db and i_cfg < i_wal


@pytest.mark.parametrize("make", [_dq_extra_config, _dq_user_key, _dq_known_hosts, _dq_user_secret])
def test_leftovers_beside_user_files_stop_untouched(w, make):
    make(w)
    before = w.snapshot()
    m = _ahf(w)
    assert w.go(m) == 3
    _assert_untouched(w, m, before)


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
        Disk("vdb", sig={"TYPE": "LVM2_member"}),
        Disk("vdb", sig={"TYPE": "crypto_LUKS"}),
        Disk("vdb", sig={"TYPE": "zfs_member", "LABEL": "tank"}),
        Disk("vdb", children=[{"name": "vdb1", "type": "part"}]),  # partitions, no PTTYPE seen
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


def test_blkid_timeout_stops(w):
    before = w.snapshot()
    m = Machine([Disk("vdb", blkid_timeout=True)])
    assert w.go(m) == 3
    _assert_untouched(w, m, before)
    assert w.stop() == "cannot read /dev/vdb (blkid failed)\n"


@pytest.mark.parametrize("how", ["rc", "timeout"])
def test_lsblk_failure_stops(w, how):
    before = w.snapshot()
    m = Machine([Disk("vdb")], lsblk_fail=how)
    assert w.go(m) == 3
    _assert_untouched(w, m, before)
    assert "lsblk" in w.stop()


def test_edge_read_error_stops(w):
    before = w.snapshot()
    m = Machine([Disk("vdb")])

    def bad(dev):
        raise OSError(5, "Input/output error")

    rc = firstboot.run(w.L, m, HOST, conf_path=w.conf, chown=w.chown, probe_mount=m.probe,
                       read_edges=bad)  # fmt: skip
    assert rc == 3
    _assert_untouched(w, m, before)
    assert w.stop() == "cannot read /dev/vdb: Input/output error\n"


def test_unexpected_oserror_in_disk_step_stops_with_reason(w):
    m = Machine([Disk("vdb", content=w.L.DATA, sig=ahf_sig())])

    def probe(dev, look):
        raise PermissionError(13, "Permission denied")

    rc = firstboot.run(w.L, m, HOST, conf_path=w.conf, chown=w.chown, probe_mount=probe,
                       read_edges=m.edges)  # fmt: skip
    assert rc == 3
    assert "Permission denied" in w.stop()
    assert not m.cmds("mkfs.ext4") and not m.cmds("mount")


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


def test_firstboot_calls_readdress_without_the_marker_guard(w, monkeypatch):
    """The marker is written LAST, so firstboot's own readdress must skip the guard (R22)."""
    seen = []
    real = firstboot.readdress.run

    def spy(*a, **kw):
        seen.append((kw.get("require_marker"), kw.get("start_nginx")))
        return real(*a, **kw)

    monkeypatch.setattr(firstboot.readdress, "run", spy)
    assert w.go(_blank(w)) == 0
    assert seen == [(False, False)]  # R22 and R21b


# ------------------------------------------- r9 C1 / B4: the board cannot redirect root


@pytest.mark.skipif(os.geteuid() != 0, reason="real chown needs root")
def test_real_owners_and_modes_of_every_data_entry(w, monkeypatch):
    """With the real chown (numeric ids: root 0, autohotfix 901, nginx 902): who owns what on a
    freshly set up disk. DATA is root's and not group-writable, so the board user (group
    autohotfix) can create, rename or remove nothing at its top level (B4 / r9 C1)."""
    ids = {"root": 0, "autohotfix": 901, "nginx": 902}
    monkeypatch.setattr(firstboot.rootio, "uid_of", ids.__getitem__)
    monkeypatch.setattr(firstboot.rootio, "gid_of", ids.__getitem__)
    m = _blank(w)
    rc = firstboot.run(w.L, m, HOST, conf_path=w.conf, probe_mount=m.probe, read_edges=m.edges)
    assert rc == 0
    L = w.L

    def own(p):
        st = os.lstat(p)
        return st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)

    assert own(L.DATA) == (0, 901, 0o750)
    assert own(L.DATA)[2] & 0o022 == 0  # nobody but root writes DATA's top level
    assert own(L.MARKER) == (0, 901, 0o640)
    for name, mode in layout.BOARD_DIRS:
        assert own(L.DATA / name) == (901, 901, mode), name
    for name, mode in layout.ROOT_DIRS:
        assert own(L.DATA / name) == (0, 901, mode), name
    assert own(L.KNOWN_HOSTS) == (901, 901, 0o600)
    assert own(L.ENGINE_LOCK) == (901, 901, 0o600)
    assert own(L.STATE)[:2] == (901, 901)
    assert own(L.CONFIG / "state-id")[:2] == (901, 901)
    assert own(L.TLS_DIR / tls.KEY_NAME) == (0, 0, 0o600)
    assert own(L.TLS_DIR / tls.CRT_NAME) == (0, 901, 0o640)
    for p in L.ROOT_STATUS.iterdir():
        assert own(p)[0] == 0, p
    assert own(L.RUN) == (901, 902, 0o2750)
    # nothing at DATA's top level belongs to the board but its own subdirectories
    for p in L.DATA.iterdir():
        if own(p)[0] == 901:
            assert p.name in dict(layout.BOARD_DIRS), p


def _adopted(w):
    _make_ours(w)
    return Machine([Disk("vdb", content=w.L.DATA, sig=ahf_sig(), mountpoint=str(w.L.DATA))])


@pytest.mark.parametrize("name", ["secrets", "appliance", "state", "tls", "appliance-root", "ssh"])
def test_adopt_refuses_a_symlinked_directory_and_writes_nothing_through_it(w, tmp_path, name):
    """Defense in depth (invariant 7): even though the board cannot rename DATA entries any more,
    a link where a directory belongs (an adopted disk may hold anything) stops first boot with a
    did-not-run line, and nothing is written outside DATA (r9 C1 PoC: /etc/udhcpc/post-renew)."""
    m = _adopted(w)
    sink = tmp_path / "etc/udhcpc/post-renew"
    sink.mkdir(parents=True)
    d = w.L.DATA / name
    shutil.move(d, tmp_path / f"keep-{name}")
    os.symlink(sink, d)
    w.chowned.clear()
    assert w.go(m) == 2
    assert w.stop().startswith(f"did not run: {d} is not a directory")
    assert list(sink.iterdir()) == []
    assert w.chowned == [(w.L.RUN, "autohotfix", "nginx")]  # nothing on the disk was touched
    assert not m.cmds("openssl") and not m.cmds("nginx")


def test_adopt_refuses_a_file_where_a_directory_belongs(w, tmp_path):
    m = _adopted(w)
    shutil.rmtree(w.L.STATUS_DIR)
    w.L.STATUS_DIR.write_text("x")
    assert w.go(m) == 2
    assert "did not run" in w.stop() and w.L.STATUS_DIR.read_text() == "x"


@pytest.mark.parametrize("which", ["KNOWN_HOSTS", "ENGINE_LOCK"])
def test_board_file_that_is_a_fifo_or_link_never_hangs_or_is_followed(w, tmp_path, which):
    """firstboot creates known_hosts / the engine lock through the directory's descriptor:
    O_NOFOLLOW|O_NONBLOCK, never truncating; a FIFO or a link there stops, never hangs."""
    m = _adopted(w)
    p = getattr(w.L, which)
    p.unlink()
    os.mkfifo(p)
    assert w.go(m) == 0  # adopt makes them only when missing: an existing name is left alone
    assert stat.S_ISFIFO(os.lstat(p).st_mode)
    # first boot's own _tree refuses it at once (O_NONBLOCK: a FIFO with no reader is ENXIO)
    box: list = []
    t = threading.Thread(target=lambda: box.append(_raises(firstboot._tree, w.L, w.chown)))
    t.start()
    t.join(2.0)
    assert not t.is_alive() and box and "did not run" in box[0]
    os.unlink(p)
    os.symlink(tmp_path / "victim", p)
    assert "did not run" in _raises(firstboot._tree, w.L, w.chown)
    assert not (tmp_path / "victim").exists()


def _raises(fn, *a) -> str:
    try:
        fn(*a)
    except firstboot.SetupProblem as e:
        return e.reason
    return "no problem raised"


def test_own_tree_refuses_a_link_inside_a_board_directory(w, tmp_path):
    _interrupted(w)
    os.symlink(tmp_path / "root-only", w.L.CONFIG / "evil")
    w.L.DATA.joinpath(".autohotfix-data.new-123").unlink()
    with pytest.raises(firstboot.SetupProblem, match="is a link"):
        firstboot._own_tree(w.L, w.chown)
    assert not any(p.name == "evil" for p, _u, _g in w.chowned)


# ------------------------------------------- ruling P1: a 0.1.0 disk fails closed


def _old_layout(w, *, marker: bool):
    L = w.L
    (L.DATA / "lost+found").mkdir(mode=0o700)
    init_state(L.DATA / "state.db", "firstboot", L.CONFIG)  # 0.1.0: state.db at the top
    for d in (L.KEYS, L.SECRETS, L.STATUS_DIR):
        d.mkdir(mode=0o700)
    (L.DATA / "known_hosts").write_bytes(b"")
    (L.STATUS_DIR / "engine.lock").write_bytes(b"")
    if marker:
        L.MARKER.write_text(f"autohotfix-data v1 {pairing.dir_id(L.CONFIG)}\n")


def test_old_layout_disk_with_marker_stops_untouched(w):
    _old_layout(w, marker=True)
    before = w.snapshot()
    m = Machine([Disk("vdb", content=w.L.DATA, sig=ahf_sig(), edges=b"\x01")])
    assert w.go(m) == 3
    _assert_untouched(w, m, before)
    assert "0.1.0" in w.stop() and "nothing was changed" in w.stop()
    assert not m.cmds("openssl")


def test_old_layout_interrupted_disk_is_foreign_untouched(w):
    _old_layout(w, marker=False)
    before = w.snapshot()
    m = Machine([Disk("vdb", content=w.L.DATA, sig=ahf_sig(), edges=b"\x01")])
    assert w.go(m) == 3
    _assert_untouched(w, m, before)
    assert "not autohotfix's" in w.stop()


# ------------------------------------------- r9 M1: root's read of a candidate disk's DB


def test_read_db_quotes_table_names_and_hardens_sqlite(w, monkeypatch):
    """A table name with `"` is quoted (doubled), not a syntax error; the private copy is opened
    `mode=ro&immutable=1` (no WAL) with trusted_schema=OFF and cell_size_check=ON."""
    L = w.L
    L.STATE_DIR.mkdir(parents=True)
    con = sqlite3.connect(L.STATE)
    con.execute('CREATE TABLE "a""b" (x)')
    con.execute('INSERT INTO "a""b" VALUES (1)')
    con.commit()
    con.close()
    seen: list[str] = []
    real = sqlite3.connect

    class Rec(sqlite3.Connection):
        def execute(self, sql, *a):
            seen.append(sql)
            return super().execute(sql, *a)

    def connect(u, uri=False):
        seen.append(u)
        return real(u, uri=True, factory=Rec)

    monkeypatch.setattr(firstboot.sqlite3, "connect", connect)
    got = firstboot._read_db(L.STATE, L.RUN.parent)
    assert got == ([], True)  # the row in `a"b` is data, read through the quoted name
    assert seen[0].startswith("file:") and seen[0].endswith("?mode=ro&immutable=1")
    assert "PRAGMA trusted_schema = OFF" in seen and "PRAGMA cell_size_check = ON" in seen
    assert 'SELECT 1 FROM "a""b" LIMIT 1' in seen


def test_read_db_with_a_wal_reads_the_wal(w, tmp_path, monkeypatch):
    """immutable=1 ignores a write-ahead log; with a -wal the copy is opened mode=ro so rows in
    the log are seen (never a DB with data taken for init's leftovers and removed)."""

    def other_row(con):
        con.execute(
            "INSERT INTO ledger (at, kind, host_id, payload) VALUES ('x', 'config_bootstrap', NULL, '{}')"
        )

    _wal_crash_copy(w, tmp_path, other_row)
    seen: list[str] = []
    real = sqlite3.connect
    monkeypatch.setattr(
        firstboot.sqlite3, "connect", lambda u, uri=False: (seen.append(u), real(u, uri=True))[1]
    )
    got = firstboot._read_db(w.L.STATE, w.L.RUN.parent)
    assert got is not None and got[1] is True
    assert seen[-1].endswith("?mode=ro")


# ------------------------------------------- p26 review M3: owner check on every subdirectory


@pytest.mark.parametrize("name", ["tls", "appliance-root"])
def test_adopt_refuses_a_root_directory_not_owned_by_root(w, monkeypatch, name):
    """root's tls/ and appliance-root/ may be owned only by root; the board's may be the board's
    or root's. Anyone else: did not run, nothing changed in it."""
    m = _adopted(w)
    d = w.L.DATA / name
    (d / "x").write_text("keep")
    calls: list = []
    real_open = firstboot.rootio.open_dir

    def spy(path, **kw):
        calls.append((str(path), kw.get("owners")))
        if str(path) == name:
            kw["owners"] = (os.geteuid() + 4242,)  # as if root were not its owner
        return real_open(path, **kw)

    monkeypatch.setattr(firstboot.rootio, "open_dir", spy)
    w.chowned.clear()
    assert w.go(m) == 2
    assert "did not run" in w.stop() and "owned by" in w.stop()
    assert (d / "x").read_text() == "keep"
    assert (name, (os.geteuid(),)) in calls  # root's: root only


def test_subdir_owner_sets(w):
    assert firstboot._owners(firstboot.ROOT_USER) == (os.geteuid(),)
    assert firstboot._owners() == (os.geteuid(), os.geteuid())  # conftest: the board is us


# ------------------------------------------- p27 G5: bounded ledger read, defensive SQLite


def _ledger_db(L, rows):
    L.STATE_DIR.mkdir(parents=True)
    con = sqlite3.connect(L.STATE)
    con.execute("CREATE TABLE ledger (id INTEGER PRIMARY KEY, at TEXT, kind TEXT, host_id TEXT, "
                "payload TEXT)")  # fmt: skip
    con.executemany("INSERT INTO ledger (at, kind, host_id, payload) VALUES ('x', ?, NULL, ?)",
                    rows)  # fmt: skip
    con.commit()
    con.close()


def _traced(monkeypatch):
    seen: list[str] = []
    cons: list = []
    real = firstboot._query_db

    def q(path, wal):
        con = real(path, wal)
        con.set_trace_callback(seen.append)
        cons.append(con)
        return con

    monkeypatch.setattr(firstboot, "_query_db", q)
    return seen, cons


def test_read_db_reads_the_ledger_bounded(w, monkeypatch):
    """B6 leftover (p27 G5 F): the copy's ledger is never read whole: one probe for any row that
    is not `state_init` and at most 2 `state_init` payloads (more than one is never init's)."""
    init = json.dumps({"state_id": "st_" + "a" * 32})
    _ledger_db(w.L, [(firstboot.KIND_INIT, init)] * 3 + [("config_bootstrap", "{}")] * 50)
    seen, _ = _traced(monkeypatch)
    ids, rows = firstboot._read_db(w.L.STATE, w.L.RUN.parent)
    assert rows is True and ids == ["st_" + "a" * 32] * 2
    ledger_sql = [s for s in seen if "ledger" in s and s.lstrip().upper().startswith("SELECT")
                  and "sqlite_master" not in s]  # fmt: skip
    assert ledger_sql and all(" LIMIT " in s.upper() for s in ledger_sql), ledger_sql


def test_read_db_counts_a_null_kind_as_data(w):
    """A row whose kind is NULL is not init's: it is data (as the old Python `!=` read it)."""
    _ledger_db(w.L, [(firstboot.KIND_INIT, json.dumps({"state_id": "s"})), (None, "{}")])
    assert firstboot._read_db(w.L.STATE, w.L.RUN.parent) == (["s"], True)


def test_query_db_is_defensive(w):
    """p27 G5 E: the private copy is opened with SQLITE_DBCONFIG_DEFENSIVE where this Python has
    `setconfig` (3.12+; the image's is 3.14)."""
    if not hasattr(sqlite3, "SQLITE_DBCONFIG_DEFENSIVE"):
        pytest.skip("this Python has no SQLITE_DBCONFIG_DEFENSIVE")
    _ledger_db(w.L, [(firstboot.KIND_INIT, json.dumps({"state_id": "s"}))])
    con = firstboot._query_db(w.L.STATE, False)
    try:
        assert con.getconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE) is True
    finally:
        con.close()
