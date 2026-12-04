# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""First boot of the appliance image: `autohotfix appliance firstboot` (decision 0078 r4, r5).

Runs as root on every boot (openrc oneshot, before nginx and the board):

- every boot: the front socket dir RUN (tmpfs) is made `autohotfix:nginx` 2750;
- the data disk is found and classified (datadisk). Absent, foreign, more than one, or anything
  that cannot be read: CONSOLE_RUN/stop.txt gets the one-line reason, exit 3, nothing is touched;
- blank: formatted, mounted at DATA, then set up as below;
- ours-incomplete (an earlier first boot lost power before the marker) or freshly formatted:
  the tree (modes per layout, owner autohotfix), `init` unless a paired state.db is already there,
  the TLS pair and nginx config through `readdress.run`, then the marker LAST (file and dir
  fsynced). A setup step that fails: stop.txt + exit 2, no marker, the next boot resumes;
- ours: only `readdress.run` (the address may differ on a new VM) and the RUN dir.

No claim code is made here (ruling R2): the console makes it. Running it twice changes nothing.
"""

from __future__ import annotations

import grp
import json
import os
import pwd
import shutil
import sqlite3
import stat
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from urllib.parse import quote

from autohotfix.appliance import datadisk, readdress
from autohotfix.appliance.datadisk import DiskProblem
from autohotfix.localrun import LocalRunner
from autohotfix.state import pairing
from autohotfix.state.check import check_state
from autohotfix.state.init import KIND as KIND_INIT
from autohotfix.state.init import InitRefused, init_state

__all__ = ["BOARD_USER", "NGINX_GROUP", "STOP_NAME", "WARN_NAME", "SetupProblem", "main", "run"]

BOARD_USER = readdress.BOARD_USER
NGINX_GROUP = "nginx"
STOP_NAME = "stop.txt"
WARN_NAME = "warn.txt"
MOUNT_OPTS = "nodev,nosuid,noexec"
NO_DISK = "no data disk: attach a second, empty disk for autohotfix data and restart"
_TIMEOUT_S = 60.0


class SetupProblem(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _chown(path: Path, user: str = BOARD_USER, group: str = BOARD_USER) -> None:
    os.chown(path, pwd.getpwnam(user).pw_uid, grp.getgrnam(group).gr_gid, follow_symlinks=False)


def foreign_reason(dev: str) -> str:
    return (
        f"disk {dev} holds data that is not autohotfix's: nothing was changed. "
        "Attach an empty disk or an autohotfix data disk"
    )


# ---------------------------------------------------------------- small file helpers


def _fsync_dir(d: Path) -> None:
    fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_atomic(path: Path, text: str, mode: int) -> None:
    tmp = path.with_name(f".{path.name}.new-{os.getpid()}")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
        try:
            os.fchmod(fd, mode)
            os.write(fd, text.encode())
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)
    _fsync_dir(path.parent)


def _dir(p: Path, mode: int) -> None:
    """`p` is a real directory (made if missing) with `mode`."""
    try:
        os.mkdir(p, mode)
    except FileExistsError:
        pass
    st = os.lstat(p)
    if not stat.S_ISDIR(st.st_mode):
        raise SetupProblem(f"{p} is not a directory")
    os.chmod(p, mode)


def _file(p: Path, mode: int) -> None:
    """`p` is a regular file (made empty if missing, never truncated) with `mode`."""
    try:
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    except OSError as e:
        raise SetupProblem(f"cannot create {p}: {e.strerror}") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise SetupProblem(f"{p} is not a regular file")
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


# ---------------------------------------------------------------- console files


def _stop_path(L) -> Path:
    return Path(L.CONSOLE_RUN) / STOP_NAME


def _stop(L, reason: str, rc: int) -> int:
    """One line for the console (CONSOLE_RUN/stop.txt, root 0600) and stderr."""
    line = " ".join(str(reason).split())
    sys.stderr.write(f"firstboot: {line}\n")
    try:
        d = Path(L.CONSOLE_RUN)
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o700)
        _write_atomic(_stop_path(L), line + "\n", 0o600)
    except OSError as e:
        sys.stderr.write(f"firstboot: cannot write {STOP_NAME}: {e.strerror}\n")
    return rc


def _warn(L, reason: str) -> None:
    """A one-line warning that does not stop anything (R15): CONSOLE_RUN/warn.txt, root 0600."""
    line = " ".join(str(reason).split())
    sys.stderr.write(f"firstboot: {line}\n")
    try:
        d = Path(L.CONSOLE_RUN)
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o700)
        _write_atomic(d / WARN_NAME, line + "\n", 0o600)
    except OSError as e:
        sys.stderr.write(f"firstboot: cannot write {WARN_NAME}: {e.strerror}\n")


# ---------------------------------------------------------------- steps


def run_dir(L, chown) -> None:
    """RUN (tmpfs, every boot): `autohotfix:nginx` 2750 (chmod after chown: chown drops setgid)."""
    p = Path(L.RUN)
    p.parent.mkdir(parents=True, exist_ok=True)
    _dir(p, 0o750)
    chown(p, BOARD_USER, NGINX_GROUP)
    os.chmod(p, 0o2750)


def _mount_data(lr: LocalRunner, dev: str, L) -> None:
    """`dev` itself (never a label another disk could carry) mounted at DATA, verified."""
    data = Path(L.DATA)
    mp = datadisk.mountpoint(lr, dev)
    if mp == str(data):
        return
    if mp is not None:
        raise DiskProblem(f"disk {dev} is mounted at {mp}, not at {data}")
    data.mkdir(parents=True, exist_ok=True)
    if os.path.ismount(data):
        raise DiskProblem(f"something else is mounted at {data}")
    argv = ["mount", "-t", "ext4", "-o", MOUNT_OPTS, dev, str(data)]
    r = lr.run(argv, timeout=_TIMEOUT_S)
    if r.rc != 0 or r.timed_out:
        raise DiskProblem(f"cannot mount the data disk at {data}")
    if datadisk.mountpoint(lr, dev) != str(data):
        raise DiskProblem(f"the data disk did not end up mounted at {data}")


def _tree(L, chown) -> None:
    """The data tree, modes per layout (0078 r4, R11), every entry owned autohotfix."""
    for p, mode in ((L.DATA, 0o750), (L.CONFIG, 0o700), (L.KEYS, 0o700), (L.SECRETS, 0o700),
                    (L.STATUS_DIR, 0o750)):  # fmt: skip
        _dir(Path(p), mode)
        chown(Path(p))
    for p in (L.KNOWN_HOSTS, L.ENGINE_LOCK):
        _file(Path(p), 0o600)
        chown(Path(p))


_SIDES = ("-wal", "-shm", "-journal")


def _unprovable(dev: str, what: str) -> DiskProblem:
    return DiskProblem(
        f"disk {dev}: an earlier first boot stopped part-way and left {what}; nothing was "
        "changed. To start over, attach a new empty disk"
    )


COPY_PREFIX = "autohotfix-dbcopy-"
COPY_MAX_BYTES = 64 << 20  # init's own DB is a few hundred KiB: anything bigger is not init's


def _read_db(state: Path, tmp_parent: Path) -> tuple[list[str], bool] | None:
    """(state_init ids, any row other than Store's schema_migrations and the state_init row) of
    `state`; None when it is not a readable SQLite DB (or too big to be init's). The DB on the
    disk is NEVER opened by SQLite (a read-only open of a WAL DB still writes `-shm`): state.db
    and its -wal / -journal (never -shm) are copied into a private 0700 dir under `tmp_parent`
    (tmpfs /run), the copy is read, and the dir is removed."""
    names = [state.name + s for s in ("", "-wal", "-journal")]
    srcs = [state.with_name(n) for n in names]
    present = [p for p in srcs if os.path.lexists(p)]
    for p in present:
        if not stat.S_ISREG(os.lstat(p).st_mode):
            return None
    if sum(os.lstat(p).st_size for p in present) > COPY_MAX_BYTES:
        return None
    tmp_parent.mkdir(parents=True, exist_ok=True)
    d = Path(tempfile.mkdtemp(prefix=COPY_PREFIX, dir=tmp_parent))  # 0700
    try:
        for p in present:
            fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            with os.fdopen(fd, "rb") as src, open(d / p.name, "wb") as dst:
                shutil.copyfileobj(src, dst)
        try:
            con = sqlite3.connect(f"file:{quote(str(d / state.name))}", uri=True)
            try:
                tables = [
                    r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")
                ]
                rows = any(
                    con.execute(f'SELECT 1 FROM "{t}" LIMIT 1').fetchone() is not None
                    for t in tables
                    if t not in ("schema_migrations", "ledger") and not t.startswith("sqlite_")
                )
                ids: list[str] = []
                if "ledger" in tables:
                    for kind, payload in con.execute("SELECT kind, payload FROM ledger"):
                        if kind != KIND_INIT:
                            rows = True
                        else:
                            try:
                                ids.append(str(json.loads(payload).get("state_id")))
                            except (ValueError, TypeError, AttributeError):
                                ids.append("")
            finally:
                con.close()
        except sqlite3.Error:
            return None
        return ids, rows
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _leftovers(L, dev: str) -> None:
    """R14: before anything is written to an ours-incomplete disk, decide what init left. A
    paired state.db is kept (resume); init's own leftovers are removed so init runs again,
    ONLY when provably init's (0 bytes, or no ledger row and no data); anything else stops."""
    data, state, cfg = Path(L.DATA), Path(L.STATE), Path(L.CONFIG)
    sides = [state.with_name(state.name + s) for s in _SIDES]
    id_file = cfg / pairing.ID_FILE
    try:
        sid = pairing.dir_id(cfg) if os.path.lexists(cfg) else None
    except pairing.PairingError:
        raise _unprovable(dev, "a config/state-id it cannot read") from None
    if not os.path.lexists(state):
        if sid is not None or any(os.path.lexists(p) for p in sides):
            raise _unprovable(dev, "state DB files without the state DB")
        return
    st = os.lstat(state)
    if not stat.S_ISREG(st.st_mode):
        raise _unprovable(dev, "a state.db that is not a file")
    if st.st_size:
        got = _read_db(state, Path(L.RUN).parent)
        if got is None:
            raise _unprovable(dev, "a state.db that is not a readable database")
        ids, rows = got
        if rows:
            raise _unprovable(dev, "a state DB that holds data")
        if ids:
            if sid is not None and ids == [sid]:
                return  # init finished: resume on it (check_state confirms in _state)
            raise _unprovable(dev, "a state DB paired with another config dir")
    # provably init's own leftovers (no marker, nothing user-made: re-checked on the live mount)
    if not datadisk.only_ours(data):
        raise _unprovable(dev, "files that are not autohotfix's")
    # the id FIRST: a power cut after it leaves an id-less DB, which the next boot still proves
    # to be init's; a DB gone with the id still there would strand the disk
    if sid is not None:
        os.unlink(id_file)
        _fsync_dir(cfg)
    for p in (*sides, state):
        if os.path.lexists(p):
            os.unlink(p)
    _fsync_dir(data)


def _state(L) -> None:
    """`init`, unless a state.db is already there that check_state pairs with CONFIG."""
    state, cfg = Path(L.STATE), Path(L.CONFIG)
    if os.path.lexists(state):
        bad = check_state(state, cfg, read_only=True)
        if bad:
            raise SetupProblem(
                f"an earlier first boot stopped inside init and cannot resume: {bad}"
            )
        return
    try:
        init_state(state, "firstboot", cfg)
    except InitRefused as e:
        raise SetupProblem(f"init refused: {e}") from None
    except Exception as e:  # noqa: BLE001 - one line on the console
        raise SetupProblem(f"init failed: {type(e).__name__}: {e}") from None
    bad = check_state(state, cfg, read_only=True)
    if bad:
        raise SetupProblem(f"init did not leave a usable state DB: {bad}")


def _own_tree(L, chown) -> None:
    """Everything under DATA owned autohotfix (lost+found stays root's, as mkfs made it)."""
    data = Path(L.DATA)
    chown(data)
    for top, dirs, files in os.walk(data):
        if Path(top) == data and "lost+found" in dirs:
            dirs.remove("lost+found")
        for n in [*dirs, *files]:
            chown(Path(top) / n)


def _marker(L, chown) -> None:
    """`autohotfix-data v1 <state-id>`, written LAST: temp file fsynced, renamed, dir fsynced."""
    data = Path(L.DATA)
    sid = pairing.dir_id(Path(L.CONFIG))
    if sid is None:
        raise SetupProblem("config/state-id is missing after init")
    for e in os.scandir(data):
        if e.name.startswith(datadisk.MARKER_TMP_PREFIX) and e.is_file(follow_symlinks=False):
            os.unlink(e.path)  # ours, from a first boot that lost power here
    marker = Path(L.MARKER)
    tmp = data / f"{datadisk.MARKER_TMP_PREFIX}{os.getpid()}"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
        try:
            os.fchmod(fd, 0o640)
            os.write(fd, f"autohotfix-data v1 {sid}\n".encode("ascii"))
            os.fsync(fd)
        finally:
            os.close(fd)
        chown(tmp)
        os.rename(tmp, marker)
    finally:
        tmp.unlink(missing_ok=True)
    _fsync_dir(data)


def _setup(L, lr, dev, hostname, chown, conf_path) -> None:
    _leftovers(L, dev)  # first: nothing is written before this decision
    _tree(L, chown)
    _state(L)
    try:
        readdress.run(
            L,
            lr,
            hostname,
            conf_path=conf_path,
            chown=chown,
            require_marker=False,
            start_nginx=False,
        )
    except readdress.ReaddressProblem as e:
        raise SetupProblem(f"TLS setup failed: {e.reason}") from None
    _own_tree(L, chown)
    _marker(L, chown)


def _adopt(L, lr, hostname, chown, conf_path) -> None:
    """ours: only what the new VM may need. STATUS_DIR / ENGINE_LOCK are made only when missing
    (R11); nothing that exists is changed."""
    sd, lock = Path(L.STATUS_DIR), Path(L.ENGINE_LOCK)
    if not os.path.lexists(sd):
        _dir(sd, 0o750)
        chown(sd)
    if not os.path.lexists(lock):
        _file(lock, 0o600)
        chown(lock)
    try:
        readdress.run(
            L,
            lr,
            hostname,
            conf_path=conf_path,
            chown=chown,
            require_marker=False,
            start_nginx=False,
        )
    except readdress.ReaddressProblem as e:
        # the data disk is fine: the board may start; a later lease or the console retries.
        # The console shows the warning (R15); the next success clears it.
        _warn(L, f"the address change did not finish: {e.reason}")
        return
    (Path(L.CONSOLE_RUN) / WARN_NAME).unlink(missing_ok=True)


def run(
    L,
    lr: LocalRunner,
    hostname: str,
    *,
    conf_path: Path = readdress.NGINX_CONF,
    chown: Callable[..., None] = _chown,
    probe_mount=None,
    read_edges: Callable[[str], bytes] | None = None,
) -> int:
    """0 ready, 3 stopped at the data disk (nothing touched), 2 a setup step failed (no marker;
    the next boot resumes). The reason of 2 and 3 is in CONSOLE_RUN/stop.txt."""
    try:
        run_dir(L, chown)
    except (OSError, LookupError, SetupProblem) as e:
        return _stop(L, f"cannot prepare {L.RUN}: {e}", 2)
    try:
        dev = datadisk.find(lr, datadisk.root_disk(lr))
        if dev is None:
            return _stop(L, NO_DISK, 3)
        kw = {} if read_edges is None else {"read_edges": read_edges}
        kind = datadisk.classify(lr, dev, probe_mount, **kw)
        if kind == "foreign":
            return _stop(L, foreign_reason(dev), 3)
        if kind == "blank":
            datadisk.format(lr, dev)
        _mount_data(lr, dev, L)
    except DiskProblem as e:
        return _stop(L, e.reason, 3)
    except OSError as e:  # never leave the console without a reason
        return _stop(L, f"cannot read the disks: {e.strerror or type(e).__name__}", 3)
    try:
        if kind == "ours":
            _adopt(L, lr, hostname, chown, conf_path)
        else:
            _setup(L, lr, dev, hostname, chown, conf_path)
    except DiskProblem as e:
        return _stop(L, e.reason, 3)
    except SetupProblem as e:
        return _stop(L, e.reason, 2)
    except (OSError, LookupError, pairing.PairingError) as e:
        return _stop(L, f"first boot failed: {type(e).__name__}: {e}", 2)
    _stop_path(L).unlink(missing_ok=True)
    if kind != "ours":
        (Path(L.CONSOLE_RUN) / WARN_NAME).unlink(missing_ok=True)
    return 0


def main(L, lr: LocalRunner, hostname: str) -> int:
    return run(L, lr, hostname)
