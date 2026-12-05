# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""First boot of the appliance image: `autohotfix appliance firstboot` (decision 0078 r4, r5).

Runs as root on every boot (openrc oneshot, before nginx and the board):

- every boot: the front socket dir RUN (tmpfs) is made `autohotfix:nginx` 2750;
- the data disk is found and classified (datadisk). Absent, foreign, a 0.1.0 disk, more than
  one, or anything that cannot be read: CONSOLE_RUN/stop.txt gets the one-line reason, exit 3,
  nothing is touched;
- blank: formatted, mounted at DATA, then set up as below;
- ours-incomplete (an earlier first boot lost power before the marker) or freshly formatted:
  the tree (layout: DATA `root:autohotfix` 0750, the board's subdirectories owned autohotfix,
  root's `tls/` and `appliance-root/` owned `root:autohotfix`), `init` unless a paired state.db is
  already there, the TLS pair and nginx config through `readdress.run`, then the marker LAST (file
  and dir fsynced). A setup step that fails: stop.txt + exit 2, no marker, the next boot resumes;
- ours: DATA's owner and mode set again, missing directories made, `readdress.run` (the address
  may differ on a new VM) and the RUN dir.

The board user is LAN-facing (0078 r4 amended 2026-12-05, launch review B4 / r9 C1): every
operation in a directory it can write goes through a descriptor opened O_DIRECTORY|O_NOFOLLOW and
checked to be on the data disk, never through a path it could have swapped. A link or a
non-directory where a directory belongs stops first boot ("did not run"), and nothing is written
outside DATA.

No claim code is made here (ruling R2): the console makes it. Running it twice changes nothing.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import stat
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from urllib.parse import quote

from autohotfix.appliance import datadisk, layout, readdress, rootio
from autohotfix.appliance.datadisk import DiskProblem
from autohotfix.localrun import LocalRunner
from autohotfix.state import pairing
from autohotfix.state.check import check_state
from autohotfix.state.init import KIND as KIND_INIT
from autohotfix.state.init import InitRefused, init_state

__all__ = ["BOARD_USER", "NGINX_GROUP", "STOP_NAME", "WARN_NAME", "SetupProblem", "main", "run"]

BOARD_USER = readdress.BOARD_USER
ROOT_USER = "root"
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


def _chown(
    path: Path, user: str = BOARD_USER, group: str = BOARD_USER, *, fd: int | None = None,
    dir_fd: int | None = None,
) -> None:  # fmt: skip
    """`path` (named for messages and tests) given to user:group: through the descriptor `fd`
    when given, else the entry `path.name` of the directory `dir_fd` without following a link,
    else `path` itself without following a link."""
    uid, gid = rootio.uid_of(user), rootio.gid_of(group)
    if fd is not None:
        os.fchown(fd, uid, gid)
    elif dir_fd is not None:
        os.chown(Path(path).name, uid, gid, dir_fd=dir_fd, follow_symlinks=False)
    else:
        os.chown(path, uid, gid, follow_symlinks=False)


def foreign_reason(dev: str) -> str:
    return (
        f"disk {dev} holds data that is not autohotfix's: nothing was changed. "
        "Attach an empty disk or an autohotfix data disk"
    )


# ---------------------------------------------------------------- descriptor helpers


def _did_not_run(path, why: str) -> SetupProblem:
    return SetupProblem(f"did not run: {path} {why}; nothing outside the data disk was touched")


def _open_dir(path, **kw) -> int:
    """rootio.open_dir, its refusals as a SetupProblem."""
    try:
        return rootio.open_dir(path, **kw)
    except FileNotFoundError:
        raise _did_not_run(path, "is missing") from None
    except rootio.Unsafe as e:
        raise _did_not_run(path, f"is not what it should be ({e.reason})") from None


def _fsync_fd(fd: int, path: Path) -> None:
    """fsync the directory `fd` (`path` names it, for tests)."""
    os.fsync(fd)


def _unlink_at(dir_fd: int, path: Path) -> None:
    """Remove the entry `path.name` of the directory `dir_fd` (a link itself, never its target)."""
    os.unlink(Path(path).name, dir_fd=dir_fd)


def _owners(user: str = BOARD_USER) -> tuple[int, ...]:
    """The uids a directory may have: root's own only root; the board's the board or root (root
    made it a moment ago and chowns it next)."""
    if user == ROOT_USER:
        return (os.geteuid(),)
    try:
        return (os.geteuid(), rootio.uid_of(user))
    except LookupError as e:
        raise SetupProblem(f"cannot find the user {user}: {e}") from None


def _subdir(
    parent_fd: int, path: Path, mode: int, dev: int, *, create: bool = True,
    user: str = BOARD_USER,
) -> int:  # fmt: skip
    """The descriptor of the real directory `path` (the entry `path.name` of `parent_fd`, on
    device `dev`, owned per `_owners(user)`), made with `mode` when missing and `create`. A link,
    another owner or anything else: a SetupProblem."""
    owners = _owners(user)
    if create:
        try:
            os.mkdir(Path(path).name, mode, dir_fd=parent_fd)
        except FileExistsError:
            pass
    try:
        return rootio.open_dir(Path(path).name, dir_fd=parent_fd, dev=dev, owners=owners)
    except FileNotFoundError:
        raise _did_not_run(path, "is missing") from None
    except rootio.Unsafe as e:
        raise _did_not_run(path, f"is not what it should be ({e.reason})") from None


def _file_at(dir_fd: int, path: Path, mode: int, *, exclusive: bool = False) -> int | None:
    """The descriptor of the regular file `path.name` in `dir_fd`: made empty if missing, never
    truncated, never through a link, never blocking on a FIFO. With `exclusive`, None when it
    already exists (it is left as it is)."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    if exclusive:
        flags |= os.O_EXCL
    try:
        fd = os.open(Path(path).name, flags, mode, dir_fd=dir_fd)
    except FileExistsError:
        if exclusive:
            return None
        raise _did_not_run(path, "cannot be created") from None
    except OSError as e:
        raise _did_not_run(path, f"cannot be created ({e.strerror})") from None
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise _did_not_run(path, "is not a regular file")
    return fd


# ---------------------------------------------------------------- console files


def _stop_path(L) -> Path:
    return Path(L.CONSOLE_RUN) / STOP_NAME


def _console_write(L, name: str, line: str) -> None:
    """`line` into CONSOLE_RUN/<name> (root 0600, directory root 0700): random O_EXCL temp,
    renamed through the directory's descriptor."""
    d = Path(L.CONSOLE_RUN)
    d.mkdir(parents=True, exist_ok=True)
    fd = _open_dir(d, owners=(os.geteuid(),))
    try:
        os.fchmod(fd, 0o700)
        rootio.write_at(fd, name, (line + "\n").encode(), 0o600)
    finally:
        os.close(fd)


def _console_line(L, name: str, reason: str) -> None:
    line = " ".join(str(reason).split())
    sys.stderr.write(f"firstboot: {line}\n")
    try:
        _console_write(L, name, line)
    except (OSError, SetupProblem) as e:
        why = e.reason if isinstance(e, SetupProblem) else e.strerror
        sys.stderr.write(f"firstboot: cannot write {name}: {why}\n")


def _stop(L, reason: str, rc: int) -> int:
    """One line for the console (CONSOLE_RUN/stop.txt, root 0600) and stderr."""
    _console_line(L, STOP_NAME, reason)
    return rc


def _warn(L, reason: str) -> None:
    """A one-line warning that does not stop anything (R15): CONSOLE_RUN/warn.txt, root 0600."""
    _console_line(L, WARN_NAME, reason)


# ---------------------------------------------------------------- steps


def run_dir(L, chown) -> None:
    """RUN (tmpfs, every boot): `autohotfix:nginx` 2750 (chmod after chown: chown drops setgid),
    set through a descriptor opened without following a link."""
    p = Path(L.RUN)
    p.parent.mkdir(parents=True, exist_ok=True)
    parent = _open_dir(p.parent, owners=(os.geteuid(),))
    try:
        fd = _subdir(parent, p, 0o750, os.fstat(parent).st_dev)
    finally:
        os.close(parent)
    try:
        chown(p, BOARD_USER, NGINX_GROUP, fd=fd)
        os.fchmod(fd, 0o2750)
    finally:
        os.close(fd)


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


def _dirs(L) -> list[tuple[Path, int, str]]:
    """(path, mode, owner user) of every directory under DATA (0078 r4 amended 2026-12-05)."""
    data = Path(L.DATA)
    out = [(data / n, m, BOARD_USER) for n, m in layout.BOARD_DIRS]
    return out + [(data / n, m, ROOT_USER) for n, m in layout.ROOT_DIRS]


def _check_entries(dfd: int, L, dev: int) -> None:
    """Every layout directory that exists is a real directory on the data disk, checked before
    anything is written (an adopted disk may hold anything)."""
    for p, _mode, _user in _dirs(L):
        try:
            st = os.stat(p.name, dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(st.st_mode):
            raise _did_not_run(p, "is not a directory")
        if st.st_dev != dev:
            raise _did_not_run(p, "is not on the data disk")


def _data_root(L, chown) -> tuple[int, int]:
    """(descriptor, device) of DATA, made `root:autohotfix` 0750: the board can create, rename or
    remove nothing at its top level."""
    dfd = _open_dir(Path(L.DATA))
    try:
        dev = os.fstat(dfd).st_dev
        _check_entries(dfd, L, dev)
        chown(Path(L.DATA), ROOT_USER, BOARD_USER, fd=dfd)
        os.fchmod(dfd, layout.DATA_MODE)
    except BaseException:
        os.close(dfd)
        raise
    return dfd, dev


def _layout_dirs(L, chown, dfd: int, dev: int, *, adopt: bool) -> None:
    """The board's directories (autohotfix, mode per layout) and root's (`root:autohotfix`).
    Adopting a disk (R11) leaves a board directory that exists as it is; root's own are always
    set again."""
    for p, mode, user in _dirs(L):
        existed = adopt and os.path.lexists(p)
        fd = _subdir(dfd, p, mode, dev, user=user)
        try:
            if user == ROOT_USER:
                chown(p, ROOT_USER, BOARD_USER, fd=fd)
                os.fchmod(fd, mode)
            elif not existed:
                chown(p, BOARD_USER, BOARD_USER, fd=fd)
                os.fchmod(fd, mode)
        finally:
            os.close(fd)


def _board_files(L, chown, dfd: int, dev: int, *, adopt: bool) -> None:
    """known_hosts and the engine lock: board-owned 0600 files in its own directories, made
    through the directory's descriptor. Adopting (R11) makes them only when missing."""
    for p in (Path(L.KNOWN_HOSTS), Path(L.ENGINE_LOCK)):
        parent = _subdir(dfd, p.parent, 0o700, dev, create=False)
        try:
            fd = _file_at(parent, p, 0o600, exclusive=adopt)
            if fd is None:
                continue
            try:
                os.fchmod(fd, 0o600)
                chown(p, BOARD_USER, BOARD_USER, fd=fd)
            finally:
                os.close(fd)
        finally:
            os.close(parent)


def _tree(L, chown) -> None:
    """The data tree, owners and modes per layout (0078 r4 amended 2026-12-05, R11)."""
    dfd, dev = _data_root(L, chown)
    try:
        _layout_dirs(L, chown, dfd, dev, adopt=False)
        _board_files(L, chown, dfd, dev, adopt=False)
    finally:
        os.close(dfd)


_SIDES = ("-wal", "-shm", "-journal")


def _unprovable(dev: str, what: str) -> DiskProblem:
    return DiskProblem(
        f"disk {dev}: an earlier first boot stopped part-way and left {what}; nothing was "
        "changed. To start over, attach a new empty disk"
    )


COPY_PREFIX = "autohotfix-dbcopy-"
COPY_MAX_BYTES = 64 << 20  # init's own DB is a few hundred KiB: anything bigger is not init's


def _copy_capped(src: Path, dst: Path, left: int) -> int:
    """Copy the regular file `src` (never through a link, never blocking) to `dst`: the bytes
    copied, or -1 when it is not a regular file or holds more than `left` bytes."""
    try:
        fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return -1
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return -1
        with open(dst, "wb") as out:
            n = 0
            while True:
                b = f.read(min(1 << 20, left - n + 1))
                if not b:
                    return n
                n += len(b)
                if n > left:
                    return -1
                out.write(b)


def _query_db(path: Path, wal: bool) -> sqlite3.Connection:
    """A read-only connection to the PRIVATE copy at `path` (r9 M1): `trusted_schema=OFF`,
    `cell_size_check=ON`. Without a write-ahead log it is opened `mode=ro&immutable=1`. With one
    it is opened `mode=ro` only: an immutable open IGNORES the log, so rows in it would be
    invisible and a DB holding data would read as init's leftovers and be removed. The copy is
    root's own, in a private 0700 directory, so a -shm SQLite makes is never on the disk.
    `SQLITE_DBCONFIG_DEFENSIVE` is on where this Python exposes `setconfig`."""
    q = "mode=ro" if wal else "mode=ro&immutable=1"
    con = sqlite3.connect(f"file:{quote(str(path))}?{q}", uri=True)
    try:
        defensive = getattr(sqlite3, "SQLITE_DBCONFIG_DEFENSIVE", None)
        if defensive is not None and hasattr(con, "setconfig"):  # Python 3.12+ (p27 G5 E)
            con.setconfig(defensive, True)
        con.execute("PRAGMA trusted_schema = OFF")
        con.execute("PRAGMA cell_size_check = ON")
    except BaseException:
        con.close()
        raise
    return con


def _ident(name: str) -> str:
    """`name` as a quoted SQL identifier (`"` doubled)."""
    return '"' + str(name).replace('"', '""') + '"'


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
        left, wal = COPY_MAX_BYTES, False
        for p in present:
            n = _copy_capped(p, d / p.name, left)
            if n < 0:
                return None
            left -= n
            wal = wal or (p.name.endswith("-wal") and n > 0)
        try:
            con = _query_db(d / state.name, wal)
            try:
                tables = [
                    r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")
                ]
                rows = any(
                    con.execute(f"SELECT 1 FROM {_ident(t)} LIMIT 1").fetchone() is not None
                    for t in tables
                    if t not in ("schema_migrations", "ledger") and not t.startswith("sqlite_")
                )
                ids: list[str] = []
                if "ledger" in tables:
                    # bounded (B6 leftover, p27 G5 F): one probe for a row that is not init's
                    # (`IS NOT` counts a NULL kind too), and at most 2 init rows: init writes
                    # one, so a second already means "not init's". The Store API cannot open
                    # this private copy with these pragmas, so this stays raw SQL.
                    other = "SELECT 1 FROM ledger WHERE kind IS NOT ? LIMIT 1"
                    if con.execute(other, (KIND_INIT,)).fetchone() is not None:
                        rows = True
                    mine = "SELECT payload FROM ledger WHERE kind = ? ORDER BY id LIMIT 2"
                    for (payload,) in con.execute(mine, (KIND_INIT,)):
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
    dfd = _open_dir(data)
    try:
        ddev = os.fstat(dfd).st_dev
        # the id FIRST: a power cut after it leaves an id-less DB, which the next boot still
        # proves to be init's; a DB gone with the id still there would strand the disk
        if sid is not None:
            cfd = _subdir(dfd, cfg, 0o700, ddev, create=False)
            try:
                _unlink_at(cfd, id_file)
                _fsync_fd(cfd, cfg)
            finally:
                os.close(cfd)
        sfd = _subdir(dfd, state.parent, 0o700, ddev, create=False)
        try:
            for p in (*sides, state):
                if os.path.lexists(p):
                    _unlink_at(sfd, p)
            _fsync_fd(sfd, state.parent)
        finally:
            os.close(sfd)
    finally:
        os.close(dfd)


def _state(L) -> None:
    """`init`, unless a state.db is already there that check_state pairs with CONFIG. Runs only
    before the marker exists, so the board has never run on this disk (it does not start without
    the marker, and cannot write the root-owned DATA where the marker lives)."""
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
    """Everything in the board's directories owned autohotfix (init ran as root), walked through
    descriptors (os.fwalk, no link followed); a link found there stops first boot. DATA itself,
    root's directories and lost+found are never given to the board."""
    data = Path(L.DATA)
    dfd = _open_dir(data)
    try:
        for name, _mode in layout.BOARD_DIRS:
            for top, dirs, files, tfd in os.fwalk(name, dir_fd=dfd, follow_symlinks=False):
                for n in [*dirs, *files]:
                    p = data / top / n
                    if stat.S_ISLNK(os.stat(n, dir_fd=tfd, follow_symlinks=False).st_mode):
                        raise _did_not_run(p, "is a link")
                    chown(p, BOARD_USER, BOARD_USER, dir_fd=tfd)
    finally:
        os.close(dfd)


def _marker(L, chown) -> None:
    """`autohotfix-data v2 <state-id>` (root:autohotfix 0640), written LAST: a temp file created
    O_EXCL|O_NOFOLLOW through DATA's descriptor, owned and fsynced, renamed, dir fsynced."""
    data = Path(L.DATA)
    sid = pairing.dir_id(Path(L.CONFIG))
    if sid is None:
        raise SetupProblem("config/state-id is missing after init")
    dfd = _open_dir(data)
    try:
        with os.scandir(dfd) as it:
            stale = [
                e.name
                for e in it
                if e.name.startswith(datadisk.MARKER_TMP_PREFIX)
                and e.is_file(follow_symlinks=False)
            ]
        for n in stale:
            _unlink_at(dfd, data / n)  # ours, from a first boot that lost power here

        def own(fd: int, tmp: str) -> None:
            chown(data / tmp, ROOT_USER, BOARD_USER, fd=fd)

        rootio.write_at(
            dfd, datadisk.MARKER_NAME, f"autohotfix-data v2 {sid}\n".encode("ascii"), 0o640,
            tmp_prefix=datadisk.MARKER_TMP_PREFIX, on_fd=own,
        )  # fmt: skip
    finally:
        os.close(dfd)


def _readdress(L, lr, hostname, conf_path) -> None:
    readdress.run(
        L,
        lr,
        hostname,
        conf_path=conf_path,
        require_marker=False,
        start_nginx=False,
    )


def _setup(L, lr, dev, hostname, chown, conf_path) -> None:
    _leftovers(L, dev)  # first: nothing is written before this decision
    _tree(L, chown)
    _state(L)
    try:
        _readdress(L, lr, hostname, conf_path)
    except readdress.ReaddressProblem as e:
        raise SetupProblem(f"TLS setup failed: {e.reason}") from None
    _own_tree(L, chown)
    _marker(L, chown)


def _adopt(L, lr, hostname, chown, conf_path) -> None:
    """ours: DATA `root:autohotfix` 0750 again (every boot), a missing directory or board file
    made (R11), root's directories set again; a board directory that exists is not changed. A
    link or a non-directory where a directory belongs stops before anything is written."""
    dfd, dev = _data_root(L, chown)
    try:
        _layout_dirs(L, chown, dfd, dev, adopt=True)
        _board_files(L, chown, dfd, dev, adopt=True)
    finally:
        os.close(dfd)
    try:
        _readdress(L, lr, hostname, conf_path)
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
    except SetupProblem as e:
        return _stop(L, f"cannot prepare {L.RUN}: {e.reason}", 2)
    except (OSError, LookupError) as e:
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
