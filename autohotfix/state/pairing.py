# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Decision 0059: a state DB and its config dir are paired by a random id.

The state side is the first `state_init` / `config_bootstrap` / `state_paired` ledger row that
carries `state_id`; the config side is `C/state-id` (0600, one line). `check` compares them;
it reads the DB READ-ONLY, so a refusal never touches a DB that is not this config's (the
bootstrapped-DB gate in `check.py` runs it before any `Store` open). `pair` adopts a legacy
(pre-plan-9) pair that has no id on either side.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import sqlite3
import stat
from pathlib import Path
from urllib.parse import quote

ID_FILE = "state-id"
PAIRED = "state_paired"
_KINDS = ("state_init", "config_bootstrap", PAIRED)
_ID_RE = re.compile(r"st_[0-9a-f]{32}")
_FILE_RE = re.compile(r"st_[0-9a-f]{32}\n?")


class PairingError(Exception):
    """A pairing id is unreadable or malformed, or a pairing write is refused."""


def new_id() -> str:
    return "st_" + secrets.token_hex(16)


def _first(payloads) -> str | None:
    for p in payloads:
        sid = p.get("state_id") if isinstance(p, dict) else None
        if sid is None:
            continue
        if not isinstance(sid, str) or not _ID_RE.fullmatch(sid):
            raise PairingError(f"the state DB's state_id {sid!r} is not one state id")
        return sid
    return None


def state_id(store_or_path) -> str | None:
    """The state DB's id, or None (a pre-plan-9 DB). A path is read read-only."""
    if not isinstance(store_or_path, str | os.PathLike):
        return _first(r.payload for r in store_or_path.ledger() if r.kind in _KINDS)
    path = Path(store_or_path)
    con = sqlite3.connect(f"file:{quote(str(path.resolve()))}?mode=ro", uri=True)
    try:
        rows = con.execute(
            "SELECT payload FROM ledger WHERE kind IN (?, ?, ?) ORDER BY id", _KINDS
        ).fetchall()
    finally:
        con.close()
    return _first(json.loads(r[0]) for r in rows)


def dir_id(config_dir: Path) -> str | None:
    """The config dir's id, or None when `state-id` does not exist. Raises PairingError for a
    symlink, a non-regular file, a mode other than 0600 or content other than one id line."""
    p = Path(config_dir) / ID_FILE
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = os.open(p, flags)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise PairingError(f"cannot read {p}: {e.strerror}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PairingError(f"{p} is not a regular file")
        if stat.S_IMODE(st.st_mode) != 0o600:
            raise PairingError(f"{p} has mode {stat.S_IMODE(st.st_mode):04o}, not 0600")
        data = os.read(fd, 64)
    finally:
        os.close(fd)
    text = data.decode("ascii", "replace")
    if not _FILE_RE.fullmatch(text):
        raise PairingError(f"{p} does not hold one state id")
    return text.rstrip("\n")


def check(state: Path, config_dir: Path) -> str:
    """'' when S and C are a pair (or both legacy), else a one-line refusal (0059 r2)."""
    try:
        sid, cid = state_id(state), dir_id(config_dir)
    except PairingError as e:
        return str(e)
    except (sqlite3.Error, OSError, ValueError, RuntimeError) as e:
        return f"cannot read the pairing of state DB {state}: {type(e).__name__}: {e}"
    if sid == cid:
        return ""
    if sid is not None and cid is not None:
        return f"state DB {state} is paired with another config dir (not {config_dir})"
    if sid is None:
        return (
            f"state DB {state} has no state id but config dir {config_dir} has one (wrong --state?)"
        )
    return (
        f"config dir {config_dir} has no {ID_FILE} but state DB {state} is paired "
        "(wrong --config-dir?)"
    )


def _fsync_dir(d: Path) -> None:
    fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_dir_id(config_dir: Path, sid: str) -> None:
    """Create `C/state-id` holding `sid`: O_EXCL | O_NOFOLLOW, 0600, file and dir fsynced.
    Raises FileExistsError when it exists (never replaced)."""
    if not _ID_RE.fullmatch(sid):
        raise PairingError(f"{sid!r} is not one state id")
    d = Path(config_dir)
    p = d / ID_FILE
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(p, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, (sid + "\n").encode("ascii"))
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        p.unlink(missing_ok=True)
        raise
    os.close(fd)
    _fsync_dir(d)


def remove_dir_id(config_dir: Path) -> None:
    """Undo a `write_dir_id` this call made (a later step failed)."""
    try:
        os.unlink(Path(config_dir) / ID_FILE)
    except OSError:
        pass


def bootstrap_id(store, config_dir: Path) -> tuple[str, bool]:
    """The id the import's v1 records (0059 r1) and whether C/state-id was written now.

    Neither side has one: a new id, written into C. S has one and C none (the C of an init
    was emptied by hand): S's id is written into C. Both, and equal (check_state ran): kept.
    C has one that S does not carry: refused, C belongs to another state DB."""
    sid, cid = state_id(store), dir_id(config_dir)
    if cid is not None:
        if cid != sid:
            raise PairingError(f"config dir {config_dir} is paired with another state DB")
        return cid, False
    sid = sid or new_id()
    write_dir_id(config_dir, sid)
    return sid, True


def pair(store, state: Path, config_dir: Path, by: str) -> str:
    """Adopt a legacy pair: write a new id into C and a `state_paired` row; return the id.

    Refused (PairingError) when C is not a directory or either side already has an id. The
    file is created first (O_EXCL: two `pair` calls on one C cannot both win); if the row
    cannot be written, or another row won the race for S, the file is removed again."""
    d = Path(config_dir)
    if d.is_symlink() or not d.is_dir():
        raise PairingError(f"config dir {d} is not a directory")
    sid_s, sid_c = state_id(store), dir_id(d)
    if sid_s is not None or sid_c is not None:
        side = f"state DB {state}" if sid_s is not None else f"config dir {d}"
        raise PairingError(f"{side} is already paired: pair only adopts a legacy pair")
    sid = new_id()
    try:
        write_dir_id(d, sid)
    except FileExistsError:
        raise PairingError(f"config dir {d} is already paired") from None
    try:
        store.ledger_append(PAIRED, None, {"by": by, "state_id": sid})
        if state_id(store) != sid:
            raise PairingError(f"state DB {state} was paired by another call")
    except BaseException:
        remove_dir_id(d)
        raise
    return sid
