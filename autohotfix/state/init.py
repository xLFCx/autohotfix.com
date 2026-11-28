# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix init`: create a new appliance's state DB, paired with its config dir
(final review C1, decision 0059).

Every command refuses a state DB that `check_state` does not recognise, so a new appliance
needs one command that makes a recognisable one. It creates the DB only when NOTHING exists
at the path: a file, a symlink (dangling or not), a directory, or a leftover SQLite side file
(`-wal`, `-shm`, `-journal`, which SQLite would replay into the new DB) are all refused, and
nothing that exists is ever opened. The file is created with O_EXCL | O_NOFOLLOW at 0600,
then opened through `Store` (tables, WAL, 0600 side files), and a `state_init` ledger row is
written. If that fails, the files this call created are removed again.

Decision 0059 r1: the DB is paired with ``config_dir`` by a new random id, written into the
`state_init` row and into `C/state-id`. A C that already holds a config version or a
`state-id` belongs to another state DB and is refused before anything is created; a missing C
is created 0700 (and removed again if init fails).
"""

from __future__ import annotations

import os
from pathlib import Path

from autohotfix.config.write import config_dir_versions, tighten_dir
from autohotfix.state import pairing
from autohotfix.state.store import Store

KIND = "state_init"
_SIDE = ("-wal", "-shm", "-journal")


class InitRefused(Exception):
    """Something exists at the path (or a side file does): nothing was created or opened."""


def _exists(p: Path) -> bool:
    try:
        os.lstat(p)
    except FileNotFoundError:
        return False
    return True


def _check_dir(cfg: Path) -> bool:
    """True when C must be created. Raises InitRefused for a C that is not ours to pair."""
    if not _exists(cfg):
        return True
    if cfg.is_symlink() or not cfg.is_dir():
        raise InitRefused(f"config dir {cfg} is not a directory")
    if config_dir_versions(cfg) or _exists(cfg / pairing.ID_FILE):
        raise InitRefused(f"config dir {cfg} belongs to another state DB: use its --state")
    return False


def init_state(state: Path, by: str, config_dir: Path) -> None:
    """Create the state DB at ``state``, paired with ``config_dir``. Raises InitRefused
    (nothing touched) or OSError (what this call created is removed again)."""
    state, cfg = Path(state), Path(config_dir)
    sides = [state.with_name(state.name + s) for s in _SIDE]
    for p in (state, *sides):
        if _exists(p):
            raise InitRefused(f"{p} already exists: init only creates a new state DB")
    make_dir = _check_dir(cfg)
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        os.close(os.open(state, flags, 0o600))
    except FileExistsError:  # appeared since the check: still not ours
        raise InitRefused(f"{state} already exists: init only creates a new state DB") from None
    sid, wrote_id = pairing.new_id(), False
    try:
        if make_dir:
            cfg.mkdir(mode=0o700)
        tighten_dir(cfg)
        try:
            pairing.write_dir_id(cfg, sid)
        except FileExistsError:  # appeared since the check
            raise InitRefused(
                f"config dir {cfg} belongs to another state DB: use its --state"
            ) from None
        wrote_id = True
        store = Store(state)
        try:
            store.ledger_append(KIND, None, {"by": by, "state_id": sid})
        finally:
            store.close()
    except BaseException:
        for p in (*sides, state):  # only files this call created (none existed before)
            try:
                os.unlink(p)
            except OSError:
                pass
        if wrote_id:
            pairing.remove_dir_id(cfg)
        if make_dir:
            try:
                cfg.rmdir()
            except OSError:
                pass
        raise
