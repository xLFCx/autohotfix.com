# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix init`: create a new appliance's state DB (final review C1).

Every command refuses a state DB that `check_state` does not recognise, so a new appliance
needs one command that makes a recognisable one. It creates the DB only when NOTHING exists
at the path: a file, a symlink (dangling or not), a directory, or a leftover SQLite side file
(`-wal`, `-shm`, `-journal`, which SQLite would replay into the new DB) are all refused, and
nothing that exists is ever opened. The file is created with O_EXCL | O_NOFOLLOW at 0600,
then opened through `Store` (tables, WAL, 0600 side files), and a `state_init` ledger row is
written. If that fails, the files this call created are removed again.
"""

from __future__ import annotations

import os
from pathlib import Path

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


def init_state(state: Path, by: str) -> None:
    """Create the state DB at ``state``. Raises InitRefused (nothing touched) or OSError."""
    state = Path(state)
    sides = [state.with_name(state.name + s) for s in _SIDE]
    for p in (state, *sides):
        if _exists(p):
            raise InitRefused(f"{p} already exists: init only creates a new state DB")
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        os.close(os.open(state, flags, 0o600))
    except FileExistsError:  # appeared since the check: still not ours
        raise InitRefused(f"{state} already exists: init only creates a new state DB") from None
    try:
        store = Store(state)
        try:
            store.ledger_append(KIND, None, {"by": by})
        finally:
            store.close()
    except BaseException:
        for p in (*sides, state):  # only files this call created (none existed before)
            try:
                os.unlink(p)
            except OSError:
                pass
        raise
