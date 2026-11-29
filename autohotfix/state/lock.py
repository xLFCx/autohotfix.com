# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Writer locks beside the state DB (decision 0032: one writer per host; 0063 r4: one
`notify` pass at a time).

`named_lock(state, name)` takes an exclusive `flock` on `<state>.locks/<name>.lock`
(``state`` resolved first, symlinks included, so every spelling of one DB shares the lock),
polling every 0.5 s until ``timeout_s``. The kernel drops the lock when the process dies,
so a crashed run never leaves a stale lock. The directory is 0700 and the file 0600.
`name` must match `LOCK_NAME_RE`: a host id, or a host id with one leading underscore.
`host_lock(state, host_id)` is `named_lock` for a host id; `NOTIFY_LOCK` (`_notify`) can
never be a host id (HOST_ID_RE needs an alphanumeric first character), so no host shares it.
"""

from __future__ import annotations

import fcntl
import os
import re
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

from autohotfix._ids import HOST_ID_RE
from autohotfix.state._resolve import resolve_state

_POLL_S = 0.5
LOCK_NAME_RE = re.compile(r"\A_?[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
NOTIFY_LOCK = "_notify"


class LockTimeout(Exception):
    """The lock stayed busy for the whole timeout."""


@contextmanager
def named_lock(
    state: Path,
    name: str,
    timeout_s: float = 60.0,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> Iterator[None]:
    if not isinstance(name, str) or not LOCK_NAME_RE.fullmatch(name):
        raise ValueError(f"invalid lock name: {name!r}")
    # keyed on the resolved path: a symlink or `..` to the same DB is the same lock (I3)
    d = Path(f"{resolve_state(state)}.locks")
    d.mkdir(mode=0o700, exist_ok=True)
    d.chmod(0o700)
    fd = os.open(d / f"{name}.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        os.fchmod(fd, 0o600)
        deadline = clock() + timeout_s
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if clock() >= deadline:
                    raise LockTimeout(f"lock {name} busy for {timeout_s:g}s") from None
                sleep(_POLL_S)
        yield
    finally:
        os.close(fd)  # closing the descriptor releases the flock


@contextmanager
def host_lock(
    state: Path,
    host_id: str,
    timeout_s: float = 60.0,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> Iterator[None]:
    if not isinstance(host_id, str) or not HOST_ID_RE.fullmatch(host_id):
        raise ValueError(f"invalid host id for a lock: {host_id!r}")
    with named_lock(state, host_id, timeout_s, sleep, clock):
        yield
