# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Per-host writer lock (decision 0032: one writer per host).

`host_lock(state, host_id)` takes an exclusive `flock` on `<state>.locks/<host_id>.lock`,
polling every 0.5 s until ``timeout_s``. The kernel drops the lock when the process dies,
so a crashed run never leaves a stale lock. The directory is 0700 and the file 0600.
"""

from __future__ import annotations

import fcntl
import os
import re
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_POLL_S = 0.5


class LockTimeout(Exception):
    """The host lock stayed busy for the whole timeout."""


@contextmanager
def host_lock(
    state: Path,
    host_id: str,
    timeout_s: float = 60.0,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> Iterator[None]:
    if not isinstance(host_id, str) or not _HOST_RE.fullmatch(host_id):
        raise ValueError(f"invalid host id for a lock: {host_id!r}")
    d = Path(f"{state}.locks")
    d.mkdir(mode=0o700, exist_ok=True)
    d.chmod(0o700)
    fd = os.open(d / f"{host_id}.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        os.fchmod(fd, 0o600)
        deadline = clock() + timeout_s
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if clock() >= deadline:
                    raise LockTimeout(f"host lock for {host_id} busy for {timeout_s:g}s") from None
                sleep(_POLL_S)
        yield
    finally:
        os.close(fd)  # closing the descriptor releases the flock
