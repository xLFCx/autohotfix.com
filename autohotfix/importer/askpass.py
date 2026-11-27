# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""ssh's SSH_ASKPASS helper for the import (decision 0053 r1 as amended 2026-11-27).

It reads ONE line from the session FIFO named by ``AHF_ASKPASS_FIFO``, writes it to stdout
(where ssh reads it) and exits 0. It reads nothing else (the prompt argument is ignored),
logs nothing and prints nothing on failure: any failure is exit 1 with empty output, which
ssh treats as no password. Stdlib only, so it runs as a plain file under ``python -I``.
"""

from __future__ import annotations

import os
import signal
import stat
import sys

MAX_LINE = 4096  # the password plus its newline
DEADLINE_S = 60  # never outlive a login that is stuck


def _read_line(path: str) -> bytearray | None:
    # O_NONBLOCK only for the open: with no writer it returns at once instead of waiting.
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    buf = bytearray()
    try:
        if not stat.S_ISFIFO(os.fstat(fd).st_mode):
            return None
        os.set_blocking(fd, True)  # no writer left means EOF, never a wait
        while len(buf) <= MAX_LINE and b"\n" not in buf:
            # `chunk` is an immutable bytes copy that cannot be wiped (Minor 10); it lives
            # only in this short-lived helper process, which exits right after the write.
            chunk = os.read(fd, MAX_LINE + 1 - len(buf))
            if not chunk:
                break
            buf += chunk
    finally:
        os.close(fd)
    nl = buf.find(b"\n")
    if nl < 0 or nl + 1 > MAX_LINE:
        buf[:] = bytes(len(buf))
        return None
    line = buf[: nl + 1]
    buf[:] = bytes(len(buf))
    return line


def main() -> int:
    path = os.environ.get("AHF_ASKPASS_FIFO", "")
    if not path.startswith("/"):
        return 1
    signal.alarm(DEADLINE_S)
    try:
        line = _read_line(path)
    except OSError:
        return 1
    if line is None:
        return 1
    try:
        view = memoryview(line)
        while view:
            view = view[os.write(sys.stdout.fileno(), view) :]
    except OSError:
        return 1
    finally:
        del view
        line[:] = bytes(len(line))
    return 0


if __name__ == "__main__":
    sys.exit(main())
