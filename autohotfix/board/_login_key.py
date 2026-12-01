# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The pasted private key's private temp file (decision 0073 r5, 0053 r1 amendment).

``written`` normalises the key (LF line endings, surrounding blank space dropped, one
trailing LF) into a pre-sized ``bytearray``, writes it as ``key`` (0600) in a fresh 0700 dir
named ``autohotfix-board-key-*`` in the temp dir, and checks it with ``ssh-keygen -y -P ''``
(stdin empty, so it never prompts). A non-zero exit refuses; a check that could not run
(not found, timed out) is "did not run" (0021). On exit, whatever happened, the file is
overwritten with zeros, unlinked and its dir removed. No key byte ever becomes ``str`` or
``bytes``, and no exception text carries one.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import tempfile
from collections.abc import Iterator
from pathlib import Path

from autohotfix.board._import_body import KEY_DIR_PREFIX
from autohotfix.importer import ImportRefused

NOT_A_KEY = "the key has a passphrase or is not a private key; use the CLI"
DID_NOT_RUN = "the key check (ssh-keygen -y) did not run"
_NOT_RUN_RC = (124, 126, 127)  # timed out, not executable, not found (localrun.SubprocessRunner)
_BLANK = b" \t\r\n"


def _zero(b: bytearray) -> None:
    b[:] = bytes(len(b))


def _normalised(key: bytearray) -> bytearray:
    """CRLF and lone CR become LF, blank space around the key is dropped, one LF ends it.
    Written by index into a buffer sized up front, so no reallocation leaves a copy behind."""
    s, e = 0, len(key)
    while s < e and key[s] in _BLANK:
        s += 1
    while e > s and key[e - 1] in _BLANK:
        e -= 1
    n = sum(1 for i in range(s, e) if not (key[i] == 13 and i + 1 < e and key[i + 1] == 10))
    out = bytearray(n + 1)
    j = 0
    for i in range(s, e):
        c = key[i]
        if c == 13:
            if i + 1 < e and key[i + 1] == 10:
                continue  # the LF that follows is written next
            c = 10
        out[j] = c
        j += 1
    out[j] = 10
    return out


def _write(path: Path, data: bytearray) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with memoryview(data) as mv:
            done = 0
            while done < len(data):
                done += os.write(fd, mv[done:])
    finally:
        os.close(fd)


def _scrub(path: Path) -> None:
    """Overwrite the file with zeros of its own size, then unlink it; quiet on any error."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW)
    except OSError:
        return
    try:
        size = os.fstat(fd).st_size
        zeros = bytes(size)
        done = 0
        while done < size:
            done += os.pwrite(fd, zeros[done:], done)
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)
    with contextlib.suppress(OSError):
        os.unlink(path)


@contextlib.contextmanager
def written(key: bytearray, lr) -> Iterator[Path]:
    """The checked key file's path for the ``with`` body; scrubbed and removed on exit."""
    d = Path(tempfile.mkdtemp(prefix=KEY_DIR_PREFIX, dir=tempfile.gettempdir()))  # 0700
    path = d / "key"
    buf = bytearray()
    try:
        buf = _normalised(key)
        _write(path, buf)
        _zero(buf)
        try:
            r = lr.run(["ssh-keygen", "-y", "-P", "", "-f", str(path)], stdin=b"")
        except Exception:  # noqa: BLE001 - the type is not shown either: fixed text only
            raise ImportRefused("login_key", DID_NOT_RUN, True) from None
        if r.timed_out or r.rc in _NOT_RUN_RC:
            raise ImportRefused("login_key", DID_NOT_RUN, True)
        if r.rc != 0:
            raise ImportRefused("login_key", NOT_A_KEY)
        yield path
    finally:
        _zero(buf)
        _scrub(path)
        shutil.rmtree(d, ignore_errors=True)
