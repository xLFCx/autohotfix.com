# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The session FIFO that hands a password to ssh's askpass helper (decision 0053 r1 as
amended 2026-11-27: OpenSSH closes inherited descriptors, so a pipe fd cannot reach it).

One private 0700 directory per session holds the launcher (0700, no secret in it) and the
FIFO (0600). For each ssh call the password is written into the FIFO just before the call
and the FIFO is drained and closed right after it. The bytes only ever sit in the kernel's
pipe buffer, and the environment carries only the FIFO's path (decision 0044).
"""

from __future__ import annotations

import os
import shlex
import shutil
import stat
import sys
import tempfile
from pathlib import Path

from autohotfix.importer import ImportRefused, askpass

MAX_PASSWORD = askpass.MAX_LINE - 1


def check_password(secret: bytearray) -> None:
    """A password askpass can carry: 1-4095 bytes, no CR, LF or NUL (ssh cuts at CR/LF)."""
    if not isinstance(secret, bytearray):
        raise TypeError("a password is a bytearray")
    if not 0 < len(secret) <= MAX_PASSWORD or any(b in secret for b in (10, 13, 0)):
        raise ImportRefused(
            "login", f"the password must be 1-{MAX_PASSWORD} bytes with no line break or NUL"
        )


def _launcher_text() -> str:
    python, helper = sys.executable, os.path.abspath(askpass.__file__)
    for p in (python, helper):
        if not p or not p.startswith("/") or any(c in p for c in "\n\r\0"):
            raise ImportRefused("login", "cannot locate the askpass helper", True)
    # ssh execs SSH_ASKPASS as ONE path without word-splitting, hence a script. The helper
    # runs as a file under -I (no env, no user site, no cwd on sys.path); it is stdlib only.
    return f"#!/bin/sh\nexec {shlex.quote(python)} -I {shlex.quote(helper)}\n"


class FifoChannel:
    """An AskpassChannel over a FIFO in a private directory. ``close()`` removes it all."""

    def __init__(self) -> None:
        text = _launcher_text()
        self.dir = Path(tempfile.mkdtemp(prefix="autohotfix-askpass-"))  # 0700
        self.launcher, self.fifo = self.dir / "askpass", self.dir / "pw"
        self._fd: int | None = None
        self._closed = False
        try:
            os.chmod(self.dir, 0o700)
            fd = os.open(self.launcher, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o700)
            try:
                os.fchmod(fd, 0o700)
                os.write(fd, text.encode())
            finally:
                os.close(fd)
            os.mkfifo(self.fifo, 0o600)
            os.chmod(self.fifo, 0o600)
        except BaseException:
            shutil.rmtree(self.dir, ignore_errors=True)
            raise

    def prepare(self, secret: bytearray) -> tuple[dict[str, str], tuple[int, ...]]:
        if self._closed:
            raise RuntimeError("the askpass channel is closed")
        check_password(secret)
        self.finish()  # never two copies waiting
        # O_RDWR: opening never waits for a reader, and askpass's read never sees EOF early.
        flags = os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            fd = os.open(self.fifo, flags)
        except OSError:
            raise ImportRefused("login", "the askpass FIFO is missing or replaced", True) from None
        buf = bytearray(secret)
        buf += b"\n"
        try:
            if not stat.S_ISFIFO(os.fstat(fd).st_mode):
                raise ImportRefused("login", "the askpass FIFO is missing or replaced", True)
            # <= PIPE_BUF bytes into an empty pipe: atomic, and with O_NONBLOCK never a wait.
            try:
                written = os.write(fd, buf)
            except OSError:
                written = -1
            if written != len(buf):
                raise ImportRefused("login", "cannot hand the password to askpass", True)
        except BaseException:
            os.close(fd)
            raise
        finally:
            buf[:] = bytes(len(buf))
        self._fd = fd
        env = {
            "SSH_ASKPASS": str(self.launcher),
            "SSH_ASKPASS_REQUIRE": "force",
            "DISPLAY": ":0",
            "AHF_ASKPASS_FIFO": str(self.fifo),
        }
        return env, ()

    def finish(self) -> None:
        """Discard what ssh never asked for (it failed before a prompt), then close."""
        fd, self._fd = self._fd, None
        if fd is None:
            return
        try:
            while True:
                try:
                    if not os.read(fd, 65536):
                        break
                except BlockingIOError:
                    break  # empty
        finally:
            os.close(fd)

    def close(self) -> None:
        try:
            self.finish()
        finally:
            self._closed = True
            shutil.rmtree(self.dir, ignore_errors=True)
