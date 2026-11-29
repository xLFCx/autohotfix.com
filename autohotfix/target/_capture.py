# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Bounded capture of a local process's output (decision 0021: overflow is a check that could not
run).

Reader threads drain stdout and stderr, keeping at most ``cap`` bytes each and flagging the
rest as overflow. A writer thread feeds ``input`` so full pipes cannot deadlock. Every thread
join is bounded, so a pipe held open by a stray child can never hang the call.
"""

from __future__ import annotations

import subprocess
import threading
from dataclasses import dataclass
from typing import IO

JOIN_S = 5.0  # bound on joining a reader/writer thread and on the wait after a kill


class _Capture:
    """Drains one pipe on a thread, keeping at most ``cap`` bytes and counting the overflow."""

    def __init__(self, stream: IO[bytes], cap: int) -> None:
        self.buf = bytearray()
        self.overflow = False
        self._stream, self._cap = stream, cap
        self.thread = threading.Thread(target=self._drain, daemon=True)
        self.thread.start()

    def _drain(self) -> None:
        read = getattr(self._stream, "read1", self._stream.read)
        try:
            while chunk := read(65536):
                room = self._cap - len(self.buf)
                if len(chunk) > room:
                    self.overflow = True
                self.buf += chunk[: max(room, 0)]
        except (OSError, ValueError):
            pass

    def finish(self) -> bytes:
        self.thread.join(JOIN_S)
        # Still reading (a stray child holds the pipe): the output may be short, so the read
        # is a check that could not run (0021), never a clean short read.
        self.overflow |= self.thread.is_alive()
        return bytes(self.buf)


def _feed(stream: IO[bytes], data: bytes) -> None:
    try:
        stream.write(data)
    except (OSError, ValueError):  # the process went away before reading its input
        pass
    finally:
        try:
            stream.close()
        except (OSError, ValueError):
            pass


@dataclass(frozen=True)
class Collected:
    timed_out: bool  # the local wait expired and the process was killed
    rc: int | None
    stdout: bytes
    stderr: bytes
    overflow: bool


def collect(proc: subprocess.Popen, input: bytes | None, cap: int, wait_s: float) -> Collected:
    """Wait for ``proc`` for at most ``wait_s`` while capturing its output. Any exception that
    escapes the wait (KeyboardInterrupt, SystemExit, ...) kills the process first."""
    out_c = _Capture(proc.stdout, cap)
    err_c = _Capture(proc.stderr, cap)
    writer = None
    if input is not None:
        writer = threading.Thread(target=_feed, args=(proc.stdin, input), daemon=True)
        writer.start()
    try:
        try:
            proc.wait(timeout=wait_s)
            timed_out = False
        except subprocess.TimeoutExpired:
            timed_out = True
            proc.kill()
            try:
                proc.wait(JOIN_S)
            except subprocess.TimeoutExpired:
                pass
        if writer is not None:
            writer.join(JOIN_S)
        stdout, stderr = out_c.finish(), err_c.finish()
    except BaseException:
        proc.kill()
        raise
    return Collected(
        timed_out,
        None if timed_out else proc.returncode,
        stdout,
        stderr,
        out_c.overflow or err_c.overflow,
    )
