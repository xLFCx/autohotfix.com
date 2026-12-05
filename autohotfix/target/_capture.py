# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Bounded capture of a local process's output (decision 0021: overflow is a check that could not
run).

Reader threads drain stdout and stderr, keeping at most ``cap`` bytes each and flagging the
rest as overflow. A writer thread feeds ``input`` so full pipes cannot deadlock. Every thread
join is bounded, so a pipe held open by a stray child can never hang the call: the joins after
the process ended share one bound (the time left of the call's wait, at least GRACE_S, at most
JOIN_S; GRACE_S after a kill), and a stream whose thread is still running is handed to that
thread to close and taken off the Popen, whose ``__exit__`` would otherwise block closing it
until the stray exits (p27 G5 fix round 1).
"""

from __future__ import annotations

import subprocess
import threading
from dataclasses import dataclass
from time import monotonic as _clock  # real time, whatever a caller's tests stub
from typing import IO

JOIN_S = 5.0  # bound on joining the reader/writer threads after the process ended by itself
GRACE_S = 0.5  # the least join bound; the whole bound after a kill
KILL_WAIT_S = 1.0  # bound on reaping the process after SIGKILL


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
        finally:
            # this thread owns the stream: a detached one (still read at the deadline) is closed
            # here once its stray writer goes away, never by the caller
            try:
                self._stream.close()
            except (OSError, ValueError, AttributeError):
                pass

    def finish(self, deadline: float) -> bytes:
        self.thread.join(max(deadline - _clock(), 0.0))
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


def _detach(proc, name: str) -> None:
    """Take a stream off the Popen so its ``__exit__`` does not close it under a blocked thread
    (closing a buffered pipe waits for the read holding its lock)."""
    try:
        setattr(proc, name, None)
    except AttributeError:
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
    end = _clock() + wait_s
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
                proc.wait(KILL_WAIT_S)
            except subprocess.TimeoutExpired:
                pass
        now = _clock()
        if timed_out:
            deadline = now + GRACE_S
        else:
            deadline = now + min(JOIN_S, max(end - now, GRACE_S))
        if writer is not None:
            writer.join(max(deadline - _clock(), 0.0))
            if writer.is_alive():
                _detach(proc, "stdin")  # _feed closes it when its write returns
        stdout, stderr = out_c.finish(deadline), err_c.finish(deadline)
        for name, c in (("stdout", out_c), ("stderr", err_c)):
            if c.thread.is_alive():
                _detach(proc, name)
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
