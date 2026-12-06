# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Per-job logs, running markers and run progress for the Activity page (decision 0081 r1).

- A job log gets one header line per run, `<ended> <job> <outcome> rc=<rc> started <started>`,
  then one line per output line (stdout, then stderr), each prefixed `<ended> <job> `, decoded
  with errors="replace", every control or format character but tab (and the line separators
  U+2028/U+2029) made `?`. A log is capped at CAP: when a run would pass it, the log is first
  renamed to `<name>.1` (replacing the old one), so at most CAP*2 bytes are kept. A run whose own
  lines pass CAP keeps its header and its last lines, with one line saying how many were cut.
- `append` never raises: a failure is one line on stderr and the returned note,
  `not written: <ExceptionType>`, which the job puts in its status as `log`.
- A running marker is `{"job", "pid", "started"}`; run progress is `{"host", "lane", "at"}`.
  Both are written atomically (`rootio.write_at`), mode 0640.

Every write goes through the containing directory's descriptor (O_DIRECTORY|O_NOFOLLOW) and opens
the file O_NOFOLLOW, so the same code serves the board user (STATUS_DIR) and root (ROOT_STATUS,
the `*_at` forms, `gid` set to the board's group): root never follows a link (decision 0078 r4,
amended 2026-12-05).
"""

from __future__ import annotations

import json
import os
import stat
import sys
import unicodedata
from pathlib import Path

from autohotfix.appliance import rootio

__all__ = [
    "CAP",
    "MODE",
    "append",
    "append_at",
    "clear_running",
    "clear_running_at",
    "mark_running",
    "mark_running_at",
    "progress_write",
    "read_lines",
]

CAP = 256 * 1024
MODE = 0o640
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_APPEND = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY
_KEEP = {"\t"}
_LINE_SEPS = (chr(0x2028), chr(0x2029))  # Zl, Zp: they would split a line on the page


def _clean(text: str) -> str:
    return "".join(
        c if c in _KEEP or (unicodedata.category(c)[0] != "C" and c not in _LINE_SEPS) else "?"
        for c in text
    )


def _lines(data: bytes) -> list[str]:
    return [_clean(x) for x in data.decode(errors="replace").split("\n") if x.strip()]


def _record(job: str, started: str, ended: str, rc: int, outcome: str, out: bytes,
            err: bytes) -> bytes:  # fmt: skip
    pre = f"{ended} {job} "
    head = (f"{pre}{outcome} rc={rc} started {started}\n").encode()
    body = [(pre + ln + "\n").encode() for ln in [*_lines(out), *_lines(err)]]
    total = len(head) + sum(len(b) for b in body)
    if total <= CAP:
        return head + b"".join(body)
    room = CAP - len(head) - len(f"{pre}[{len(body)} earlier output lines cut]\n".encode())
    kept: list[bytes] = []
    for b in reversed(body):
        if len(b) > room:
            break
        kept.append(b)
        room -= len(b)
    kept.reverse()
    cut = f"{pre}[{len(body) - len(kept)} earlier output lines cut]\n".encode()
    return (head + cut + b"".join(kept))[:CAP]


def _open_dir(path: Path, make: bool) -> int:
    if make:
        path.mkdir(mode=0o750, parents=True, exist_ok=True)
    return os.open(path, _DIR)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view) :]


def _open_log(dir_fd: int, name: str, gid: int) -> int:
    fd = os.open(name, _APPEND, MODE, dir_fd=dir_fd)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"{name} is not a regular file")
        os.fchmod(fd, MODE)
        if gid != -1:
            os.fchown(fd, -1, gid)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _append_raw(dir_fd: int, name: str, data: bytes, gid: int) -> None:
    fd = _open_log(dir_fd, name, gid)
    try:
        if os.fstat(fd).st_size + len(data) > CAP:
            os.close(fd)
            fd = -1
            os.rename(name, f"{name}.1", src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            fd = _open_log(dir_fd, name, gid)
        _write_all(fd, data)
    finally:
        if fd != -1:
            os.close(fd)


def _failed(job: str, where: str, e: BaseException) -> str:
    sys.stderr.write(f"autohotfix: {job}: log {where} not written: {type(e).__name__}: {e}\n")
    return f"not written: {type(e).__name__}"


def append_at(
    dir_fd: int, name: str, job: str, started: str, ended: str, rc: int, outcome: str,
    stdout: bytes, stderr: bytes, *, gid: int = -1,
) -> str | None:  # fmt: skip
    """`append` relative to an open directory (root's ROOT_STATUS); None, or the note."""
    try:
        _append_raw(dir_fd, name, _record(job, started, ended, rc, outcome, stdout, stderr), gid)
    except Exception as e:  # noqa: BLE001 - a log never changes the job's result
        return _failed(job, name, e)
    return None


def append(
    path: Path, job: str, started: str, ended: str, rc: int, outcome: str, stdout: bytes,
    stderr: bytes,
) -> str | None:  # fmt: skip
    """One run's lines at the end of `path` (its directory made when missing). Never raises:
    None when written, else `not written: <ExceptionType>` (and one line on stderr)."""
    path = Path(path)
    try:
        d = _open_dir(path.parent, make=True)
    except Exception as e:  # noqa: BLE001
        return _failed(job, str(path), e)
    try:
        return append_at(d, path.name, job, started, ended, rc, outcome, stdout, stderr)
    finally:
        os.close(d)


def _json(doc: dict) -> bytes:
    return (json.dumps(doc, sort_keys=True) + "\n").encode()


def mark_running_at(dir_fd: int, name: str, job: str, pid: int, started: str, *,
                    gid: int = -1) -> None:  # fmt: skip
    rootio.write_at(dir_fd, name, _json({"job": job, "pid": pid, "started": started}), MODE,
                    gid=gid)  # fmt: skip


def clear_running_at(dir_fd: int, name: str) -> None:
    try:
        os.unlink(name, dir_fd=dir_fd)
    except FileNotFoundError:
        pass


def mark_running(path: Path, job: str, pid: int, started: str) -> None:
    """The running marker at `path`, atomically, 0640. Raises OSError."""
    path = Path(path)
    d = _open_dir(path.parent, make=True)
    try:
        mark_running_at(d, path.name, job, pid, started)
    finally:
        os.close(d)


def clear_running(path: Path) -> None:
    """The marker gone (already gone is fine). Raises OSError."""
    path = Path(path)
    try:
        d = _open_dir(path.parent, make=False)
    except FileNotFoundError:
        return
    try:
        clear_running_at(d, path.name)
    finally:
        os.close(d)


def progress_write(path: Path, host: str, lane: str, at: str) -> None:
    """The run's progress `{"host", "lane", "at"}` at `path`, atomically, 0640. Raises OSError."""
    path = Path(path)
    d = _open_dir(path.parent, make=False)
    try:
        rootio.write_at(d, path.name, _json({"host": host, "lane": lane, "at": at}), MODE)
    finally:
        os.close(d)


def _read(path: Path) -> list[str] | None:
    """The lines of `path`, oldest first; None when it does not exist; OSError otherwise."""
    try:
        fd = os.open(path, _READ)
    except FileNotFoundError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"{path.name} is not a regular file")
        limit = 2 * CAP  # bounded even when something else grew the file
        if st.st_size > limit:
            os.lseek(fd, st.st_size - limit, os.SEEK_SET)
        chunks: list[bytes] = []
        got = 0
        while got < limit:
            b = os.read(fd, limit - got)
            if not b:
                break
            chunks.append(b)
            got += len(b)
    finally:
        os.close(fd)
    return [ln for ln in b"".join(chunks).decode(errors="replace").split("\n") if ln]


def read_lines(path: Path, n: int) -> list[str]:
    """The newest `n` lines of `path` and then `path.1`, newest first. [] only when both are
    absent; OSError when a present file (one that is needed) cannot be read."""
    path = Path(path)
    out: list[str] = []
    for p in (path, path.with_name(path.name + ".1")):
        if len(out) >= n:
            break
        lines = _read(p)
        if lines is not None:
            out.extend(reversed(lines))
    return out[: max(n, 0)]
