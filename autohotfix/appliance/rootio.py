# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""How root touches anything the board user can write (decision 0078 r4, amended 2026-12-05;
launch review B4 / r9 C1, I1).

The board is LAN-facing: assume its user runs arbitrary code. Whatever sits in a directory it can
write may be a symlink, a FIFO, a device, a directory or a huge file, and may change between two
system calls. So root:

- reads such a file only through `read_file`: O_NOFOLLOW|O_NONBLOCK, fstat S_ISREG, a capped read
  from that one descriptor (never reopened by name). Anything else is `Unreadable`, never a hang,
  never unbounded memory;
- opens a directory only through `open_dir` (O_DIRECTORY|O_NOFOLLOW, then the device and owner
  checked on the descriptor) and works relative to that descriptor;
- writes through `write_at`: a random temp name created O_EXCL|O_NOFOLLOW, mode and owner set on
  the descriptor, then renamed inside the same directory descriptor;
- draws text that came from a file only after `printable`.
"""

from __future__ import annotations

import grp
import os
import pwd
import secrets
import stat
import unicodedata
from collections.abc import Callable

__all__ = [
    "CAP",
    "Unreadable",
    "Unsafe",
    "ascii_only",
    "gid_of",
    "open_dir",
    "open_dir_or_none",
    "printable",
    "read_file",
    "strip_controls",
    "uid_of",
    "write_at",
]

CAP = 64 * 1024
_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class Unsafe(Exception):
    """A path root was about to use is not what the layout says it is. `reason` is one line."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class Unreadable(Unsafe):
    """A file root wanted to read is a link, not a regular file, too big, or cannot be read."""


def uid_of(user: str) -> int:
    return pwd.getpwnam(user).pw_uid


def gid_of(group: str) -> int:
    return grp.getgrnam(group).gr_gid


def _name(path) -> str:
    return os.path.basename(os.fspath(path)) or os.fspath(path)


def read_file(path, cap: int = CAP, *, dir_fd: int | None = None) -> bytes | None:
    """The bytes of the regular file `path` (relative to `dir_fd` when given); None when it does
    not exist; `Unreadable` for a link, FIFO, device, directory, anything over `cap` bytes or any
    other error."""
    name = _name(path)
    try:
        fd = os.open(path, _READ_FLAGS, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise Unreadable(f"{name} unreadable: {e.strerror or type(e).__name__}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Unreadable(f"{name} unreadable: not a regular file")
        if st.st_size > cap:
            raise Unreadable(f"{name} unreadable: over {cap} bytes")
        chunks: list[bytes] = []
        got = 0
        while got <= cap:
            b = os.read(fd, cap + 1 - got)
            if not b:
                break
            chunks.append(b)
            got += len(b)
        if got > cap:
            raise Unreadable(f"{name} unreadable: over {cap} bytes")
        return b"".join(chunks)
    except OSError as e:
        raise Unreadable(f"{name} unreadable: {e.strerror or type(e).__name__}") from None
    finally:
        os.close(fd)


def open_dir(
    path, *, dev: int | None = None, owners: tuple[int, ...] | None = None,
    dir_fd: int | None = None,
) -> int:  # fmt: skip
    """A descriptor of the real directory `path` (never through a link at its last component),
    on device `dev` and owned by one of `owners` when given; `Unsafe` otherwise (FileNotFoundError
    passes through)."""
    name = _name(path)
    try:
        fd = os.open(path, _DIR_FLAGS, dir_fd=dir_fd)
    except FileNotFoundError:
        raise
    except OSError as e:
        raise Unsafe(f"{name} is not a directory ({e.strerror or type(e).__name__})") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise Unsafe(f"{name} is not a directory")
        if dev is not None and st.st_dev != dev:
            raise Unsafe(f"{name} is on another filesystem than the data disk")
        if owners is not None and st.st_uid not in owners:
            raise Unsafe(f"{name} is owned by uid {st.st_uid}, not by the expected user")
    except BaseException:
        os.close(fd)
        raise
    return fd


def open_dir_or_none(path, **kw) -> int | None:
    try:
        return open_dir(path, **kw)
    except FileNotFoundError:
        return None


def write_at(
    dir_fd: int, name: str, data: bytes, mode: int, *, uid: int = -1, gid: int = -1,
    tmp_prefix: str | None = None, on_fd: Callable[[int, str], None] | None = None,
) -> None:  # fmt: skip
    """`name` in the directory `dir_fd` holds `data`, atomically: a random temp name created
    O_CREAT|O_EXCL|O_NOFOLLOW, mode (and owner, when given) set through the descriptor, fsynced,
    renamed over `name` inside the same directory, the directory fsynced. Whatever was at `name`
    (a link included) is replaced, never written through."""
    tmp = f"{tmp_prefix if tmp_prefix is not None else f'.{name}.new-'}{secrets.token_hex(8)}"
    fd = os.open(
        tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
        dir_fd=dir_fd,
    )  # fmt: skip
    try:
        try:
            os.fchmod(fd, mode)
            if uid != -1 or gid != -1:
                os.fchown(fd, uid, gid)
            if on_fd is not None:
                on_fd(fd, tmp)  # e.g. first boot's chown seam, on the temp name
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view) :]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        try:
            os.unlink(tmp, dir_fd=dir_fd)
        except OSError:
            pass
        raise
    os.fsync(dir_fd)


def strip_controls(text) -> str:
    """`text` with every whitespace character a plain space and every control or format
    character (C0, C1 incl. ESC and CSI, DEL, bidi overrides) dropped; spacing kept."""
    s = "".join(" " if c.isspace() else c for c in str(text))
    return "".join(c for c in s if unicodedata.category(c)[0] != "C")


def ascii_only(text) -> str:
    """`text` with control and format characters dropped (`strip_controls`) and every other
    character outside printable ASCII made `?`: one character is one terminal column, so a wide
    or combining character cannot push text to another line or column (p26 review M1)."""
    return "".join(c if " " <= c <= "~" else "?" for c in strip_controls(text))


def printable(text, cap: int) -> str:
    """`text` as one line of printable ASCII, at most `cap` columns: control and format
    characters (C0, C1 incl. ESC and CSI, DEL, bidi overrides) are dropped, any other non-ASCII
    character is `?`, whitespace runs become one space."""
    s = " ".join(ascii_only(text).split())
    return s if len(s) <= cap else s[: max(0, cap - 3)] + "..."
