# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Remember the import's pinned host key in the known_hosts file later runs use (decision
0053 r7a). Used as ``install.remember_host_key``.

The line is exactly ``<addr> <type> <base64>`` and is appended only if absent. ANY other
line that applies to the address (plain, ``[addr]:22``, in a comma list, a wildcard, a
hashed ``|1|`` name, or a ``@revoked`` / ``@cert-authority`` marker line) and holds another
key refuses: "known_hosts already has a different key for <addr>". The file is created 0600,
opened with O_NOFOLLOW (a symlink refuses) and O_APPEND, and locked while it is read and
appended, so two imports cannot both append.

``pinned`` returns the exact ``<addr> <type> <base64>`` lines already pinned for an address (the
board's re-key pins its session with them). ``forget`` (the board's "Forget host key", launch
review r6) removes every line whose ONLY name is the address (plain, ``[addr]:22`` or a hashed
name), all key types, under the same lock, by an atomic rewrite (a temp file in the same
directory, 0600, then rename). A line that applies to the address but also names something
else (a comma list, a wildcard, a negation) or is a marker line refuses with the file untouched:
removing it would forget other hosts too.
"""

from __future__ import annotations

import base64
import binascii
import fcntl
import fnmatch
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import stat
from pathlib import Path

from autohotfix.importer import ImportRefused

_TYPE_RE = re.compile(r"\A[a-z0-9@._-]{1,64}\Z")
_STEP = "known_hosts"


def _parse(addr: str, key_line: str) -> tuple[str, str]:
    """(type, base64) of a valid ``<addr> <type> <base64>`` line for ``addr``."""
    str(ipaddress.ip_address(addr))  # ValueError on a non-IP
    parts = key_line.split(" ") if isinstance(key_line, str) else []
    if len(parts) != 3 or parts[0] != addr or not _TYPE_RE.fullmatch(parts[1]):
        raise ValueError("not a '<addr> <type> <base64>' line for this address")
    try:
        base64.b64decode(parts[2], validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("the host key is not base64") from None
    return parts[1], parts[2]


def _hashed(name: str, addr: str) -> bool:
    bits = name.split("|")
    if len(bits) != 4 or bits[1] != "1":
        return False
    try:
        salt, want = base64.b64decode(bits[2]), base64.b64decode(bits[3])
    except (binascii.Error, ValueError):
        return False
    return hmac.compare_digest(hmac.new(salt, addr.encode(), hashlib.sha1).digest(), want)


def _applies(names: str, addr: str) -> bool:
    if names.startswith("|"):
        return _hashed(names, addr)
    hit = False
    for pat in names.split(","):
        neg = pat.startswith("!")
        pat = pat[1:] if neg else pat
        if pat == f"[{addr}]:22" or fnmatch.fnmatchcase(addr, pat):
            if neg:
                return False
            hit = True
    return hit


def _state(text: str, addr: str, want: tuple[str, str]) -> str:
    """'present', 'absent', or 'conflict' for ``want`` among the lines in ``text``."""
    found = False
    for raw in text.splitlines():
        f = raw.split()
        if not f or f[0].startswith("#"):
            continue
        marker = f[0].startswith("@")
        f = f[1:] if marker else f
        if len(f) < 3 or not _applies(f[0], addr):
            continue
        if marker or (f[1], f[2]) != want:
            return "conflict"
        found = True
    return "present" if found else "absent"


FORGET_HINT = "forget the old key first (the board's Setup page: Forget host key)"


def _conflict(addr: str) -> ImportRefused:
    return ImportRefused(
        _STEP, f"known_hosts already has a different key for {addr}; {FORGET_HINT}"
    )


def _read(fd: int) -> bytes:
    chunks, off = [], 0
    while chunk := os.pread(fd, 65536, off):
        chunks.append(chunk)
        off += len(chunk)
    return b"".join(chunks)


def _open(path: Path, create: bool) -> int | None:
    flags = os.O_RDWR | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        if create:
            try:
                fd = os.open(path, flags | os.O_CREAT | os.O_EXCL, 0o600)
                os.fchmod(fd, 0o600)
                return fd
            except FileExistsError:
                pass
        fd = os.open(path, flags if create else os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        if create:
            raise ImportRefused(_STEP, f"cannot create {path}: no such directory", True) from None
        return None
    except OSError as e:
        raise ImportRefused(_STEP, f"cannot open {path}: {e.strerror} (a symlink?)", True) from None
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ImportRefused(_STEP, f"{path} is not a regular file", True)
    return fd


def check(known_hosts: Path, addr: str, key_line: str) -> None:
    """Read-only: refuse now if remembering would conflict (a missing file is fine)."""
    want = _parse(addr, key_line)
    fd = _open(Path(known_hosts), create=False)
    if fd is None:
        return
    try:
        text = _read(fd).decode("utf-8", "replace")
    except OSError:
        raise ImportRefused(_STEP, f"cannot read {known_hosts}", True) from None
    finally:
        os.close(fd)
    if _state(text, addr, want) == "conflict":
        raise _conflict(addr)


def _locked(path: Path, create: bool = True) -> int | None:
    """The file opened (for append when ``create``) and locked; reopened when ``forget`` renamed
    a new file over the path while we waited (a write to the old inode would be lost). None:
    no file and not ``create``."""
    for _ in range(10):
        fd = _open(path, create=create)
        if fd is None:
            return None
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            if os.stat(path, follow_symlinks=False).st_ino == os.fstat(fd).st_ino:
                return fd
        except FileNotFoundError:
            pass
        except OSError as e:
            os.close(fd)
            raise ImportRefused(_STEP, f"cannot lock {path}: {e.strerror}", True) from None
        except BaseException:
            os.close(fd)
            raise
        os.close(fd)
    raise ImportRefused(_STEP, f"{path} kept changing while it was opened", True)


def remember(known_hosts: Path, addr: str, key_line: str) -> None:
    """Append ``key_line`` unless present; refuse on a different key for ``addr``."""
    want = _parse(addr, key_line)
    fd = _locked(Path(known_hosts))
    assert fd is not None
    try:
        data = _read(fd)
        got = _state(data.decode("utf-8", "replace"), addr, want)
        if got == "conflict":
            raise _conflict(addr)
        if got == "present":
            return
        out = ("\n" if data and not data.endswith(b"\n") else "") + key_line + "\n"
        payload = out.encode("ascii")
        if os.write(fd, payload) != len(payload):
            raise ImportRefused(_STEP, f"short write to {known_hosts}", True)
        os.fsync(fd)
    except OSError as e:
        raise ImportRefused(_STEP, f"cannot write {known_hosts}: {e.strerror}", True) from None
    finally:
        os.close(fd)


def _only(names: str, addr: str) -> bool:
    """The host field names this one address and nothing else."""
    if names.startswith("|"):
        return _hashed(names, addr)
    return names in (addr, f"[{addr}]:22")


def _fields(raw: str) -> list[str]:
    f = raw.split()
    return [] if not f or f[0].startswith("#") else f


def pinned(known_hosts: Path, addr: str) -> list[str]:
    """The ``<addr> <type> <base64>`` lines pinned for ``addr`` (none: an empty list). A marker
    line or a malformed key for the address refuses (the session would not trust it either)."""
    str(ipaddress.ip_address(addr))
    fd = _open(Path(known_hosts), create=False)
    if fd is None:
        return []
    try:
        text = _read(fd).decode("utf-8", "replace")
    except OSError:
        raise ImportRefused(_STEP, f"cannot read {known_hosts}", True) from None
    finally:
        os.close(fd)
    out: list[str] = []
    for raw in text.splitlines():
        f = _fields(raw)
        if not f:
            continue
        marker = f[0].startswith("@")
        g = f[1:] if marker else f
        if len(g) < 3 or not _applies(g[0], addr):
            continue
        if marker:
            raise ImportRefused(_STEP, f"known_hosts has a marker line for {addr}")
        line = f"{addr} {g[1]} {g[2]}"
        try:
            _parse(addr, line)
        except ValueError:
            raise ImportRefused(_STEP, f"known_hosts has a malformed key for {addr}") from None
        if line not in out:
            out.append(line)
    return out


def forget(known_hosts: Path, addr: str) -> int:
    """Remove every line for ``addr`` alone (all key types); the number removed (0: nothing
    changed, a missing file included). ImportRefused, file untouched, when a line for the
    address also names another host or is a marker line."""
    str(ipaddress.ip_address(addr))
    path = Path(known_hosts)
    fd = _locked(path, create=False)
    if fd is None:
        return 0
    try:
        data = _read(fd)
        keep: list[bytes] = []
        gone = 0
        for raw in data.splitlines(keepends=True):
            f = _fields(raw.decode("utf-8", "replace"))
            g = f[1:] if f and f[0].startswith("@") else f
            if len(g) < 3 or not _applies(g[0], addr):
                keep.append(raw)
                continue
            if g is not f or not _only(g[0], addr):
                raise ImportRefused(
                    _STEP,
                    f"a known_hosts line for {addr} also applies to other hosts or is a marker "
                    "line; nothing was removed",
                )
            gone += 1
        if gone:
            _rewrite(path, b"".join(keep))
        return gone
    except OSError as e:
        raise ImportRefused(_STEP, f"cannot rewrite {known_hosts}: {e.strerror}", True) from None
    finally:
        os.close(fd)  # the lock goes with it, after the rename


def _rewrite(path: Path, data: bytes) -> None:
    tmp = path.with_name(f".{path.name}.forget-{secrets.token_hex(8)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view) :]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)  # M3: the rename too
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
