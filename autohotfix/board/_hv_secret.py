# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Atomic write of a Proxmox API token file (decision 0074 r5, r12) and of an alert channel's
secret file (decision 0062 r5 as amended 2026-12-05, launch review B8) for the board.

r5: the file `<secrets-dir>/proxmox-<id>.token` (or `notify-<name>.secret`, the name the notify
transports read) is mode 0600 and holds exactly the secret bytes, no newline, written through a
temp name and an atomic rename. r12: the secrets dir is a directory (not a symlink), owned by the
board's uid, mode 0700. Nothing here logs or raises the secret.
"""

from __future__ import annotations

import os
import re
import secrets
import stat
from pathlib import Path

from autohotfix.config.model import HypervisorConn, Webhook
from autohotfix.hypervisor.secret import secret_path
from autohotfix.notify.transports import notify_secret_path

__all__ = [
    "SecretsDirProblem",
    "check_secrets_dir",
    "remove_token",
    "remove_token_leftovers",
    "write_notify_secret",
    "write_token",
]

# the temp names: `.proxmox-<id>.token.<16 hex>.tmp` and `.notify-<name>.secret.<16 hex>.tmp`
# (<id>, <name> per HOST_ID_RE)
TOKEN_TMP_RE = re.compile(
    r"\.(?:proxmox-[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\.token"
    r"|notify-[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\.secret)\.[0-9a-f]{16}\.tmp"
)


class SecretsDirProblem(Exception):
    """The secrets dir or the token path cannot be used. The text never holds the secret."""


def check_secrets_dir(d: Path) -> None:
    """lstat: a directory (a symlink is refused), ours, mode 0700, else SecretsDirProblem."""
    try:
        st = os.lstat(d)
    except OSError:
        st = None
    if (
        st is None
        or not stat.S_ISDIR(st.st_mode)
        or st.st_uid != os.geteuid()
        or stat.S_IMODE(st.st_mode) != 0o700
    ):
        raise SecretsDirProblem("secrets dir is not this user's 0700 directory")


def write_token(d: Path, conn_id: str, secret: bytearray) -> Path:
    """Write `proxmox-<id>.token` 0600 holding exactly `secret`'s bytes. Returns its path."""
    conn = HypervisorConn(conn_id, "proxmox", None, None, None, None, None, None)
    return _write(secret_path(d, conn), secret)  # the one place the name rule lives


def notify_secret_file(d: Path, name: str) -> Path:
    """`<d>/notify-<name>.secret`: the transports' own name rule (raises on a bad name)."""
    return notify_secret_path(d, Webhook(name, "https://x.invalid/", True, None))


def write_notify_secret(d: Path, name: str, secret: bytearray) -> Path:
    """Write `notify-<name>.secret` 0600 holding exactly `secret`'s bytes. Returns its path."""
    return _write(notify_secret_file(d, name), secret)


def _write(final: Path, secret: bytearray) -> Path:
    try:
        st = os.lstat(final)
    except FileNotFoundError:
        pass
    else:
        if not stat.S_ISREG(st.st_mode):
            raise SecretsDirProblem("token file path is not a regular file")
    tmp = final.with_name(f".{final.name}.{secrets.token_hex(8)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        try:
            os.fchmod(fd, 0o600)  # whatever the umask
            view = memoryview(secret)
            while view:
                view = view[os.write(fd, view) :]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, final)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    try:  # after the rename the token is live: a failed directory sync is ignored
        dfd = os.open(final.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass
    return final


def remove_token(path: Path) -> None:
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def remove_token_leftovers(d: Path) -> int:
    """Remove the temp files a killed board left in `d` mid-`write_token` (0074 r5): regular
    files only (lstat, a link is never followed), owned by this uid, named as write_token names
    them. The count removed; a missing or unreadable dir is 0."""
    try:
        names = os.listdir(d)
    except OSError:
        return 0
    n = 0
    for name in names:
        if not TOKEN_TMP_RE.fullmatch(name):
            continue
        p = Path(d) / name
        try:
            st = os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
                continue
            os.unlink(p)
        except OSError:
            continue
        n += 1
    return n
