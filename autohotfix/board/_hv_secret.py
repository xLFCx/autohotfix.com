# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Atomic write of a Proxmox API token file for the board (decision 0074 r5, r12).

r5: the file `<secrets-dir>/proxmox-<id>.token` is mode 0600 and holds exactly the secret bytes,
no newline, written through a temp name and an atomic rename. r12: the secrets dir is a
directory (not a symlink), owned by the board's uid, mode 0700. Nothing here logs or raises the
secret.
"""

from __future__ import annotations

import os
import secrets
import stat
from pathlib import Path

from autohotfix.config.model import HypervisorConn
from autohotfix.hypervisor.secret import secret_path

__all__ = ["SecretsDirProblem", "check_secrets_dir", "remove_token", "write_token"]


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
    final = secret_path(d, conn)  # the one place the name rule lives (raises on a bad id)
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
