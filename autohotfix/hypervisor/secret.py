# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Read a hypervisor connection's secret file (decisions 0044, 0050).

The file is a regular file (never a symlink), mode 0600, owned by the running user. A problem
names the path and the rule that failed, never any part of the contents.
"""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path

from autohotfix._ids import HOST_ID_RE
from autohotfix.config.model import HypervisorConn

_SUFFIX = {"proxmox": "token", "vmware": "password", "hyperv": "key"}
_MAX_BYTES = 4096
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


class SecretProblem(Exception):
    """A secret file that must not be used. `reason` never contains the secret."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)

    def __str__(self) -> str:
        return self.reason


def secret_path(secrets_dir: Path, conn: HypervisorConn) -> Path:
    suffix = _SUFFIX.get(conn.kind)
    if suffix is None or not HOST_ID_RE.fullmatch(conn.id):
        raise SecretProblem(
            f"connection id or kind is not usable for a secret file name: {conn.id!r}"
        )
    return Path(secrets_dir) / f"{conn.kind}-{conn.id}.{suffix}"


def _mode_problem(st: os.stat_result) -> str:
    if not stat.S_ISREG(st.st_mode):
        return "not a regular file"
    if stat.S_IMODE(st.st_mode) != 0o600:
        return f"mode {stat.S_IMODE(st.st_mode):04o} is not 0600"
    if st.st_uid != os.getuid():
        return f"owned by uid {st.st_uid}, not the running user"
    return ""


def _fail(path: Path, why: str) -> SecretProblem:
    return SecretProblem(f"secret file {path}: {why} (decision 0044)")


def read_secret(secrets_dir: Path, conn: HypervisorConn) -> str:
    """The secret text (proxmox token, vmware password), or for hyperv the key file's PATH."""
    path = secret_path(secrets_dir, conn)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        raise _fail(path, "missing") from None
    except OSError as e:
        raise _fail(path, f"cannot stat: {e.strerror}") from None
    if why := _mode_problem(st):
        raise _fail(path, why)
    if conn.kind == "hyperv":
        if st.st_size == 0:
            raise _fail(path, "empty")
        return str(path)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        raise _fail(path, f"cannot open: {e.strerror}") from None
    with os.fdopen(fd, "rb") as f:
        st2 = os.fstat(f.fileno())
        if (st2.st_dev, st2.st_ino) != (st.st_dev, st.st_ino) or _mode_problem(st2):
            raise _fail(path, "changed while being read")
        raw = f.read(_MAX_BYTES + 1)
    if len(raw) > _MAX_BYTES:
        raise _fail(path, f"larger than {_MAX_BYTES} bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise _fail(path, "not valid UTF-8") from None
    text = text.removesuffix("\n")
    if not text.strip():
        raise _fail(path, "empty")
    if _CTRL_RE.search(text):
        raise _fail(path, "must be one line with no control characters")
    if text != text.strip():
        raise _fail(path, "leading or trailing whitespace")
    return text
