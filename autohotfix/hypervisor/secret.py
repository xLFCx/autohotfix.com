# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Read a hypervisor connection's secret file (decisions 0044, 0050).

The file rules live in `autohotfix._secret` (shared with the alert channels): a regular file
(never a symlink), mode 0600, owned by the running user. A problem names the path and the rule
that failed, never any part of the contents.
"""

from __future__ import annotations

from pathlib import Path

from autohotfix._ids import HOST_ID_RE
from autohotfix._secret import SecretProblem, checked_stat, fail, read_secret_file
from autohotfix.config.model import HypervisorConn

__all__ = ["SecretProblem", "read_secret", "secret_path"]

_SUFFIX = {"proxmox": "token", "vmware": "password", "hyperv": "key"}


def secret_path(secrets_dir: Path, conn: HypervisorConn) -> Path:
    suffix = _SUFFIX.get(conn.kind)
    if suffix is None or not HOST_ID_RE.fullmatch(conn.id):
        raise SecretProblem(
            f"connection id or kind is not usable for a secret file name: {conn.id!r}"
        )
    return Path(secrets_dir) / f"{conn.kind}-{conn.id}.{suffix}"


def read_secret(secrets_dir: Path, conn: HypervisorConn) -> str:
    """The secret text (proxmox token, vmware password), or for hyperv the key file's PATH."""
    path = secret_path(secrets_dir, conn)
    if conn.kind == "hyperv":
        if checked_stat(path).st_size == 0:
            raise fail(path, "empty")
        return str(path)
    return read_secret_file(path)
