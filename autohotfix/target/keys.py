# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Which SSH key reaches a host: one ``--key`` for every host, or the per-host key the import
made, ``<keys_dir>/host-<id>.key`` (decision 0053 r5).

``key_for`` is the one place the engine commands (run, lane, reboot, revert) resolve it. A
per-host key that does not exist raises TargetUnreachable, which every caller already treats
as did_not_run (decision 0021): nothing was sent to that host. The key's own mode and type
are checked where it is used (decision 0044).
"""

from __future__ import annotations

import os
from pathlib import Path

from autohotfix._ids import HOST_ID_RE
from autohotfix.config.model import Host
from autohotfix.target._ssh_common import TargetUnreachable


def key_file(keys_dir: Path, host_id: str) -> Path:
    """``<keys_dir>/host-<id>.key``; the id is checked so it can only name a file in the dir."""
    if not isinstance(host_id, str) or not HOST_ID_RE.fullmatch(host_id):
        raise ValueError(f"not a host id: {host_id!r}")
    return Path(keys_dir) / f"host-{host_id}.key"


def key_for(host: Host, key: Path | None, keys_dir: Path | None) -> Path:
    """The key for ``host``: ``key`` when given, else its file in ``keys_dir``."""
    if (key is None) == (keys_dir is None):
        raise ValueError("give exactly one of key and keys_dir")
    if key is not None:
        return Path(key)
    assert keys_dir is not None
    p = key_file(keys_dir, host.id)
    if not os.path.lexists(p):  # a symlink is refused later, by the key's own checks
        raise TargetUnreachable(host.id, f"no key for host {host.id} in {keys_dir}")
    return p
