# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Build the Backend of one `hypervisors[]` connection (decisions 0050, 0051).

The secret is read first (`read_secret`: `SecretProblem` when the file must not be used). Then,
by kind: proxmox gets a `PveApi` over `PinnedHttps`, vmware a fresh `VimSession` per use over
`PinnedHttps`, hyperv a `PsRunner` with the key file and the run's known_hosts. Nothing is
contacted here. A URL without a port means 443 (the config allows only `https://<host>[:port]`).
"""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlsplit

from autohotfix.config.model import HypervisorConn
from autohotfix.hypervisor.base import Backend, HvFailed
from autohotfix.hypervisor.https import PinnedHttps
from autohotfix.hypervisor.hyperv import HypervBackend
from autohotfix.hypervisor.hyperv_runner import PsRunner
from autohotfix.hypervisor.proxmox import ProxmoxBackend
from autohotfix.hypervisor.proxmox_api import PveApi
from autohotfix.hypervisor.secret import read_secret
from autohotfix.hypervisor.vmware import VmwareBackend
from autohotfix.hypervisor.vmware_soap import VimSession


def _pinned(conn: HypervisorConn) -> PinnedHttps:
    try:
        u = urlsplit(conn.url or "")
        scheme, host, port = u.scheme, u.hostname, u.port or 443
    except ValueError:  # a bad port
        scheme, host, port = "", None, 0
    if scheme != "https" or not host or not conn.tls_fingerprint:
        raise HvFailed(f"connection {conn.id}: no usable https url and pinned fingerprint")
    return PinnedHttps(host, port, conn.tls_fingerprint, kind=conn.kind)


def backend_for(conn: HypervisorConn, secrets_dir: Path, known_hosts: Path) -> Backend:
    """The connection's Backend. Raises SecretProblem (the secret file) or HvFailed."""
    secret = read_secret(Path(secrets_dir), conn)
    if conn.kind == "proxmox":
        return ProxmoxBackend(PveApi(conn, secret, _pinned(conn)), conn.id)
    if conn.kind == "vmware":
        https, user = _pinned(conn), conn.user or ""
        return VmwareBackend(lambda: VimSession(https, user, secret), conn.id)
    if conn.kind == "hyperv":
        return HypervBackend(PsRunner(conn, Path(secret), Path(known_hosts)), conn.id)
    raise HvFailed(f"connection {conn.id}: unknown hypervisor kind {conn.kind!r}")
