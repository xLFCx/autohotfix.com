# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Read-only Proxmox probe through the pinned HTTPS (decision 0074 r2, r4, r6).

Three GET steps (version, nodes, each node's storage), a 90 s deadline checked before every
request, and fixed address-free failure texts. The token secret appears only in the header.
"""

import re
import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal

from autohotfix.config.model import HypervisorConn
from autohotfix.hypervisor._proxmox_disks import _ALWAYS, _FILE_BASED
from autohotfix.hypervisor.base import HvFailed
from autohotfix.hypervisor.cert import split_url
from autohotfix.hypervisor.https import CertMismatch, Connect, PinnedHttps
from autohotfix.hypervisor.proxmox_api import PveApi, pve_path

HV_DEADLINE_S = 90
MAX_NODES = 16
_REFUSED = re.compile(r"HTTP (401|403)$")


@dataclass(frozen=True)
class StorageRow:
    node: str
    storage: str
    type: str
    content: str
    active: bool
    snapshot: Literal["yes", "qcow2", "no"]
    backup: bool


@dataclass(frozen=True)
class ProbeResult:
    storages: list[StorageRow]
    nodes_total: int
    nodes_listed: int


class ProbeFailed(HvFailed):
    def __init__(self, step: Literal["pin", "token", "api", "deadline"], text: str) -> None:
        super().__init__(text)
        self.step = step


def _row(node: str, s: dict) -> StorageRow:
    stype = str(s.get("type", ""))
    content = str(s.get("content", ""))
    snap: Literal["yes", "qcow2", "no"] = (
        "yes" if stype in _ALWAYS else "qcow2" if stype in _FILE_BASED else "no"
    )
    return StorageRow(
        node,
        str(s.get("storage", "")),
        stype,
        content,
        s.get("active") == 1 and s.get("enabled") != 0,
        snap,
        "backup" in content.split(","),
    )


def probe(
    conn: HypervisorConn,
    secret: str,
    *,
    connect: Connect | None,
    clock: Callable[[], float],
    stop: threading.Event,
    deadline_s: float = HV_DEADLINE_S,
) -> ProbeResult:
    start = clock()
    host, port = split_url(conn.url or "")
    fp = conn.tls_fingerprint or b""

    def get(path: str) -> Any:
        left = deadline_s - (clock() - start)
        if stop.is_set() or left <= 0:
            failure = ProbeFailed(
                "deadline",
                "stopped: the 90-second limit was reached or the board is stopping; "
                "nothing written",
            )
        else:
            try:
                https = PinnedHttps(host, port, fp, max(1, min(30, left)), connect, kind="proxmox")
                return PveApi(conn, secret, https).get(path)
            except CertMismatch:
                failure = ProbeFailed(
                    "pin", "the certificate changed since it was read; read it again"
                )
            except HvFailed as e:
                text = str(e)
                if _REFUSED.search(text):
                    failure = ProbeFailed("token", "the token was refused")
                else:
                    failure = ProbeFailed("api", text)
        raise failure from None  # outside any except block: nothing chained

    get(pve_path("version"))
    data = get(pve_path("nodes"))
    names = (
        sorted(
            str(n["node"]) for n in data if isinstance(n, dict) and isinstance(n.get("node"), str)
        )
        if isinstance(data, list)
        else []
    )
    rows: list[StorageRow] = []
    for node in names[:MAX_NODES]:
        listing = get(pve_path("nodes", node, "storage"))
        if isinstance(listing, list):
            rows += [_row(node, s) for s in listing if isinstance(s, dict)]
    return ProbeResult(rows, len(names), min(len(names), MAX_NODES))
