# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Proxmox VE API client over the pinned HTTPS (decision 0050). The secret never leaves the
header."""

import json
import re
import urllib.parse
from typing import Any

from autohotfix.config.model import HypervisorConn
from autohotfix.hypervisor.base import Clock, HvFailed, Sleep
from autohotfix.hypervisor.https import CertMismatch, PinnedHttps

POLL_S = 2.0
POLL_FAIL_S = 120.0  # how long the status reads may fail in a row before the wait gives up
_OK_EXIT = re.compile(r"OK|WARNINGS: [0-9]+")


def pve_path(*segments: object) -> str:
    parts = [str(s) for s in segments]
    if any(p in ("", ".", "..") for p in parts):
        raise HvFailed("bad API path segment")
    return "/api2/json/" + "/".join(urllib.parse.quote(p, safe="") for p in parts)


class PveApi:
    def __init__(self, conn: HypervisorConn, secret: str, https: PinnedHttps) -> None:
        for v in (conn.token_id, secret):
            if not isinstance(v, str) or not v or not all(0x20 < ord(c) < 0x7F for c in v):
                raise HvFailed("proxmox credentials must be printable ASCII")
        self._auth = f"PVEAPIToken={conn.token_id}={secret}"
        self._https = https

    def _call(self, method: str, path: str, params: dict) -> Any:
        headers = {"Authorization": self._auth, "Accept": "application/json"}
        body = None
        if method != "POST":  # pveproxy reads the body only for PUT/POST
            if params:
                path += "?" + urllib.parse.urlencode(params)
        else:
            body = urllib.parse.urlencode(params).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        status, _h, raw = self._https.request(method, path, headers, body)
        if not 200 <= status < 300:
            raise HvFailed(f"proxmox API {method} returned HTTP {status}")
        try:
            return json.loads(raw)["data"]
        except (ValueError, KeyError, TypeError):
            raise HvFailed("proxmox API returned an unreadable response") from None

    def get(self, path: str, **params: Any) -> Any:
        return self._call("GET", path, params)

    def post(self, path: str, **params: Any) -> Any:
        return self._call("POST", path, params)

    def delete(self, path: str, **params: Any) -> Any:
        return self._call("DELETE", path, params)


def wait_pve_task(
    api: PveApi, node: str, upid: str, timeout_s: float, sleep: Sleep, clock: Clock
) -> bool:
    """True when the task stopped with exitstatus OK or `WARNINGS: <n>` (it finished and logged
    warnings; Proxmox's own status_is_error does not count that as an error either), False on any
    other exit; HvFailed past the deadline.

    A status read that fails says nothing about the task: it is read again, until the reads
    have failed for POLL_FAIL_S in a row or the deadline passed. A certificate that is not the
    pinned one ends the wait at once."""
    deadline = clock() + timeout_s
    path = pve_path("nodes", node, "tasks", upid, "status")
    failing: float | None = None  # when the current run of failed reads began
    while True:
        asked = clock()
        try:
            st = api.get(path)
            failing = None
        except CertMismatch:
            raise
        except HvFailed:
            failing = asked if failing is None else failing
            if clock() >= deadline or clock() - failing >= POLL_FAIL_S:
                raise
            st = None
        if isinstance(st, dict) and st.get("status") == "stopped":
            return _OK_EXIT.fullmatch(str(st.get("exitstatus"))) is not None
        if clock() >= deadline:
            raise HvFailed("proxmox task did not finish before the deadline")
        sleep(POLL_S)
