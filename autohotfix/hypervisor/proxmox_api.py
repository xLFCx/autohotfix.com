# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Proxmox VE API client over the pinned HTTPS (decision 0050). The secret never leaves the header."""

import json
import urllib.parse
from typing import Any

from autohotfix.config.model import HypervisorConn
from autohotfix.hypervisor.base import Clock, HvFailed, Sleep
from autohotfix.hypervisor.https import PinnedHttps

POLL_S = 2.0


def pve_path(*segments: object) -> str:
    return "/api2/json/" + "/".join(urllib.parse.quote(str(s), safe="") for s in segments)


class PveApi:
    def __init__(self, conn: HypervisorConn, secret: str, https: PinnedHttps) -> None:
        self._auth = f"PVEAPIToken={conn.token_id}={secret}"
        self._https = https

    def _call(self, method: str, path: str, params: dict) -> Any:
        headers = {"Authorization": self._auth, "Accept": "application/json"}
        body = None
        if method == "GET":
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
    """True when the task stopped with exitstatus OK, False on any other exit; HvFailed past the deadline."""
    deadline = clock() + timeout_s
    path = pve_path("nodes", node, "tasks", upid, "status")
    while True:
        st = api.get(path)
        if isinstance(st, dict) and st.get("status") == "stopped":
            return st.get("exitstatus") == "OK"
        if clock() >= deadline:
            raise HvFailed("proxmox task did not finish before the deadline")
        sleep(POLL_S)
