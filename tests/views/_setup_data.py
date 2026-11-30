# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Seed helpers for the setup view and page (decision 0072). Example names only."""

from __future__ import annotations

import json

from autohotfix import approve
from autohotfix.config.write import load_live
from autohotfix.state import inventory
from autohotfix.state.store import Store
from tests.observe.test_sample import HOST

CONN = {
    "id": "lab",
    "kind": "proxmox",
    "url": "https://192.0.2.5:8006",
    "token_id": "autohotfix@pve!snap",
    "tls_fingerprint": "ab" * 32,
}
HV = {
    "kind": "proxmox",
    "cluster": "lab",
    "vmid": 101,
    "node": "n1",
    "guest_type": "qemu",
    "pre_risky": "snapshot",
}
SHA = "SHA256:" + "a" * 43


def world(store: Store, cfg_dir, hosts=None, conns=None):
    """Bootstrap a config (default: web1 at 192.0.2.10); return its Config."""
    doc: dict = {"schema": 1, "hosts": hosts or [dict(HOST)]}
    if conns:
        doc["hypervisors"] = conns
    approve.bootstrap(cfg_dir, doc, "op", store)
    return load_live(cfg_dir)[1]


def discovered(store: Store, addr, ssh=True, mac=None, os_guess="debian-12", supported=True):
    keys = json.dumps([{"type": "ssh-ed25519", "sha256": SHA}])
    with store.transaction() as c:
        c.execute(
            "INSERT OR REPLACE INTO discovered VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (addr, "2026-11-29T10:00:00+00:00", int(ssh), "SSH-2.0-OpenSSH_9.2", os_guess,
             int(supported), keys if ssh else "[]", mac, ""),
        )  # fmt: skip


def run_row(store: Store, n=0, **over):
    p = {"cidrs": [f"198.51.100.{n}/24"], "own": [], "addresses": 254, "ssh_hosts": 2,
         "outcome": "ok"} | over  # fmt: skip
    store.ledger_append("discover_run", None, p)


def done_host(store: Store, hid="web1"):
    inventory.add(store, hid, {"os": "debian-12"})
