# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""What the board's setup page shows (decision 0072 r1, r2, r5).

Reads this appliance's own state (discover scans, imports, inventory, observation) and its live
config. A ledger payload not shaped as the engine writes it raises TypeError/ValueError (never
KeyError): the board turns that into "cannot tell". Nothing here writes or connects anywhere.
"""

from __future__ import annotations

import ipaddress
import json
from datetime import datetime
from urllib.parse import urlsplit

from autohotfix.config.addr import canonical
from autohotfix.config.model import Config, Host, HypervisorConn
from autohotfix.state import discovered, inventory
from autohotfix.state.store import LedgerRow, Store
from autohotfix.views.observation import host_status

RUNS = 10
IMPORTS = 20


def _payload(row: LedgerRow) -> dict:
    if not isinstance(row.payload, dict):
        raise TypeError(
            f"ledger row {row.id} ({row.kind}): payload is {type(row.payload).__name__}"
        )
    return row.payload


def _str(p: dict, key: str, row: LedgerRow, *, optional: bool = True) -> str | None:
    v = p.get(key)
    if v is None and optional:
        return None
    if not isinstance(v, str):
        raise TypeError(f"ledger row {row.id} ({row.kind}): {key} is {type(v).__name__}")
    return v


def _int(p: dict, key: str, row: LedgerRow) -> int | None:
    v = p.get(key)
    if v is None:
        return None
    if isinstance(v, bool) or not isinstance(v, int):
        raise TypeError(f"ledger row {row.id} ({row.kind}): {key} is {type(v).__name__}")
    if v < 0:
        raise ValueError(f"ledger row {row.id} ({row.kind}): {key} is negative")
    return v


def _cidrs(p: dict, row: LedgerRow) -> list[str]:
    v = p.get("cidrs", [])
    if not isinstance(v, list) or not all(isinstance(c, str) for c in v):
        raise TypeError(f"ledger row {row.id} ({row.kind}): cidrs is not a list of text")
    for c in v:
        ipaddress.ip_network(c, strict=False)  # ValueError: cannot tell, masked or not
    return list(v)


def _run(row: LedgerRow) -> dict:
    p = _payload(row)
    outcome = _str(p, "outcome", row, optional=False)
    if outcome not in ("ok", "did_not_run"):
        raise ValueError(f"ledger row {row.id}: outcome is {outcome!r}")
    addresses = _int(p, "addresses", row)
    if outcome == "ok" and addresses is None:
        raise TypeError(f"ledger row {row.id} ({row.kind}): addresses is missing")
    return {
        "at": row.at,
        "outcome": outcome,
        "reason": _str(p, "reason", row),
        "addresses": addresses,  # None when planning failed
        "ssh_hosts": _int(p, "ssh_hosts", row),
        "cidrs": _cidrs(p, row),
    }


def _import(row: LedgerRow) -> dict:
    p = _payload(row)
    ok = row.kind == "host_imported"
    return {
        "at": row.at,
        "ok": ok,
        "host": _str(p, "host", row) if ok else None,
        "addr": _str(p, "addr", row, optional=False),
        "user": _str(p, "user", row) if ok else None,
        "os": _str(p, "os", row) if ok else None,
        "key_sha256": _str(p, "key_sha256", row) if ok else None,
        "step": None if ok else _str(p, "step", row),
        "why": None if ok else _str(p, "why", row),
    }


def _newest(rows: list[LedgerRow], kinds: tuple[str, ...], n: int) -> list[LedgerRow]:
    return [r for r in reversed(rows) if r.kind in kinds][:n]


def _hv_addr(c: HypervisorConn) -> str | None:
    if c.kind == "hyperv":
        return c.addr
    return urlsplit(c.url).hostname if c.url else None  # hostname strips IPv6 brackets


def _steps(cfg_host: Host, store: Store, now: datetime) -> list[str]:
    steps = []
    if inventory.latest(store, cfg_host.id) is None:
        steps.append("inventory")
    st = host_status(store, cfg_host.id, now)
    if st["period_start"] is None or not st["complete"]:
        steps.append("watch")
    if not cfg_host.approved:
        steps.append("sign off")
    return steps


def _discovered(store: Store) -> list[discovered.Discovered]:
    """`discovered.all`, with a malformed stored row reported as ValueError (no stored value).

    A real TypeError inside `discovered.all` is reported as "cannot tell" on purpose (0068 r6: a
    page never shows a 500 for stored data)."""
    try:
        with store.transaction() as c:  # `_make` would accept a {} blob as no keys
            raw = list(c.execute("SELECT host_keys, ssh, supported FROM discovered"))
        if not all(isinstance(json.loads(b), list) for b, _, _ in raw):
            raise TypeError("host_keys is not a list")
        # `discovered.all` turns any value into a bool, so a text flag is checked here
        if not all(f in (0, 1) and type(f) is int for _, s, u in raw for f in (s, u)):
            raise TypeError("ssh or supported is not a flag")
        rows = discovered.all(store)
    except (KeyError, IndexError, TypeError, AttributeError, RecursionError) as e:
        raise ValueError("a discovered row has an unexpected shape") from e
    for d in rows:
        keys_ok = all(isinstance(k.type, str) and isinstance(k.sha256, str) for k in d.host_keys)
        texts = (d.addr, d.os_guess, d.seen_at)
        if not (keys_ok and all(isinstance(t, str) for t in texts)) or not (
            d.mac is None or isinstance(d.mac, str)
        ):
            raise ValueError("a discovered row has an unexpected shape")
    return rows


def setup(cfg: Config | None, store: Store, now: datetime) -> dict:
    """With no config version (cfg None, decision 0073 r11): no host is in the config, and
    hypervisors, safety nets and next steps are empty."""
    ledger = store.ledger()
    hosts_cfg = cfg.hosts if cfg is not None else []
    hvs = cfg.hypervisors if cfg is not None else []
    mine = {canonical(h.addr): h.id for h in hosts_cfg}
    hosts = [
        {
            "addr": d.addr,
            "os_guess": d.os_guess,
            "supported": d.supported,
            "keys": [{"type": k.type, "sha256": k.sha256} for k in d.host_keys],
            "mac": d.mac,
            "seen_at": d.seen_at,
            "imported_as": mine.get(canonical(d.addr)),
        }
        for d in _discovered(store)
        if d.ssh
    ]
    return {
        "runs": [_run(r) for r in _newest(ledger, ("discover_run",), RUNS)],
        "hosts": hosts,
        "imports": [
            _import(r) for r in _newest(ledger, ("host_imported", "host_import_failed"), IMPORTS)
        ],
        "hypervisors": [{"id": c.id, "kind": c.kind, "addr": _hv_addr(c)} for c in hvs],
        "safety_nets": [
            {
                "host": h.id,
                "hypervisor": h.hypervisor.cluster,
                "pre_risky": h.hypervisor.pre_risky,
                "backup_storage": h.hypervisor.backup_storage,
            }
            for h in hosts_cfg
            if h.hypervisor is not None
        ],
        "next": [
            {"host": h.id, "steps": _steps(h, store, now)}
            for h in sorted(hosts_cfg, key=lambda h: h.id)
        ],
    }
