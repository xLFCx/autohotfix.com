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
from collections.abc import Sequence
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


_RUN_KINDS = ("discover_run",)
_IMPORT_KINDS = ("host_imported", "host_import_failed")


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


_GUEST = {"kind": str, "cluster": str, "vmid": int, "node": str, "guest_type": str}
_TARGET = {"storage": str, "free": int, "need": int, "usable": bool, "why": str}


def _typed(v: object, t: type) -> bool:
    """`v` is exactly of type `t`: a bool is never an int, a count is never negative."""
    return type(v) is t and not (t is int and v < 0)


def _shaped(d: object, spec: dict[str, type]) -> bool:
    return (
        isinstance(d, dict)
        and d.keys() == spec.keys()
        and all(_typed(d[k], t) for k, t in spec.items())
    )


def _choice(choice: object) -> dict | None:
    """A stored `choice` (decision 0075 r2) when every level has the stored shape, else None:
    the document may be old or hand-edited, and the page skips that host rather than fail."""
    if not isinstance(choice, dict):
        return None
    g, targets = choice.get("guest"), choice.get("targets")
    if not _shaped(g, _GUEST) or g["kind"] != "proxmox":
        return None
    if not isinstance(choice.get("name"), str) or not isinstance(choice.get("why"), str):
        return None
    if not isinstance(targets, list) or not all(_shaped(t, _TARGET) for t in targets):
        return None
    return choice


def same_addr(stored: object, addr: str) -> bool:
    """The inventory document was taken of the host's CURRENT address (decision 0075 r3, r4
    as amended 2026-12-01): a host re-pointed since, or a stored address that is not a
    string, has no choice."""
    return isinstance(stored, str) and canonical(stored) == canonical(addr)


def proxmox_ids(hvs: Sequence[HypervisorConn]) -> frozenset[str]:
    """The ids of the configured proxmox connections: a stored guest's cluster must be one
    (decision 0075 r3, r4 as amended 2026-12-01), else the connection went since inventory."""
    return frozenset(c.id for c in hvs if c.kind == "proxmox")


def _safety_choices(
    hosts_cfg: list[Host], hvs: Sequence[HypervisorConn], store: Store, proposals: Sequence
) -> list[dict]:
    """The hosts `/setup` offers a safety-net choice for (decision 0075 r3): no `hypervisor`
    block, no open `hosts[<id>].hypervisor` proposal, and a well-formed `choice` in the LATEST
    inventory document, taken of the host's current address, whose guest is on a configured
    proxmox connection. Sorted by host id; a malformed or stale document skips its host. `at`
    is the document's time as ISO, which the form posts back (r4 as amended 2026-12-01)."""
    conns = proxmox_ids(hvs)
    out = []
    for h in sorted(hosts_cfg, key=lambda h: h.id):
        if h.hypervisor is not None:
            continue
        if any(p.path == f"hosts[{h.id}].hypervisor" for p in proposals):
            continue
        try:
            got = inventory.latest_with_time(store, h.id)
        except (ValueError, TypeError):  # a zone-less time, or a stored blob that is not JSON
            continue
        if got is None or not isinstance(got[1], dict):
            continue
        if not same_addr(got[1].get("addr"), h.addr):
            continue
        sec = got[1].get("sections")
        hv = sec.get("hypervisor") if isinstance(sec, dict) else None
        c = _choice(hv.get("choice") if isinstance(hv, dict) else None)
        if c is None or c["guest"]["cluster"] not in conns:
            continue
        out.append({"host": h.id, "at": got[0].isoformat(), "guest": c["guest"],
                    "name": c["name"], "why": c["why"], "targets": c["targets"]})  # fmt: skip
    return out


def setup(cfg: Config | None, store: Store, now: datetime, proposals: Sequence = ()) -> dict:
    """With no config version (cfg None, decision 0073 r11): no host is in the config, and
    hypervisors, safety nets, safety choices and next steps are empty. `proposals` are the open
    ones (the page passes what it already read): a host with one for `hosts[<id>].hypervisor`
    has no safety choice."""
    ledger = store.ledger(kinds=_RUN_KINDS + _IMPORT_KINDS)  # never every summary (B6)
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
        "runs": [_run(r) for r in _newest(ledger, _RUN_KINDS, RUNS)],
        "hosts": hosts,
        "imports": [_import(r) for r in _newest(ledger, _IMPORT_KINDS, IMPORTS)],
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
        "safety_choices": _safety_choices(hosts_cfg, hvs, store, proposals),
        "next": [
            {"host": h.id, "steps": _steps(h, store, now)}
            for h in sorted(hosts_cfg, key=lambda h: h.id)
        ],
    }
