# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Does each imported host still accept the appliance's key? (launch review B3, decision 0053
as amended 2026-12-05.)

An import pins the appliance's key with ``from="<appliance address as the host saw it>"``
(``from_addr`` in the ``host_imported`` row; a re-key records it again in ``host_rekeyed``). The
pin stays: a stolen key is useless from anywhere else. When the appliance no longer has that
address, sshd refuses the key and every run is did_not_run for the host. ``mismatched`` names
those hosts: a host in the live config whose newest ``host_imported`` / ``host_rekeyed`` row
records a ``from_addr`` that is not one of this machine's addresses now. A host with no such
row (written by hand, keys installed by hand) is never named.

This machine's addresses are its non-loopback, non-link-local IPv4 addresses and its global
IPv6 addresses (``own_addresses``, the same reads the board certificate uses, 0078 r3).

NAT (fix round 1, I1). A host that reaches the appliance through NAT sees, and pins, the NAT
address, which is never one of the appliance's own. So the import and the re-key also record
``appliance_addr``: the appliance's own source address towards that host (``route_source``,
``ip -j route get <host>``: prefsrc). A row whose ``from_addr`` differs from its
``appliance_addr`` is "through NAT": the appliance cannot see the address the host sees, so it
is never named cut off (``state`` = ``nat``; Setup says "through NAT: not checked"). A row whose
two addresses agree is cut off when the appliance no longer has that address. A row without
``appliance_addr`` (written before this, or when the route could not be read) keeps the plain
check: ``from_addr`` is none of this machine's addresses.

``paste_line`` is the exact line a person puts in a host's authorized_keys by hand when the
board cannot re-key it (same key, same comment, the new address).
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Collection
from dataclasses import dataclass
from pathlib import Path

from autohotfix.board.tls import CertProblem, global_v6
from autohotfix.config.addr import canonical
from autohotfix.config.model import Config
from autohotfix.discover.cidr import own_addresses as v4
from autohotfix.discover.scan import DidNotRun
from autohotfix.importer import install, keys
from autohotfix.localrun import LocalRunner
from autohotfix.state.controls import ControlUnreadable
from autohotfix.state.store import LedgerRow, Store

IMPORTED = "host_imported"
REKEYED = "host_rekeyed"
KINDS = (IMPORTED, REKEYED)


class CannotRead(Exception):
    """This machine's addresses cannot be read: whether a host is cut off cannot be told."""


@dataclass(frozen=True)
class Mismatch:
    host: str
    addr: str  # the host's address (config)
    from_addr: str  # the appliance address its key line allows
    since: str  # the recorded row's time: stable, so an alert keyed on it is stable


def recorded(store: Store) -> dict[str, LedgerRow]:
    """The newest ``host_imported`` / ``host_rekeyed`` row per host (by ledger id). A row of the
    wrong shape raises ``ControlUnreadable`` with its id (never read as "nothing to say")."""
    out: dict[str, LedgerRow] = {}
    for r in store.ledger(kinds=KINDS):
        p = r.payload
        if not isinstance(r.host_id, str) or not isinstance(p, dict):
            raise ControlUnreadable(r.id, f"{r.kind} without host or payload")
        if not isinstance(p.get("from_addr"), str) or not p["from_addr"]:
            raise ControlUnreadable(r.id, f"{r.kind} without from_addr")
        app = p.get("appliance_addr")
        if app is not None and (not isinstance(app, str) or not app):
            raise ControlUnreadable(r.id, f"{r.kind} with a malformed appliance_addr")
        out[r.host_id] = r
    return out


def nat(row: LedgerRow) -> bool:
    """The host sees the appliance through NAT: the two recorded addresses differ."""
    app = row.payload.get("appliance_addr")
    return isinstance(app, str) and canonical(app) != canonical(row.payload["from_addr"])


def state(row: LedgerRow, own: Collection[str]) -> str:
    """``nat`` (not checked), ``ok`` or ``cut`` (the appliance no longer has the address)."""
    if nat(row):
        return "nat"
    have = {canonical(a) for a in own}
    return "ok" if canonical(row.payload["from_addr"]) in have else "cut"


def mismatched(cfg: Config, store: Store, own: Collection[str]) -> list[Mismatch]:
    """The live-config hosts whose recorded ``from_addr`` is none of ``own``, in config order."""
    rows = recorded(store)
    out = []
    for h in cfg.hosts:
        r = rows.get(h.id)
        if r is not None and state(r, own) == "cut":
            frm = canonical(r.payload["from_addr"])
            out.append(Mismatch(h.id, getattr(h, "addr", ""), frm, r.at))
    return out


def route_source(lr: LocalRunner, addr: str) -> str | None:
    """This machine's own source address towards ``addr`` (``ip -j route get``: prefsrc),
    canonical; None when it cannot be read (the row then keeps the plain check)."""
    try:
        r = lr.run(["ip", "-j", "route", "get", canonical(addr)], timeout=10.0)
        if r.rc != 0 or len(r.stdout) > 65536:
            return None
        doc = json.loads(r.stdout.decode("utf-8"))
        src = (
            doc[0]["prefsrc"]
            if isinstance(doc, list) and doc and isinstance(doc[0], dict)
            else None
        )
        return canonical(str(ipaddress.ip_address(src))) if isinstance(src, str) else None
    except Exception:  # noqa: BLE001 - best effort: None keeps today's check
        return None


def own_addresses(lr: LocalRunner) -> frozenset[str]:
    """This machine's IPv4 and global IPv6 addresses, canonical; CannotRead when unreadable."""
    try:
        out = {canonical(str(ip)) for ip, _ in v4(lr)}
        out |= {canonical(a) for a in global_v6(lr)}
    except (DidNotRun, CertProblem, OSError) as e:
        raise CannotRead(f"cannot read this machine's addresses ({type(e).__name__})") from None
    return frozenset(out)


def paste_line(keys_dir: Path, host_id: str, addr: str) -> str | None:
    """``from="<addr>",restrict <the host's appliance key>``, or None when the appliance has no
    usable key for the host (not an imported id, the file missing or not the import's key)."""
    if not keys.IMPORT_ID_RE.fullmatch(host_id):
        return None
    pub = keys.read_pub(Path(keys_dir), host_id)
    if pub is None:
        return None
    try:
        return install.authorized_line(canonical(addr), pub.line)
    except ValueError:
        return None
