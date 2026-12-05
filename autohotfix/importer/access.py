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
IPv6 addresses (``own_addresses``, the same reads the board certificate uses, 0078 r3). A host
that sees the appliance through NAT records the NAT address and is named too (README: keep the
appliance and its hosts on one routed network without NAT).

``paste_line`` is the exact line a person puts in a host's authorized_keys by hand when the
board cannot re-key it (same key, same comment, the new address).
"""

from __future__ import annotations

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
        out[r.host_id] = r
    return out


def mismatched(cfg: Config, store: Store, own: Collection[str]) -> list[Mismatch]:
    """The live-config hosts whose recorded ``from_addr`` is none of ``own``, in config order."""
    have = {canonical(a) for a in own}
    rows = recorded(store)
    out = []
    for h in cfg.hosts:
        r = rows.get(h.id)
        if r is None:
            continue
        frm = canonical(r.payload["from_addr"])
        if frm not in have:
            out.append(Mismatch(h.id, getattr(h, "addr", ""), frm, r.at))
    return out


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
