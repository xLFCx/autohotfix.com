# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""What a discover scan saw at each address (decision 0052 rule 6): upserted by address."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime

from autohotfix.discover.scan import HostKey, Probe
from autohotfix.state.store import Store

SUPPORTED = frozenset({"debian-12", "debian-13", "ubuntu-22.04", "ubuntu-24.04"})


@dataclass(frozen=True)
class Discovered:
    addr: str
    seen_at: str
    ssh: bool
    banner: str
    os_guess: str
    supported: bool
    host_keys: tuple[HostKey, ...]
    mac: str | None
    why: str


def _clean(text: str) -> str:
    """The banner is attacker-controlled: anything outside printable ASCII becomes `?`."""
    return "".join(ch if 0x20 <= ord(ch) <= 0x7E else "?" for ch in text.rstrip("\r\n")).strip()


def _row(addr: str, probe: Probe, keys: tuple[HostKey, ...], mac: str | None, at: str) -> tuple:
    b = probe.banner
    banner = _clean(f"{b.software} {b.comment}") if b is not None and b.ok else ""
    guess = b.os_guess if b is not None and b.ok else "unknown"
    blob = json.dumps(
        [{"type": k.type, "sha256": k.sha256} for k in keys], sort_keys=True, separators=(",", ":")
    )
    return (
        addr, at, int(probe.ssh), banner, guess, int(guess in SUPPORTED), blob, mac, probe.why,
    )  # fmt: skip


_UPSERT = "INSERT OR REPLACE INTO discovered VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"


def upsert(
    store: Store,
    addr: str,
    probe: Probe,
    keys: tuple[HostKey, ...],
    mac: str | None,
    now: datetime | None = None,
) -> None:
    upsert_many(store, [(addr, probe, keys, mac)], now)


def upsert_many(
    store: Store,
    items: list[tuple[str, Probe, tuple[HostKey, ...], str | None]],
    now: datetime | None = None,
) -> list[Discovered]:
    """One transaction for the whole scan: a failure leaves no partial result. Returns what
    was stored, so a caller never has to read it back."""
    at = (now or datetime.now(UTC)).astimezone(UTC).isoformat(timespec="seconds")
    rows = [_row(a, p, k, m, at) for a, p, k, m in items]
    with store.transaction() as c:
        c.executemany(_UPSERT, rows)
    return [_make(r) for r in rows]


def _make(r: tuple) -> Discovered:
    keys = tuple(HostKey(k["type"], k["sha256"]) for k in json.loads(r[6]))
    return Discovered(r[0], r[1], bool(r[2]), r[3], r[4], bool(r[5]), keys, r[7], r[8])


_COLS = "addr, seen_at, ssh, banner, os_guess, supported, host_keys, mac, why"


def get(store: Store, addr: str) -> Discovered | None:
    with store.transaction() as c:
        r = c.execute(f"SELECT {_COLS} FROM discovered WHERE addr = ?", (addr,)).fetchone()
    return None if r is None else _make(r)


def all(store: Store) -> list[Discovered]:
    with store.transaction() as c:
        rows = c.execute(f"SELECT {_COLS} FROM discovered").fetchall()
    out = [_make(r) for r in rows]
    out.sort(key=lambda d: tuple(int(p) for p in d.addr.split(".")))
    return out
