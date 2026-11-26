# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""When each (host, tree, package) first became a candidate (decision 0030's 72 h rule)."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime

from autohotfix.state.store import Store

Key = tuple[str, str, str]


def _iso(dt: datetime) -> str:
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    return dt.astimezone(UTC).isoformat(timespec="microseconds")


def mark_seen(
    store: Store, host_id: str, keys: Iterable[Key], now: datetime
) -> dict[Key, datetime]:
    """Record `keys` (all of `host_id`) as seen; return every key's first_seen.

    Missing keys get `now`; the host's stored keys not in `keys` are deleted (they went away,
    so a return starts fresh). Empty `keys` prunes the whole host and returns {}. A key of
    another host raises ValueError before any write. One transaction.
    """
    keys = list(dict.fromkeys(keys))
    if any(k[0] != host_id for k in keys):
        raise ValueError(f"mark_seen keys must all belong to host {host_id!r}")
    host = host_id
    stamp = _iso(now)
    with store.transaction() as c:
        for _, tree, name in keys:
            c.execute(
                "INSERT OR IGNORE INTO row_seen (host_id, tree, name, first_seen) "
                "VALUES (?, ?, ?, ?)",
                (host, tree, name, stamp),
            )
        keep = set(keys)
        for tree, name in c.execute(
            "SELECT tree, name FROM row_seen WHERE host_id = ?", (host,)
        ).fetchall():
            if (host, tree, name) not in keep:
                c.execute(
                    "DELETE FROM row_seen WHERE host_id = ? AND tree = ? AND name = ?",
                    (host, tree, name),
                )
        out = {
            (host, t, n): datetime.fromisoformat(f)
            for t, n, f in c.execute(
                "SELECT tree, name, first_seen FROM row_seen WHERE host_id = ?", (host,)
            )
        }
    return out


def seen_keys(store: Store, host_id: str) -> set[Key]:
    """The host's stored keys (read-only). The run carries forward the keys of a tree or
    package it could not read this time, so a transient failure does not reset the 72 h
    clock of decision 0030."""
    with store.transaction() as c:
        found = c.execute("SELECT tree, name FROM row_seen WHERE host_id = ?", (host_id,))
        return {(host_id, t, n) for t, n in found.fetchall()}


def first_seen(store: Store, host_id: str) -> dict[Key, datetime]:
    """The host's stored keys with their first_seen (read-only): the reboot phase orders its
    groups by how long each reboot row has waited (decisions 0030, 0049 rule 4)."""
    with store.transaction() as c:
        found = c.execute(
            "SELECT tree, name, first_seen FROM row_seen WHERE host_id = ?", (host_id,)
        )
        return {(host_id, t, n): datetime.fromisoformat(f) for t, n, f in found.fetchall()}
