# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The bootstrapped-state-DB gate every command runs before it opens the store."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from urllib.parse import quote

from autohotfix.state.store import Store


def check_state(state: Path) -> str:
    """'' when ``state`` is a bootstrapped state DB, else a one-line refusal. A mistyped
    path must not become a fresh empty DB with no holds (it is never created here).

    The file is first opened READ-ONLY (final review I2): opening a Store on someone else's
    file would chmod it 600, create our tables and switch it to WAL before the refusal. Only
    a file with a `ledger` table that holds a `config_bootstrap` row is then opened as a
    Store. Any SQLite error on the read-only probe is a refusal."""
    if not state.is_file():
        return f"state DB {state} not found (wrong --state?)"
    try:
        con = sqlite3.connect(f"file:{quote(str(state.resolve()))}?mode=ro", uri=True)
        try:
            has_ledger = con.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'ledger'"
            ).fetchone()
            boot = has_ledger is not None and (
                con.execute(
                    "SELECT 1 FROM ledger WHERE kind = 'config_bootstrap' LIMIT 1"
                ).fetchone()
                is not None
            )
        finally:
            con.close()
    except sqlite3.Error as e:
        return f"cannot read state DB {state}: {type(e).__name__}: {e}"
    if not boot:
        return f"state DB {state} has no config_bootstrap row (wrong --state?)"
    try:
        store = Store(state)
        try:
            boot = any(r.kind == "config_bootstrap" for r in store.ledger())
        finally:
            store.close()
    except Exception as e:  # noqa: BLE001 - cannot read it: do not run
        return f"cannot read state DB {state}: {type(e).__name__}: {e}"
    if not boot:
        return f"state DB {state} has no config_bootstrap row (wrong --state?)"
    return ""
