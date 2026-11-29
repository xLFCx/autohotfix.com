# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The bootstrapped-state-DB gate every command runs before it opens the store."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from urllib.parse import quote

from autohotfix.state import pairing
from autohotfix.state.init import KIND as STATE_INIT
from autohotfix.state.store import Store

_KINDS = ("config_bootstrap", STATE_INIT)
_NO_ROW = (
    "has no config_bootstrap or state_init row (wrong --state? a new appliance runs "
    "`autohotfix init --state S --config-dir C` first)"
)


def check_state(
    state: Path,
    config_dir: Path | None = None,
    *,
    read_only: bool = False,
    busy_timeout: float = 5.0,
) -> str:
    """'' when ``state`` is a bootstrapped state DB, else a one-line refusal. A mistyped
    path must not become a fresh empty DB with no holds (it is never created here).

    The file is first opened READ-ONLY (final review I2): opening a Store on someone else's
    file would chmod it 600, create our tables and switch it to WAL before the refusal. Only
    a file with a `ledger` table that holds a `config_bootstrap` row (an import's v1) or a
    `state_init` row (`autohotfix init`, final review C1) is then opened as a Store. Any
    SQLite error on the read-only probe is a refusal. Commands that need a config (run,
    lane) still refuse when no config version exists.

    With ``config_dir`` (every command that takes both), the pairing check (decision 0059 r2)
    runs after the read-only probe and before the Store open, itself reading the DB read-only:
    a swapped --state or --config-dir is refused without touching the DB. Commands with no
    config dir (discover, proposals list/reject) skip it.

    ``read_only`` (`notify status`, 0063 r8) stops after the probe and the pairing check: the
    Store open would migrate and switch the DB to WAL. ``busy_timeout`` is the writable Store
    open's lock wait (the board passes board.app.BOARD_BUSY_TIMEOUT, 0069 r5)."""
    if not state.is_file():
        return f"state DB {state} not found (wrong --state? a new one: `autohotfix init`)"
    try:
        con = sqlite3.connect(f"file:{quote(str(state.resolve()))}?mode=ro", uri=True)
        try:
            has_ledger = con.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'ledger'"
            ).fetchone()
            boot = has_ledger is not None and (
                con.execute("SELECT 1 FROM ledger WHERE kind IN (?, ?) LIMIT 1", _KINDS).fetchone()
                is not None
            )
        finally:
            con.close()
    except (sqlite3.Error, RuntimeError) as e:
        return f"cannot read state DB {state}: {type(e).__name__}: {e}"
    if not boot:
        return f"state DB {state} {_NO_ROW}"
    if config_dir is not None and (bad := pairing.check(state, Path(config_dir))):
        return bad
    if read_only:
        return ""
    try:
        store = Store(state, busy_timeout=busy_timeout)
        try:
            boot = store.has_ledger_kind(_KINDS)
        finally:
            store.close()
    except Exception as e:  # noqa: BLE001 - cannot read it: do not run
        return f"cannot read state DB {state}: {type(e).__name__}: {e}"
    if not boot:
        return f"state DB {state} {_NO_ROW}"
    return ""
