# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""A `Store` over a `mode=ro` connection, for commands that must write nothing (0063 r8).

`Store.__init__` creates the file, chmods it, switches it to WAL and migrates it. None of that
may happen here, so `open_read_only` builds the object without it: reads work, any write raises
`sqlite3.OperationalError`. A DB whose newest applied migration is not the package's newest
raises `StateTooOld`, because reading it with this version's queries would be a guess (0021).
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from urllib.parse import quote

from autohotfix.state.store import Store


class StateTooOld(Exception):
    def __init__(self, have: str, want: str) -> None:
        if have > want:  # zero-padded versions: string order is migration order
            msg = f"state DB is at migration {have}, newer than this version ({want}): "
            msg += "upgrade autohotfix"
        else:
            msg = f"state DB is at migration {have}, this version needs {want}: "
            msg += "run any writing command first"
        super().__init__(msg)
        self.have = have
        self.want = want


class _ReadOnlyStore(Store):
    def __init__(self, path: Path) -> None:  # deliberately not Store.__init__
        self._path = Path(path)
        uri = f"file:{quote(str(self._path.resolve()))}?mode=ro"
        self._conn = sqlite3.connect(uri, uri=True, timeout=5.0)

    def applied(self) -> str:
        row = self._conn.execute("SELECT max(version) FROM schema_migrations").fetchone()
        return row[0] or ""


def open_read_only(path: Path) -> Store:
    store = _ReadOnlyStore(path)
    try:
        have = store.applied()
        want = max(v for v, _ in store._migrations())
        if have != want:
            raise StateTooOld(have, want)
    except BaseException:
        store.close()
        raise
    return store
