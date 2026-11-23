# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""SQLite state store: config proposals and the append-only action ledger."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path
from typing import Any

_DECISIONS = frozenset({"approved", "rejected", "superseded"})
_MIGRATION_RE = re.compile(r"^(\d{4})_[A-Za-z0-9_]+\.sql$")


@dataclass(frozen=True)
class Proposal:
    id: int
    created_at: str
    source: str
    host_id: str | None
    path: str
    value: Any
    evidence: dict
    status: str


@dataclass(frozen=True)
class LedgerRow:
    id: int
    at: str
    kind: str
    host_id: str | None
    payload: dict


def _now() -> str:
    # Fixed-width (always microseconds) so string comparison orders instants.
    return datetime.now(UTC).isoformat(timespec="microseconds")


def _dumps(obj: Any) -> str:
    # allow_nan=False: NaN/Infinity are not JSON. Raises TypeError/ValueError.
    return json.dumps(obj, allow_nan=False, sort_keys=True)


class Store:
    def __init__(self, path: Path) -> None:
        path = Path(path)
        # Create with 0600 before sqlite touches it, so it is never world-readable.
        os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
        os.chmod(path, 0o600)
        self._path = path
        self._conn = sqlite3.connect(path, isolation_level=None, timeout=5.0)
        try:
            self._conn.execute("PRAGMA busy_timeout = 5000")
            self._enable_wal()
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._migrate()
            self._tighten_side_files()
        except BaseException:
            self._conn.close()
            raise

    def close(self) -> None:
        self._conn.close()

    # -- internals -------------------------------------------------------

    def _enable_wal(self) -> None:
        # The rollback->WAL switch needs a lock busy_timeout does not reliably
        # wait on, so concurrent first opens retry with back-off (~5 s total).
        deadline = time.monotonic() + 5.0
        delay = 0.005
        while True:
            try:
                self._conn.execute("PRAGMA journal_mode = WAL")
                return
            except sqlite3.OperationalError as exc:
                msg = str(exc).lower()
                if ("locked" not in msg and "busy" not in msg) or time.monotonic() >= deadline:
                    raise
                time.sleep(delay)
                delay = min(delay * 2, 0.1)

    def _tighten_side_files(self) -> None:
        # sqlite creates -wal/-shm with the main file's mode; enforce regardless.
        for suffix in ("-wal", "-shm"):
            side = self._path.with_name(self._path.name + suffix)
            if side.exists():
                os.chmod(side, 0o600)

    def _migrations(self) -> list[tuple[str, str]]:
        found = []
        for entry in resources.files("autohotfix.state").joinpath("migrations").iterdir():
            m = _MIGRATION_RE.match(entry.name)
            if m:
                found.append((m.group(1), entry.read_text(encoding="utf-8")))
        return sorted(found)

    def _migrate(self) -> None:
        c = self._conn
        c.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations "
            "(version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)"
        )
        for version, sql in self._migrations():
            c.execute("BEGIN IMMEDIATE")
            try:
                # re-check inside the write lock: another process may have applied it
                if c.execute(
                    "SELECT 1 FROM schema_migrations WHERE version = ?", (version,)
                ).fetchone():
                    c.execute("COMMIT")
                    continue
                # executescript would auto-commit; split on statements instead
                self._run_script(sql)
                c.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                    (version, _now()),
                )
                c.execute("COMMIT")
            except BaseException:
                c.execute("ROLLBACK")
                raise

    def _run_script(self, sql: str) -> None:
        # Statement-at-a-time so the surrounding transaction stays ours.
        buf = ""
        for line in sql.splitlines(keepends=True):
            if line.lstrip().startswith("--"):
                continue
            buf += line
            if sqlite3.complete_statement(buf):
                self._conn.execute(buf)
                buf = ""
        if buf.strip():
            raise ValueError("incomplete SQL statement in migration")

    # -- proposals -------------------------------------------------------

    def add_proposal(
        self, source: str, host_id: str | None, path: str, value: Any, evidence: dict
    ) -> int:
        value_json = _dumps(value)
        evidence_json = _dumps(evidence)
        c = self._conn
        c.execute("BEGIN IMMEDIATE")
        try:
            c.execute(
                "UPDATE proposals SET status = 'superseded' "
                "WHERE status = 'open' AND host_id IS ? AND path = ?",
                (host_id, path),
            )
            cur = c.execute(
                "INSERT INTO proposals (created_at, source, host_id, path, value, evidence) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (_now(), source, host_id, path, value_json, evidence_json),
            )
            c.execute("COMMIT")
        except BaseException:
            c.execute("ROLLBACK")
            raise
        assert cur.lastrowid is not None
        return cur.lastrowid

    def open_proposals(self, host_id: str | None = None) -> list[Proposal]:
        sql = (
            "SELECT id, created_at, source, host_id, path, value, evidence, status "
            "FROM proposals WHERE status = 'open'"
        )
        args: tuple = ()
        if host_id is not None:
            sql += " AND host_id = ?"
            args = (host_id,)
        rows = self._conn.execute(sql + " ORDER BY id", args).fetchall()
        return [
            Proposal(r[0], r[1], r[2], r[3], r[4], json.loads(r[5]), json.loads(r[6]), r[7])
            for r in rows
        ]

    def set_proposal_status(self, ids: list[int], status: str, by: str) -> None:
        if status not in _DECISIONS:
            raise ValueError(f"status must be one of {sorted(_DECISIONS)}, got {status!r}")
        ids = list(ids)
        c = self._conn
        c.execute("BEGIN IMMEDIATE")
        try:
            for pid in ids:
                if not c.execute("SELECT 1 FROM proposals WHERE id = ?", (pid,)).fetchone():
                    raise LookupError(f"unknown proposal id {pid}")
            now = _now()
            for pid in ids:
                c.execute(
                    "UPDATE proposals SET status = ?, decided_by = ?, decided_at = ? WHERE id = ?",
                    (status, by, now, pid),
                )
            c.execute("COMMIT")
        except BaseException:
            c.execute("ROLLBACK")
            raise

    # -- ledger ----------------------------------------------------------

    def ledger_append(self, kind: str, host_id: str | None, payload: dict) -> int:
        payload_json = _dumps(payload)
        c = self._conn
        c.execute("BEGIN IMMEDIATE")
        try:
            cur = c.execute(
                "INSERT INTO ledger (at, kind, host_id, payload) VALUES (?, ?, ?, ?)",
                (_now(), kind, host_id, payload_json),
            )
            c.execute("COMMIT")
        except BaseException:
            c.execute("ROLLBACK")
            raise
        assert cur.lastrowid is not None
        return cur.lastrowid

    def ledger(self, host_id: str | None = None, since: datetime | None = None) -> list[LedgerRow]:
        sql = "SELECT id, at, kind, host_id, payload FROM ledger WHERE 1=1"
        args: list[Any] = []
        if host_id is not None:
            sql += " AND host_id = ?"
            args.append(host_id)
        if since is not None:
            if since.tzinfo is None or since.utcoffset() is None:
                raise ValueError("since must be timezone-aware")
            sql += " AND at >= ?"
            args.append(since.astimezone(UTC).isoformat(timespec="microseconds"))
        rows = self._conn.execute(sql + " ORDER BY id", args).fetchall()
        return [LedgerRow(r[0], r[1], r[2], r[3], json.loads(r[4])) for r in rows]
