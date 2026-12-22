# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""SQLite state store: config proposals and the append-only action ledger (only `run_summary`
rows may be deleted, the newest RUN_SUMMARY_KEEP kept: migration 0008, launch review B6)."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from collections.abc import Collection, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path
from typing import Any

from autohotfix._time import utc_now_iso
from autohotfix.config import _path

_DECISIONS = frozenset({"approved", "rejected", "superseded"})
# `run` writes one per run (engine/run.py); the only ledger kind that may be deleted
# (migration 0008, launch review B6): `append_run_summary` keeps the newest ones.
RUN_SUMMARY = "run_summary"
# p27 G5 F: the first prune after migration 0008 may meet a long backlog of summaries; it is
# deleted PRUNE_CHUNK rows per transaction, and a prune that removed at least VACUUM_AFTER rows
# is followed by one VACUUM (the steady prune removes one row per run and never vacuums).
PRUNE_CHUNK = 1000
VACUUM_AFTER = 1000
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


def _ledger_row(r: tuple) -> LedgerRow:
    return LedgerRow(r[0], r[1], r[2], r[3], json.loads(r[4]))


def _now() -> str:
    return utc_now_iso()


def _dumps(obj: Any) -> str:
    # allow_nan=False: NaN/Infinity are not JSON. Raises TypeError/ValueError.
    return json.dumps(obj, allow_nan=False, sort_keys=True)


def _rollback_quietly(c: sqlite3.Connection) -> None:
    """Roll back an open write transaction without ever replacing the error being handled.

    A failed COMMIT can leave no transaction to roll back, or a connection that cannot roll
    back; either way the caller's original exception must be the one that propagates.
    """
    try:
        if c.in_transaction:
            c.execute("ROLLBACK")
    except sqlite3.Error:
        pass


def _check_host_id(host_id: str | None, path: str) -> None:
    try:
        segs = _path.parse(path)
    except _path.PathError as e:
        raise ValueError(f"unparseable proposal path {path!r}: {e}") from None
    name, key = segs[0]
    want = key if name == "hosts" and key is not None else None
    if host_id != want:
        raise ValueError(
            f"host_id {host_id!r} does not match path {path!r} (expected host_id {want!r})"
        )


class Claim:
    """Proposals held by Store.claim_proposals; ledger rows queued here commit with them."""

    def __init__(self, proposals: list[Proposal]) -> None:
        self.proposals = proposals
        self._rows: list[tuple[str, str | None, str]] = []

    def ledger(self, kind: str, host_id: str | None, payload: dict) -> None:
        self._rows.append((kind, host_id, _dumps(payload)))  # serialise now: fail before commit


class Store:
    def __init__(self, path: Path, *, busy_timeout: float = 5.0) -> None:
        path = Path(path)
        # Create with 0600 before sqlite touches it, so it is never world-readable.
        os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
        os.chmod(path, 0o600)
        self._path = path
        self._conn = sqlite3.connect(path, isolation_level=None, timeout=busy_timeout)
        try:
            self._conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout * 1000)}")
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
                _rollback_quietly(c)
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

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """One write transaction (BEGIN IMMEDIATE) for state modules; rolls back on error."""
        c = self._conn
        c.execute("BEGIN IMMEDIATE")
        try:
            yield c
            c.execute("COMMIT")
        except BaseException:
            _rollback_quietly(c)
            raise

    # -- proposals -------------------------------------------------------

    def add_proposal(
        self, source: str, host_id: str | None, path: str, value: Any, evidence: dict
    ) -> int:
        """Record an open proposal, superseding any open one with the same host_id and path.

        `host_id` must agree with the path: a path starting `hosts[<id>]` needs host_id ==
        <id> (exact), any other path needs host_id None. An unparseable path, or a mismatch,
        raises ValueError and writes nothing.
        """
        _check_host_id(host_id, path)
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
            _rollback_quietly(c)
            raise
        assert cur.lastrowid is not None
        return cur.lastrowid

    _COLS = "id, created_at, source, host_id, path, value, evidence, status"

    @staticmethod
    def _row(r: tuple) -> Proposal:
        return Proposal(r[0], r[1], r[2], r[3], r[4], json.loads(r[5]), json.loads(r[6]), r[7])

    def open_proposals(self, host_id: str | None = None) -> list[Proposal]:
        sql = f"SELECT {self._COLS} FROM proposals WHERE status = 'open'"
        args: tuple = ()
        if host_id is not None:
            sql += " AND host_id = ?"
            args = (host_id,)
        rows = self._conn.execute(sql + " ORDER BY id", args).fetchall()
        return [self._row(r) for r in rows]

    def get_proposal(self, proposal_id: int) -> Proposal:
        """The proposal with this id, whatever its status. LookupError if unknown."""
        r = self._conn.execute(
            f"SELECT {self._COLS} FROM proposals WHERE id = ?", (proposal_id,)
        ).fetchone()
        if r is None:
            raise LookupError(f"unknown proposal id {proposal_id}")
        return self._row(r)

    def _check_open(self, ids: list[int]) -> list[Proposal]:
        # Caller holds the write transaction. Unknown -> LookupError, not open -> ValueError.
        if len(set(ids)) != len(ids):
            raise ValueError("duplicate proposal ids")
        props = [self.get_proposal(pid) for pid in ids]
        for p in props:
            if p.status != "open":
                raise ValueError(f"proposal {p.id} is not open (status {p.status!r})")
        return props

    def _mark(self, ids: list[int], status: str, by: str) -> None:
        # Caller holds the write transaction. Transitions only from 'open'.
        marks = ",".join("?" * len(ids))
        cur = self._conn.execute(
            f"UPDATE proposals SET status = ?, decided_by = ?, decided_at = ? "
            f"WHERE id IN ({marks}) AND status = 'open'",
            (status, by, _now(), *ids),
        )
        if cur.rowcount != len(ids):
            raise ValueError("a proposal is no longer open; nothing changed")

    def set_proposal_status(self, ids: list[int], status: str, by: str) -> None:
        """Decide open proposals. All-or-nothing, and only from 'open'.

        LookupError for an unknown id, ValueError for a bad status, a duplicate id, or any
        proposal that is not open (a decision is final; superseded rows stay superseded).
        """
        if status not in _DECISIONS:
            raise ValueError(f"status must be one of {sorted(_DECISIONS)}, got {status!r}")
        ids = list(ids)
        if not ids:
            raise ValueError("no proposals given")
        c = self._conn
        c.execute("BEGIN IMMEDIATE")
        try:
            self._check_open(ids)
            self._mark(ids, status, by)
            c.execute("COMMIT")
        except BaseException:
            _rollback_quietly(c)
            raise

    @contextmanager
    def claim_proposals(self, ids: list[int], status: str, by: str) -> Iterator[Claim]:
        """Hold a write transaction while the caller acts on open proposals, then decide them.

        On entry (inside BEGIN IMMEDIATE) every id must exist (LookupError) and be open
        (ValueError). The body gets a Claim with the proposals in `ids` order and may queue
        ledger rows. A clean exit marks them `status` and inserts the queued rows in the SAME
        transaction, then commits. Any exception rolls everything back and propagates.

        While the claim is held, every other writer (add_proposal, another decision) waits
        (busy_timeout), so a claimed proposal cannot be superseded or decided underneath.
        """
        if status not in _DECISIONS:
            raise ValueError(f"status must be one of {sorted(_DECISIONS)}, got {status!r}")
        ids = list(ids)
        if not ids:
            raise ValueError("no proposals given")
        c = self._conn
        c.execute("BEGIN IMMEDIATE")
        try:
            claim = Claim(self._check_open(ids))
            yield claim
            self._mark(ids, status, by)
            for kind, host_id, payload_json in claim._rows:
                c.execute(
                    "INSERT INTO ledger (at, kind, host_id, payload) VALUES (?, ?, ?, ?)",
                    (_now(), kind, host_id, payload_json),
                )
            c.execute("COMMIT")
        except BaseException:
            _rollback_quietly(c)
            raise

    # -- ledger ----------------------------------------------------------

    def ledger_insert(
        self, c: sqlite3.Connection, kind: str, host_id: str | None, payload: dict
    ) -> int:
        """INSERT a ledger row inside the caller's open transaction (no BEGIN, no COMMIT)."""
        cur = c.execute(
            "INSERT INTO ledger (at, kind, host_id, payload) VALUES (?, ?, ?, ?)",
            (_now(), kind, host_id, _dumps(payload)),
        )
        assert cur.lastrowid is not None
        return cur.lastrowid

    def ledger_append(self, kind: str, host_id: str | None, payload: dict) -> int:
        c = self._conn
        c.execute("BEGIN IMMEDIATE")
        try:
            row_id = self.ledger_insert(c, kind, host_id, payload)
            c.execute("COMMIT")
        except BaseException:
            _rollback_quietly(c)
            raise
        return row_id

    def ledger_last_id(self) -> int:
        """The newest ledger row id, 0 when empty: growth without decoding the ledger."""
        return self._conn.execute("SELECT coalesce(max(id), 0) FROM ledger").fetchone()[0]

    def has_ledger_kind(self, kinds: tuple[str, ...]) -> bool:
        """Whether any ledger row has one of ``kinds``, without decoding a payload."""
        if not kinds:
            raise ValueError("kinds must not be empty")
        marks = ", ".join("?" * len(kinds))
        sql = f"SELECT 1 FROM ledger WHERE kind IN ({marks}) LIMIT 1"
        return self._conn.execute(sql, kinds).fetchone() is not None

    def ledger(
        self,
        host_id: str | None = None,
        since: datetime | None = None,
        *,
        kinds: Collection[str] | None = None,
        not_kinds: Collection[str] | None = None,
        prefix: str | None = None,
    ) -> list[LedgerRow]:
        """The rows, oldest first. `kinds` / `not_kinds` filter in SQL, so a reader decodes only
        the kinds it reads (launch review B6: never every `run_summary`). `prefix` selects every
        kind that starts with it, besides `kinds` when both are given; it is matched as a range,
        so it is case-sensitive, `_` is a plain character and the kind index serves it."""
        sql = "SELECT id, at, kind, host_id, payload FROM ledger WHERE 1=1"
        args: list[Any] = []
        if kinds is not None and not_kinds is not None:
            raise ValueError("pass kinds or not_kinds, not both")
        if prefix is not None and not_kinds is not None:
            raise ValueError("pass prefix or not_kinds, not both")
        either: list[str] = []
        for want, op in ((kinds, "IN"), (not_kinds, "NOT IN")):
            if want is not None:
                if isinstance(want, str) or not want:
                    raise ValueError("kinds must be a non-empty collection of kinds")
                want = tuple(want)
                either.append(f"kind {op} ({', '.join('?' * len(want))})")
                args.extend(want)
        if prefix is not None:
            if not isinstance(prefix, str) or not prefix:
                raise ValueError("prefix must be a non-empty string")
            either.append("(kind >= ? AND kind < ?)")
            args.extend((prefix, prefix[:-1] + chr(ord(prefix[-1]) + 1)))
        if either:
            sql += f" AND ({' OR '.join(either)})"
        if host_id is not None:
            sql += " AND host_id = ?"
            args.append(host_id)
        if since is not None:
            if since.tzinfo is None or since.utcoffset() is None:
                raise ValueError("since must be timezone-aware")
            sql += " AND at >= ?"
            args.append(since.astimezone(UTC).isoformat(timespec="microseconds"))
        rows = self._conn.execute(sql + " ORDER BY id", args).fetchall()
        return [_ledger_row(r) for r in rows]

    def ledger_newest(
        self, kind: str, limit: int, *, before: int | None = None, host_id: str | None = None
    ) -> list[LedgerRow]:
        """The `limit` newest rows of `kind`, newest first; with `before`, only rows whose id is
        below it (the next page of a newest-first walk); with `host_id`, only that host's."""
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise TypeError("limit must be an int")
        if limit < 0:
            raise ValueError("limit must not be negative")
        sql = "SELECT id, at, kind, host_id, payload FROM ledger WHERE kind = ?"
        args: list[Any] = [kind]
        if before is not None:
            sql += " AND id < ?"
            args.append(before)
        if host_id is not None:
            sql += " AND host_id = ?"
            args.append(host_id)
        rows = self._conn.execute(sql + " ORDER BY id DESC LIMIT ?", [*args, limit]).fetchall()
        return [_ledger_row(r) for r in rows]

    def ledger_recent(self, limit: int) -> list[LedgerRow]:
        """The `limit` newest rows of every kind, newest first (the Activity page, 0081 r1). A
        `run_summary` row's payload is only its `outcome` and `reason` (missing ones absent),
        taken in SQL so its rows are never decoded (launch review B6); a summary that is not
        valid JSON gives `{}`."""
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise TypeError("limit must be an int")
        if limit < 0:
            raise ValueError("limit must not be negative")
        sql = (
            "SELECT id, at, kind, host_id, CASE WHEN kind != ? THEN payload "
            "WHEN json_valid(payload) THEN json_patch('{}', json_object("
            "'outcome', json_extract(payload, '$.outcome'), "
            "'reason', json_extract(payload, '$.reason'))) ELSE '{}' END "
            "FROM ledger ORDER BY id DESC LIMIT ?"
        )
        rows = self._conn.execute(sql, (RUN_SUMMARY, limit)).fetchall()
        return [_ledger_row(r) for r in rows]

    def ledger_row(self, row_id: int) -> LedgerRow | None:
        """The row with that id, or None (never recorded, or a pruned `run_summary`)."""
        r = self._conn.execute(
            "SELECT id, at, kind, host_id, payload FROM ledger WHERE id = ?", (row_id,)
        ).fetchone()
        return None if r is None else _ledger_row(r)

    def append_run_summary(self, payload: dict, keep: int) -> int:
        """Append a `run_summary` (host_id None) and, in the same transaction, delete every
        `run_summary` but the newest `keep` (launch review B6; migration 0008 lets only this
        kind be deleted). Returns the new row's id. A backlog beyond the first PRUNE_CHUNK is
        deleted in further transactions and then VACUUMed, both best effort: a database error
        there stops the prune (the next run goes on) and is never raised, since the summary is
        already committed (p27 G5 fix round 1)."""
        if isinstance(keep, bool) or not isinstance(keep, int):
            raise TypeError("keep must be an int")
        if keep < 1:
            raise ValueError("keep must be at least 1")
        c = self._conn
        c.execute("BEGIN IMMEDIATE")
        try:
            row_id = self.ledger_insert(c, RUN_SUMMARY, None, payload)
            removed = self._prune_summaries(c, keep)
            c.execute("COMMIT")
        except BaseException:
            _rollback_quietly(c)
            raise
        total = removed
        while removed == PRUNE_CHUNK:  # a backlog: the rest, one bounded transaction each
            try:  # best effort (fix round 1): the summary is committed; the next run goes on
                c.execute("BEGIN IMMEDIATE")
                try:
                    removed = self._prune_summaries(c, keep)
                    c.execute("COMMIT")
                except BaseException:
                    _rollback_quietly(c)
                    raise
            except sqlite3.Error:
                break
            total += removed
        if total >= VACUUM_AFTER:
            try:  # best effort: the rows are gone either way; only the space is not returned
                c.execute("VACUUM")
            except sqlite3.Error:
                pass
        return row_id

    @staticmethod
    def _prune_summaries(c, keep: int) -> int:
        """Delete at most PRUNE_CHUNK of the oldest `run_summary` rows beyond the newest `keep`
        (inside the caller's transaction); the number deleted."""
        cur = c.execute(
            "DELETE FROM ledger WHERE id IN (SELECT id FROM ledger WHERE kind = ? AND id < "
            "(SELECT id FROM ledger WHERE kind = ? ORDER BY id DESC LIMIT 1 OFFSET ?) "
            "ORDER BY id LIMIT ?)",
            (RUN_SUMMARY, RUN_SUMMARY, keep - 1, PRUNE_CHUNK),
        )
        return max(cur.rowcount, 0)
