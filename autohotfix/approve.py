# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Approve proposals into a new config version. The only path from proposals to live config.

History is never rewritten: approval, rollback and bootstrap each add a new `v<N>.json`.
Races (two board tabs, two processes) conflict via flock + no-overwrite link; they never
silently overwrite.
"""

from __future__ import annotations

import copy
import json
from datetime import UTC, datetime
from pathlib import Path

from autohotfix.config import _path
from autohotfix.config.load import ConfigError, load_config
from autohotfix.config.write import (
    config_dir_versions,
    config_lock,
    next_number,
    scan_versions,
    write_version,
)
from autohotfix.state.store import Store

__all__ = ["VersionConflict", "approve", "bootstrap", "rollback_to"]


class VersionConflict(Exception):
    def __init__(self, current: int) -> None:
        self.current = current
        super().__init__(f"config is at version {current}; re-read and retry")


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _report_corrupt(store: Store, bad: list) -> None:
    for path, err in bad:
        store.ledger_append("config_corrupt", None, {"file": str(path), "error": err})


def _read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _stamp(doc: dict, number: int, by: str) -> dict:
    doc["version"] = number
    doc["approved_by"] = by
    doc["approved_at"] = _now()
    return doc


def _locked_current(store: Store, d: Path) -> int:
    cur, bad = scan_versions(d)
    _report_corrupt(store, bad)
    if cur is None:
        raise ConfigError(str(d), "$", "no loadable config version exists")
    return cur


def approve(
    store: Store, cfg_dir: Path, proposal_ids: list[int], by: str, base_version: int
) -> int:
    """Apply open proposals onto the current config as a new version; return its number.

    Raises VersionConflict(current) when `base_version` is not the highest loadable version,
    ValueError/LookupError for a bad proposal set, ConfigError when a path cannot be applied or
    the result does not validate (nothing is written, proposals stay open).

    The new number is max(existing, corrupt included)+1, so a corrupt file is never overwritten.
    After the link succeeds, proposals are marked approved and `config_approved` is ledgered. If
    that DB step fails the version STANDS (it is valid and was approved); nothing else is
    recorded and the error propagates, so the caller can see the version exists and the
    proposals are still open.
    """
    cfg_dir = Path(cfg_dir)
    ids = list(proposal_ids)
    if not ids:
        raise ValueError("no proposals given")
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate proposal ids")
    with config_lock(cfg_dir):
        current = _locked_current(store, cfg_dir)
        if base_version != current:
            raise VersionConflict(current)
        by_id = {p.id: p for p in store.open_proposals()}
        for pid in ids:
            if pid not in by_id:
                known = store._conn.execute("SELECT 1 FROM proposals WHERE id = ?", (pid,))
                if known.fetchone() is None:
                    raise LookupError(f"unknown proposal id {pid}")
                raise ValueError(f"proposal {pid} is not open")
        props = sorted((by_id[i] for i in ids), key=lambda p: p.id)
        paths = [p.path for p in props]
        if len(set(paths)) != len(paths):
            raise ValueError("two proposals set the same path")
        src = cfg_dir / f"v{current}.json"
        doc = _read(src)
        diff = []
        for p in props:
            try:
                old = _path.apply(doc, p.path, copy.deepcopy(p.value))
            except _path.PathError as e:
                raise ConfigError(str(src), p.path, str(e)) from None
            diff.append({"path": p.path, "old": old, "new": p.value})
        number = next_number(cfg_dir)
        write_version(cfg_dir, _stamp(doc, number, by))
        store.set_proposal_status([p.id for p in props], "approved", by)
        store.ledger_append(
            "config_approved",
            None,
            {"version": number, "proposal_ids": [p.id for p in props], "diff": diff},
        )
        return number


def rollback_to(cfg_dir: Path, version: int, by: str, store: Store) -> int:
    """Write a NEW version with the content of `version`; return the new number."""
    cfg_dir = Path(cfg_dir)
    with config_lock(cfg_dir):
        current = _locked_current(store, cfg_dir)
        target = cfg_dir / f"v{version}.json"
        if version not in config_dir_versions(cfg_dir):
            raise LookupError(f"no config version {version}")
        load_config(target)  # ConfigError if corrupt
        number = next_number(cfg_dir)
        write_version(cfg_dir, _stamp(_read(target), number, by))
        store.ledger_append(
            "config_rollback",
            None,
            {"from_version": current, "to_content_of": version, "new_version": number},
        )
        return number


def bootstrap(cfg_dir: Path, doc: dict, by: str, store: Store) -> int:
    """Write v1.json (the import confirmation). Refuses if any version file exists."""
    cfg_dir = Path(cfg_dir)
    cfg_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    with config_lock(cfg_dir):
        if config_dir_versions(cfg_dir):
            raise ValueError("config versions already exist; bootstrap refused")
        write_version(cfg_dir, _stamp(copy.deepcopy(doc), 1, by))
        store.ledger_append("config_bootstrap", None, {"version": 1})
        return 1
