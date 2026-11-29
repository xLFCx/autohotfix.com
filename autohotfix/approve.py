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
from pathlib import Path

from autohotfix import _person
from autohotfix._time import utc_now_iso
from autohotfix.config import _path
from autohotfix.config.load import ConfigError
from autohotfix.config.write import (
    config_dir_versions,
    config_lock,
    load_version,
    next_number,
    scan_versions,
    tighten_dir,
    write_version,
)
from autohotfix.state import pairing
from autohotfix.state.store import Store

__all__ = [
    "PersonRefused",
    "StaleProposal",
    "VersionConflict",
    "approve",
    "bootstrap",
    "rollback_to",
]


class VersionConflict(Exception):
    def __init__(self, current: int) -> None:
        self.current = current
        super().__init__(f"config is at version {current}; re-read and retry")


# sources whose proposals record `evidence.base_version` and are refused when stale
# (decisions 0054 r7, 0056, 0060 r4)
BASED = frozenset({"inventory", "observe", "person"})
REDO = {"inventory": "re-run inventory", "observe": "re-run observe propose",
         "person": "add it again with proposals add"}  # fmt: skip


class StaleProposal(Exception):
    """A proposal from a BASED source made against an older config version (final review I3):
    approving it could undo an operator's edit made since."""

    def __init__(self, pid: int, base: object, current: int, source: str = "inventory") -> None:
        self.pid, self.base, self.current = pid, base, current
        super().__init__(
            f"proposal {pid} was made against config version {base}, config is at "
            f"{current}: {REDO.get(source, 're-run inventory')}"
        )


class PersonRefused(Exception):
    """A `person` proposal that no longer meets decision 0060 r2/r3 (r6): nothing is written."""

    def __init__(self, pid: int, why: str) -> None:
        self.pid, self.why = pid, why
        super().__init__(f"proposal {pid} is refused: {why}")


def stale_text(p, current: int) -> str | None:
    """What to do about `p` when it is a BASED proposal not made against `current`, else None.
    The one stale rule: `_check_base` and the board's proposals page both use it."""
    if p.source not in BASED:
        return None
    base = p.evidence.get("base_version") if isinstance(p.evidence, dict) else None
    if base != current or isinstance(base, bool):
        return REDO.get(p.source, "re-run inventory")
    return None


def _check_base(props: list, current: int) -> None:
    """Every proposal from a BASED source must have been made against the current version."""
    for p in props:
        if stale_text(p, current) is not None:
            base = p.evidence.get("base_version") if isinstance(p.evidence, dict) else None
            raise StaleProposal(p.id, base, current, p.source)


def _report_corrupt(store: Store, bad: list) -> None:
    for path, err in bad:
        store.ledger_append("config_corrupt", None, {"file": str(path), "error": err})


def _read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _stamp(doc: dict, number: int, by: str) -> dict:
    doc["version"] = number
    doc["approved_by"] = by
    doc["approved_at"] = utc_now_iso()
    return doc


def _require_dir(cfg_dir: Path) -> Path:
    d = Path(cfg_dir)
    if not d.is_dir():
        raise ConfigError(str(d), "$", "config directory does not exist")
    return d


def _locked_current(store: Store, d: Path) -> int:
    cur, bad = scan_versions(d)
    _report_corrupt(store, bad)
    if cur is None:
        raise ConfigError(str(d), "$", "no loadable config version exists")
    return cur


def _segs(path: str) -> list:
    try:
        return _path.parse(path)
    except _path.PathError:
        return []  # apply names the problem


def _whole_host(path: str) -> str | None:
    segs = _segs(path)
    return segs[0][1] if len(segs) == 1 and segs[0][0] == "hosts" else None


def _order(p) -> tuple[bool, int]:
    """Whole-host proposals first, so a host is inserted before its sub-paths are applied."""
    return (_whole_host(p.path) is None, p.id)


def _no_host(store: Store, doc: dict, path: str) -> str | None:
    """A clear refusal for a sub-path of a host that is only in an open proposal (0054 r7)."""
    segs = _segs(path)
    hid = segs[0][1] if len(segs) > 1 and segs[0][0] == "hosts" else None
    hosts = doc.get("hosts") if isinstance(doc.get("hosts"), list) else []
    if hid is None or any(isinstance(h, dict) and h.get("id") == hid for h in hosts):
        return None
    ids = [q.id for q in store.open_proposals(hid) if _whole_host(q.path) == hid]
    first = f"approve its hosts[{hid}] proposal ({ids[0]}) first, or in the same call" if ids \
        else f"no open hosts[{hid}] proposal exists"  # fmt: skip
    return f"host {hid} is not in the config: {first}"


def approve(
    store: Store, cfg_dir: Path, proposal_ids: list[int], by: str, base_version: int,
    *, reason: str | None = None, via: str | None = None,
) -> int:  # fmt: skip
    """Apply open proposals onto the current config as a new version; return its number.

    Raises VersionConflict(current) when `base_version` is not the highest loadable version,
    LookupError for an unknown proposal id, ValueError for a bad proposal set (empty,
    duplicate ids, a proposal that is not open, two proposals on one path), ConfigError when
    `cfg_dir` does not exist, a path cannot be applied, or the result does not validate (nothing is
    written, proposals stay open). StaleProposal when a proposal from a BASED source
    (inventory, observe, person) has an `evidence.base_version` that is not the current
    version (nothing is written, proposals stay open: make it again).

    The proposals are CLAIMED in a DB write transaction (Store.claim_proposals) that re-checks
    they are all open before the file link and marks them approved, with the
    `config_approved` ledger row, right after it; nothing else can supersede or decide them
    in between. If the link fails, the transaction rolls back and nothing changed.

    Remaining window: the link succeeded but the COMMIT failed (disk full, I/O error). Then
    the version STANDS (it is valid and was approved), the proposals stay open, nothing is
    ledgered, and the error propagates so the caller can see the new version exists.

    The new number is max(existing, corrupt included)+1, so a corrupt file is never
    overwritten.
    """
    cfg_dir = _require_dir(cfg_dir)
    ids = list(proposal_ids)
    if not ids:
        raise ValueError("no proposals given")
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate proposal ids")
    with config_lock(cfg_dir):
        current = _locked_current(store, cfg_dir)
        if base_version != current:
            raise VersionConflict(current)
        with store.claim_proposals(ids, "approved", by) as claim:
            props = sorted(claim.proposals, key=_order)
            _check_base(props, current)
            for p in props:
                if p.source == "person" and (why := _person.refusal(p.path, p.value)):
                    raise PersonRefused(p.id, why)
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
                    raise ConfigError(
                        str(src), p.path, _no_host(store, doc, p.path) or str(e)
                    ) from None
                diff.append({"path": p.path, "old": old, "new": p.value})
            number = next_number(cfg_dir)
            claim.ledger(
                "config_approved",
                None,
                {"version": number, "proposal_ids": [p.id for p in props], "diff": diff}
                | ({"via": via, "reason": reason} if via is not None else {}),  # 0070 r5
            )
            write_version(cfg_dir, _stamp(doc, number, by))
        return number


def rollback_to(cfg_dir: Path, version: int, by: str, store: Store, base_version: int) -> int:
    """Write a NEW version with the content of `version`; return the new number.

    Raises VersionConflict(current) when `base_version` is not the highest loadable version
    (a stale rollback must not silently discard a newer approval), LookupError when
    `version` does not exist, ConfigError when `cfg_dir` does not exist or the target is
    corrupt or its version does not match.
    """
    cfg_dir = _require_dir(cfg_dir)
    with config_lock(cfg_dir):
        current = _locked_current(store, cfg_dir)
        if base_version != current:
            raise VersionConflict(current)
        target = cfg_dir / f"v{version}.json"
        if version not in config_dir_versions(cfg_dir):
            raise LookupError(f"no config version {version}")
        load_version(target, version)  # ConfigError if corrupt or its version is not `version`
        number = next_number(cfg_dir)
        write_version(cfg_dir, _stamp(_read(target), number, by))
        store.ledger_append(
            "config_rollback",
            None,
            {"from_version": current, "to_content_of": version, "new_version": number},
        )
        return number


def bootstrap(cfg_dir: Path, doc: dict, by: str, store: Store) -> int:
    """Write v1.json (the import confirmation). Refuses if any version file exists.

    Creates `cfg_dir` (0700) if missing and tightens an existing one to 0700. Decision 0059
    r1: the `config_bootstrap` row records the pair's id (`pairing.bootstrap_id`).
    """
    cfg_dir = Path(cfg_dir)
    cfg_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    tighten_dir(cfg_dir)
    with config_lock(cfg_dir):
        if config_dir_versions(cfg_dir):
            raise ValueError("config versions already exist; bootstrap refused")
        sid, wrote = pairing.bootstrap_id(store, cfg_dir)
        try:
            write_version(cfg_dir, _stamp(copy.deepcopy(doc), 1, by))
        except BaseException:
            if wrote:  # no v1: the new state-id goes with it
                pairing.remove_dir_id(cfg_dir)
            raise
        store.ledger_append("config_bootstrap", None, {"version": 1, "state_id": sid})
        return 1
