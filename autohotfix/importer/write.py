# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Write imported hosts into config, and the import's ledger rows (decision 0053 r7-r9).

- No config version exists: every host verified in this import is written as v1 through
  ``approve.bootstrap`` (the first approval, spec §12.6). Otherwise each host is one
  proposal at ``hosts[<id>]``, source ``import``. A version that appears between the check
  and the bootstrap turns the write into proposals (bootstrap refuses, nothing is lost).
- An address already in the current config or in an open ``hosts[...]`` proposal refuses
  ("already imported as <id>"), compared in canonical form (``config.addr.canonical``).
- Host ids are ``h_`` + 8 lowercase hex from ``secrets.token_hex(4)``, re-drawn on a
  collision with the config, an open proposal or this batch.
- Every document is validated by the real config builder before anything is written.
"""

from __future__ import annotations

import copy
import secrets
from collections.abc import Callable, Iterable
from pathlib import Path

from autohotfix._time import utc_now_iso
from autohotfix.approve import bootstrap
from autohotfix.config._validate import Failure, build_config
from autohotfix.config.addr import canonical
from autohotfix.config.load import ConfigError
from autohotfix.config.write import config_dir_versions, load_live
from autohotfix.importer import ImportRefused
from autohotfix.importer.facts import ImportFacts
from autohotfix.importer.keys import IMPORT_ID_RE
from autohotfix.state.store import Store

__all__ = ["IMPORT_ID_RE", "check_addr", "commit", "draw_host_id", "host_doc", "precheck"]

DEPLOY = [["01:00", "05:00"]]
REBOOT = [["03:00", "04:30"]]


def host_doc(host_id: str, addr: str, user: str, facts: ImportFacts, tz: str) -> dict:
    """The config host an import writes (decision 0053 r7)."""
    if not IMPORT_ID_RE.fullmatch(host_id):
        raise ValueError(f"not an import host id: {host_id!r}")
    return {
        "id": host_id,
        "addr": canonical(addr),
        "ssh_user": user,
        "sudo": facts.uid != 0,
        "os": facts.os,
        "approved": False,
        "low_risk_during_watch": False,
        "windows": {"deploy": copy.deepcopy(DEPLOY), "reboot": copy.deepcopy(REBOOT), "tz": tz},
    }


def _taken(store: Store, cfg_dir: Path) -> tuple[dict[str, str], set[str]]:
    """({canonical addr: host id}, {lowercased host ids}) of the config and open proposals."""
    addrs: dict[str, str] = {}
    ids: set[str] = set()
    d = Path(cfg_dir)
    if d.is_dir() and config_dir_versions(d):
        try:
            _, cfg = load_live(d)
        except ConfigError as e:
            raise ImportRefused("config", f"cannot read the config: {e}", True) from None
        for h in cfg.hosts:
            addrs.setdefault(canonical(h.addr), h.id)
            ids.add(h.id.lower())
    for p in store.open_proposals():
        if p.host_id is None:
            continue
        ids.add(p.host_id.lower())
        value = p.value
        if p.path == f"hosts[{p.host_id}]" and isinstance(value, dict):
            value = value.get("addr")
        elif p.path != f"hosts[{p.host_id}].addr":
            continue
        if isinstance(value, str):
            addrs.setdefault(canonical(value), p.host_id)
    return addrs, ids


def _refuse_addr(addrs: dict[str, str], addr: str) -> None:
    if (hid := addrs.get(canonical(addr))) is not None:
        raise ImportRefused("addr", f"already imported as {hid}")


def check_addr(store: Store, cfg_dir: Path, addr: str) -> None:
    """Refuse an address that is already in config or in an open host proposal."""
    _refuse_addr(_taken(store, cfg_dir)[0], addr)


def draw_host_id(
    store: Store,
    cfg_dir: Path,
    batch: Iterable[str] = (),
    token: Callable[[int], str] = secrets.token_hex,
) -> str:
    """A fresh ``h_`` + 8 hex id not used by the config, an open proposal or ``batch``."""
    used = _taken(store, cfg_dir)[1] | {b.lower() for b in batch}
    for _ in range(1000):
        hid = f"h_{token(4)}"
        if IMPORT_ID_RE.fullmatch(hid) and hid not in used:
            return hid
    raise RuntimeError("no free host id after 1000 draws")


def _check(store: Store, cfg_dir: Path, docs: list[dict], by: str) -> None:
    addrs, ids = _taken(store, cfg_dir)
    seen: dict[str, str] = {}
    for d in docs:
        _refuse_addr(addrs, d["addr"])
        if (other := seen.get(canonical(d["addr"]))) is not None:
            raise ImportRefused("addr", f"{d['addr']} is given twice ({other}, {d['id']})")
        seen[canonical(d["addr"])] = d["id"]
        if d["id"].lower() in ids or list(seen.values()).count(d["id"]) > 1:
            raise ImportRefused("write", f"host id {d['id']} is already in use")
    stamped = {"schema": 1, "version": 1, "approved_by": by, "approved_at": utc_now_iso()}
    try:
        build_config({**stamped, "hosts": copy.deepcopy(docs)})
    except Failure as f:
        raise ImportRefused(
            "write", f"the host does not validate: {f.json_path}: {f.problem}"
        ) from None


def precheck(store: Store, cfg_dir: Path, docs: list[dict], by: str) -> None:
    """Everything ``commit`` would refuse, run BEFORE a key is installed (nothing is written)."""
    _check(store, Path(cfg_dir), docs, by)


def commit(
    store: Store,
    cfg_dir: Path,
    docs: list[dict],
    by: str,
    undo: dict[str, dict] | None = None,
    extra: dict[str, str] | None = None,
) -> list[int] | int:
    """Write ``docs``: v1 (returns 1) when no config version exists, else one proposal per
    host (returns their ids). Raises ImportRefused before anything is written. ``undo`` (host
    id -> ``importer.undo.evidence``) goes into each proposal's evidence, so rejecting it can
    print how to remove the installed key. ``extra`` (the board's by/reason/via, decision 0073
    r9) is merged into the evidence last."""
    if not docs:
        raise ValueError("no hosts to write")
    for d in docs:
        if not isinstance(d, dict) or not IMPORT_ID_RE.fullmatch(str(d.get("id"))):
            raise ValueError("every document must be an imported host (host_doc)")
    cfg_dir = Path(cfg_dir)
    _check(store, cfg_dir, docs, by)
    if not (cfg_dir.is_dir() and config_dir_versions(cfg_dir)):
        try:
            return bootstrap(cfg_dir, {"schema": 1, "hosts": copy.deepcopy(docs)}, by, store)
        except ValueError:
            if not (cfg_dir.is_dir() and config_dir_versions(cfg_dir)):
                raise
            _check(store, cfg_dir, docs, by)  # a version appeared meanwhile: proposals
    evidence = {"by": by, "imported_at": utc_now_iso()}
    return [
        store.add_proposal(
            "import",
            d["id"],
            f"hosts[{d['id']}]",
            d,
            evidence | (undo or {}).get(d["id"], {}) | (extra or {}),
        )
        for d in docs
    ]


def ledger_imported(
    store: Store,
    doc: dict,
    facts: ImportFacts,
    key_sha256: str,
    extra: dict[str, str] | None = None,
) -> None:
    """``host_imported`` (decision 0053 r8): facts and the key's fingerprint, no secret.
    ``extra`` (decision 0073 r9) is merged last; None leaves the payload as it was."""
    payload = {
        "host": doc["id"],
        "addr": doc["addr"],
        "user": doc["ssh_user"],
        "uid": facts.uid,
        "os": facts.os,
        "key_sha256": key_sha256,
        "from_addr": facts.from_addr,
    }
    if isinstance(facts.appliance_addr, str):  # fix round 1, I1: NAT is told apart
        payload["appliance_addr"] = facts.appliance_addr
    store.ledger_append("host_imported", doc["id"], payload | (extra or {}))


def ledger_failed(
    store: Store, addr: str, refused: ImportRefused, extra: dict[str, str] | None = None
) -> None:
    """``host_import_failed`` {addr, step, why} (decision 0053 r8); ``why`` is a fixed text.
    ``extra`` (decision 0073 r9) is merged last; None leaves the payload as it was."""
    payload = {"addr": addr, "step": refused.step, "why": refused.why}
    store.ledger_append("host_import_failed", None, payload | (extra or {}))
