# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Inventory facts to config proposals (decision 0054 r7). Writes proposals only, never config.

Source string: `inventory` (decision 0054 r7). A value is skipped when the config already holds
it. "Holds" is decided by passing the proposed value through the loader's own builders and
comparing the result with the host's model object, so defaults and spelling can never make an
equal value look different; no second path resolver exists.
"""

from __future__ import annotations

from typing import Any

from autohotfix.config import _hypervisors as _hv
from autohotfix.config import _validate as v
from autohotfix.config.model import Config, Host
from autohotfix.inventory.trees import FoundTree
from autohotfix.state.store import Store

SOURCE = "inventory"
KEYS = ("os", "trees", "units", "web", "hypervisor")


def host_values(
    found: tuple[FoundTree, ...],
    importers: dict[str, tuple[str, ...]],
    web: list[dict] | None = None,
    hv_match: dict | None = None,
    os_name: str | None = None,
) -> dict[str, Any]:
    """Values keyed by path suffix. A key whose input is None is left out entirely."""
    managed = [t for t in found if t.managed]
    units = sorted({u for t in managed for u in importers.get(t.path, ())})
    out: dict[str, Any] = {}
    if os_name is not None:
        out["os"] = os_name
    if managed:  # nothing found must never read as "propose an empty list"
        out["trees"] = [
            {
                "path": t.path, "kind": t.kind, "owner": t.owner, "manifest": t.manifest,
                "units": list(importers.get(t.path, ())), "enabled": True,
            }
            for t in managed
        ]  # fmt: skip
    if units:
        out["units"] = [{"name": u, "pickup": "restart"} for u in units]
    if web:  # an empty web is "nothing found", never a proposal to clear
        out["web"] = web
    if hv_match is not None:
        out["hypervisor"] = hv_match
    return out


def _model(key: str, value: Any) -> Any:
    """The model object the loader would build from `value` at this key."""
    p = f"$.{key}"
    if key == "os":
        return value
    if key == "hypervisor":
        return _hv.guest(value, p)
    build = {"trees": v._tree, "units": v._unit, "web": v._web}[key]
    return v._items({key: value}, key, "$", build)


def _pickup(u: Any) -> str:
    k = u.pickup
    if k.kind == "graceful":
        return f"graceful:{k.cmd}"
    return f"drain:{k.secs}" if k.kind == "drain" else k.kind


def _unit_doc(u: Any) -> dict:
    d: dict[str, Any] = {"name": u.name, "pickup": _pickup(u)}
    if u.precheck is not None:
        d["precheck"] = u.precheck
    if u.health:
        d["health"] = [{"url": h.url, "expect": h.expect} for h in u.health]
    if u.ports is not None:
        d["ports"] = list(u.ports)
    return d


def _tree_doc(t: Any) -> dict:
    return {
        "path": t.path, "kind": t.kind, "owner": t.owner, "manifest": t.manifest,
        "units": list(t.units), "enabled": t.enabled,
    }  # fmt: skip


def _web_doc(w: Any) -> dict:
    d: dict[str, Any] = {"server": w.server, "configtest": w.configtest, "reload": w.reload}
    if w.vhosts:
        d["vhosts"] = [
            {k: val for k, val in (("name", x.name), ("health", x.health), ("tree", x.tree))
             if val is not None}
            for x in w.vhosts
        ]  # fmt: skip
    return d


_DOCS = {"trees": (_tree_doc, "path"), "units": (_unit_doc, "name"), "web": (_web_doc, "server")}


def _fill(old: dict, new: dict) -> dict:
    """The operator's entry, plus only the fields it does not have."""
    out = dict(old)
    for k, val in new.items():
        if k not in out:
            out[k] = val
    return out


def _merge_entry(key: str, old: dict, new: dict, gone: list[str]) -> dict:
    out = _fill(old, new)
    if key == "trees":  # attach newly found importing units, keep the operator's order
        out["units"] = [*old.get("units", []), *(u for u in new.get("units", [])
                                                 if u not in old.get("units", []))]  # fmt: skip
    elif key == "web":
        out["vhosts"], lost = _merge_list("vhosts", old.get("vhosts", []), new.get("vhosts", []))
        gone += [f"{old['server']} vhost {n}" for n in lost]
    return out


def _merge_list(key: str, current: list, found: list) -> tuple[list, list[str]]:
    """(merged, configured-but-not-found keys): current entries keep every field they have,
    found entries fill only absent fields or are appended (decision 0054 r7)."""
    ident = "name" if key == "vhosts" else _DOCS[key][1]
    by_new = {e[ident]: e for e in found}
    nested: list[str] = []  # entries missing inside a kept entry (a web server's vhosts)
    merged = [
        _merge_entry(key, e, by_new[e[ident]], nested) if e[ident] in by_new else e for e in current
    ]
    have = {e[ident] for e in current}
    merged += [e for e in found if e[ident] not in have]
    gone = [e[ident] for e in current if e[ident] not in by_new]
    return merged, gone + nested


def _merged(host: Host | None, key: str, value: Any) -> tuple[Any, list[str]]:
    if host is None or key not in _DOCS:
        return value, []
    conv = _DOCS[key][0]
    return _merge_list(key, [conv(x) for x in getattr(host, key)], value)


def _supersede_equal(store: Store, host_id: str, path: str) -> None:
    """The value is already in config: an open inventory proposal at this path is stale and
    could undo an operator edit, so it is superseded (final review I3)."""
    for p in store.open_proposals(host_id):
        if p.source == SOURCE and p.path == path:
            try:
                store.set_proposal_status([p.id], "superseded", SOURCE)
            except ValueError:
                pass  # decided meanwhile: nothing left to supersede


def _equal(host: Host | None, key: str, value: Any) -> bool:
    if host is None:
        return False
    try:
        return _model(key, value) == getattr(host, key)
    except v.Failure:
        return False  # an invalid value is not "equal"; approval will name the problem


def write(
    store: Store,
    cfg: Config | None,
    host_id: str,
    values: dict[str, Any],
    evidence: dict,
    base: Host | None = None,
) -> list[int]:
    """One open proposal per key at `hosts[<host_id>].<key>`; ids in `KEYS` order.

    trees, units and web are MERGED onto the host's current value before the equality skip.
    `evidence` is keyed like `values` and must hold a non-empty dict for every key in `values`
    (r7: evidence = the facts); a missing one raises ValueError before anything is written.
    Configured entries that were not found are kept and listed as `configured, not found`.
    Every evidence records `base_version`, the config version merged against (None with no
    config); `approve` refuses an inventory proposal whose base is not the current version. A
    key skipped as equal supersedes any open inventory proposal at that path (final review I3).
    `base` is the merge base for a host that is not in `cfg` (one built from its open
    `hosts[<id>]` proposal); a host in `cfg` always merges onto the config.
    """
    bad = sorted(set(values) - set(KEYS))
    if bad:
        raise ValueError(f"unknown inventory key(s): {bad}")
    lacking = sorted(k for k in values if not evidence.get(k))
    if lacking:
        raise ValueError(f"no evidence for key(s): {lacking}")
    host = next((h for h in cfg.hosts if h.id == host_id), None) if cfg else None
    if host is None and base is not None and base.id == host_id:
        host = base  # a host only in an open hosts[<id>] proposal: that value is the base
    ids: list[int] = []
    base_version = cfg.version if cfg is not None else None
    for key in KEYS:
        if key not in values:
            continue
        path = f"hosts[{host_id}].{key}"
        value, gone = _merged(host, key, values[key])
        if _equal(host, key, value):
            _supersede_equal(store, host_id, path)
            continue
        ev = dict(evidence[key]) | {"base_version": base_version}
        if gone:
            ev["configured, not found"] = gone
        ids.append(store.add_proposal(SOURCE, host_id, path, value, ev))
    return ids
