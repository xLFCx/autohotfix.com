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
    if web is not None:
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


def _equal(host: Host | None, key: str, value: Any) -> bool:
    if host is None:
        return False
    try:
        return _model(key, value) == getattr(host, key)
    except v.Failure:
        return False  # an invalid value is not "equal"; approval will name the problem


def write(
    store: Store, cfg: Config | None, host_id: str, values: dict[str, Any], evidence: dict
) -> list[int]:
    """One open proposal per key at `hosts[<host_id>].<key>`; ids in `KEYS` order.

    `evidence` is keyed like `values`; a key without evidence records {}.
    """
    bad = sorted(set(values) - set(KEYS))
    if bad:
        raise ValueError(f"unknown inventory key(s): {bad}")
    host = next((h for h in cfg.hosts if h.id == host_id), None) if cfg else None
    ids: list[int] = []
    for key in KEYS:
        if key not in values or _equal(host, key, values[key]):
            continue
        ev = evidence.get(key, {})
        ids.append(store.add_proposal(SOURCE, host_id, f"hosts[{host_id}].{key}", values[key], ev))
    return ids
