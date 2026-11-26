# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Typed read accessors over a validated Config. The engine reads config only here."""

from __future__ import annotations

from datetime import datetime

from autohotfix.config.model import Config, Health, Host, Hypervisor, HypervisorConn, Pickup, Unit

_NEVER_AUTO: frozenset[str] = frozenset()


def host(cfg: Config, host_id: str) -> Host:
    for h in cfg.hosts:
        if h.id == host_id:
            return h
    raise LookupError(f"unknown host {host_id}")


def _unit(h: Host, unit: str) -> Unit:
    for u in h.units:
        if u.name == unit:
            return u
    raise LookupError(f"unknown unit {unit} on host {h.id}")


def units_for(cfg: Config, host_id: str, tree_path: str) -> tuple[Unit, ...]:
    """Units of the tree, in the tree's declared order."""
    h = host(cfg, host_id)
    for t in h.trees:
        if t.path == tree_path:
            return tuple(_unit(h, name) for name in t.units)
    raise LookupError(f"unknown tree {tree_path} on host {host_id}")


def pickup(cfg: Config, host_id: str, unit: str) -> Pickup:
    return _unit(host(cfg, host_id), unit).pickup


def health_for(cfg: Config, host_id: str, unit: str) -> tuple[Health, ...]:
    """The unit's own health, then health of every vhost whose tree lists the unit.

    Vhosts are taken in config order; a vhost URL becomes ``Health(url, 200)``.
    No de-duplication is done.
    """
    h = host(cfg, host_id)
    u = _unit(h, unit)
    trees = {t.path for t in h.trees if unit in t.units}
    out = list(u.health)
    for web in h.web:
        for v in web.vhosts:
            if v.tree is not None and v.tree in trees:
                out.append(Health(url=v.health, expect=200))
    return tuple(out)


def never_auto(cfg: Config) -> frozenset[str]:
    """Reserved hook: schema 1 has no never-auto list, so always empty."""
    return _NEVER_AUTO


def is_paused(cfg: Config, host_id: str, now: datetime) -> bool:
    """True while ``now`` is before the host's ``paused_until``. ``now`` must be tz-aware."""
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    until = host(cfg, host_id).paused_until
    return until is not None and now < datetime.fromisoformat(until)


def hypervisor_for(cfg: Config, host_id: str) -> tuple[Hypervisor, HypervisorConn] | None:
    """The host's guest fields and the connection they name; None when it has no hypervisor."""
    g = host(cfg, host_id).hypervisor
    if g is None:
        return None
    for c in cfg.hypervisors:
        if c.id == g.cluster:
            return g, c
    raise LookupError(f"host {host_id} names unknown hypervisor connection {g.cluster}")
