# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Which lock paths npm leaves uninstalled on this host (decision 0020). Pure functions, no I/O.

A lock lists the optional builds of every platform (`@next/swc-*`, `@esbuild/*`, `@img/*`);
`npm ci` installs only the ones whose `os`/`cpu`/`libc` admit the host, and leaves out what only
an excluded build needs. So a path is expected to be absent when the lock marks it optional AND
it cannot be reached from the root without going through an excluded optional package. Everything
else must be on disk. This only ever excuses an ABSENT path, never a wrong version.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

_EDGES = ("dependencies", "optionalDependencies", "peerDependencies", "devDependencies")


@dataclass(frozen=True)
class HostPlatform:
    os: str
    cpu: str
    libc: str | None  # None = not proven; an entry's `libc` then excludes nothing


def _admits(value: str, allowed: Any) -> bool:
    """npm's own list rule (npm-install-checks): `any`, `!x` negations, else a match."""
    items = [allowed] if isinstance(allowed, str) else allowed
    if not isinstance(items, list) or not items or items == ["any"]:
        return True
    if "!" + value in items:
        return False
    positive = [x for x in items if not str(x).startswith("!")]
    return value in positive if positive else True


def _optional(entry: Mapping[str, Any]) -> bool:
    return entry.get("optional") is True or entry.get("devOptional") is True


def _excluded(entry: Mapping[str, Any], host: HostPlatform) -> bool:
    return _optional(entry) and not (
        _admits(host.os, entry.get("os"))
        and _admits(host.cpu, entry.get("cpu"))
        and (host.libc is None or _admits(host.libc, entry.get("libc")))
    )


def _find(packages: Mapping[str, Any], path: str, name: str) -> str | None:
    """The lock path `name` resolves to when required from `path`: the nearest node_modules."""
    base = path
    while True:
        found = f"{base}/node_modules/{name}" if base else f"node_modules/{name}"
        if found in packages:
            return found
        if not base:
            return None
        base = base.rpartition("node_modules/")[0].rstrip("/")


def _packages(lock_text: str) -> dict[str, dict[str, Any]]:
    """The lock's `packages`; empty for an unreadable lock, which then excuses nothing."""
    try:
        doc: Any = json.loads(lock_text)
    except ValueError:
        return {}
    packages = doc.get("packages") if isinstance(doc, dict) else None
    if not isinstance(packages, dict) or not all(isinstance(e, dict) for e in packages.values()):
        return {}
    return packages


def optional_paths(lock_text: str) -> frozenset[str]:
    return frozenset(p for p, e in _packages(lock_text).items() if _optional(e))


def left_out(lock_text: str, host: HostPlatform) -> frozenset[str]:
    """Lock paths npm does not install on `host`."""
    packages = _packages(lock_text)
    reached = {""}
    todo = [""]
    while todo:
        path = todo.pop()
        for key in _EDGES:
            if path and key == "devDependencies":
                continue
            deps = packages.get(path, {}).get(key)
            for name in deps if isinstance(deps, dict) else ():
                to = _find(packages, path, name)
                if to is not None and to not in reached and not _excluded(packages[to], host):
                    reached.add(to)
                    todo.append(to)
    return frozenset(p for p, e in packages.items() if p not in reached and _optional(e))
