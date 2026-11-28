# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""npm lane: the packages package.json names directly, with the lock's hoisted versions.

Read-only, as the tree owner (0012): `cat` of package.json and the lock, as the previews
read them. Any read that could not complete is InventoryFailed (0021).
"""

from __future__ import annotations

import json
import posixpath

from autohotfix.config.model import Tree
from autohotfix.lanes._common import _exc, _Lane, _Stop
from autohotfix.lanes.npm._consts import LOCK
from autohotfix.lanes.npm._manifest import _SECTIONS, LockEntry, LockError, read_lock
from autohotfix.lanes.npm._probe import package_name
from autohotfix.lanes.protocol import Installed, InventoryFailed
from autohotfix.target.runner import Runner
from autohotfix.versions.semver import npm_normalize


def direct_names(text: str) -> set[str]:
    try:
        doc = json.loads(text)
    except ValueError as e:
        raise InventoryFailed(f"package.json is not valid JSON ({e})") from None
    if not isinstance(doc, dict):
        raise InventoryFailed("package.json is not a JSON object")
    names: set[str] = set()
    for section in _SECTIONS:
        deps = doc.get(section)
        if deps is None:
            continue
        if not isinstance(deps, dict):
            raise InventoryFailed(f"package.json {section} is not an object")
        for n in deps:
            try:
                names.add(npm_normalize(n))
            except ValueError:
                raise InventoryFailed(f"package.json {section}: invalid name {n!r}") from None
    return names


def _read(runner: Runner, tree: Tree) -> tuple[set[str], dict[str, LockEntry]]:
    """(package.json's direct names, the lock's entries by lock path): the owner check and
    the two reads both listings share."""
    lane = _Lane(runner, tree)
    try:
        if not lane.owner_ok():
            raise _Stop("did_not_run")
        man = lane.read("inventory_manifest", lane.man)
        lock = (
            lane.read("inventory_lock", posixpath.join(tree.path, LOCK))
            if man is not None
            else None
        )
        if man is None or lock is None:
            raise _Stop("did_not_run")
        try:
            return direct_names(man.decode("utf-8")), read_lock(lock.decode("utf-8"))
        except UnicodeDecodeError:
            raise InventoryFailed("package.json or the lock is not UTF-8") from None
        except LockError as e:
            raise InventoryFailed(str(e)) from None
    except _Stop:
        why = next((s.detail for s in lane.steps if not s.ok), "a read did not run")
        raise InventoryFailed(why) from None
    except InventoryFailed:
        raise
    except Exception as e:
        raise InventoryFailed(f"unexpected error: {_exc(e)}") from e


def direct_installed(runner: Runner, tree: Tree) -> dict[str, str]:
    names, entries = _read(runner, tree)
    out: dict[str, str] = {}
    for name in sorted(names):
        entry = entries.get(f"node_modules/{name}")
        if entry is not None and entry.version:
            out[name] = entry.version
    return out


def installed_all(runner: Runner, tree: Tree) -> tuple[Installed, ...]:
    """Every lock entry that is an installed package (decision 0064 rule 1). Links and
    entries without a version are skipped; a name that does not normalise is InventoryFailed.
    An alias is reported under the entry's `name` (the real package), `where` its lock path.
    `direct` = a top-level path whose name package.json lists."""
    names, entries = _read(runner, tree)
    out: list[Installed] = []
    for path, entry in entries.items():
        if entry.link or not entry.version:
            continue
        raw = package_name(path)
        try:
            pname = npm_normalize(raw)
            name = pname if entry.name is None else npm_normalize(entry.name)
        except ValueError:
            bad = raw if entry.name is None else entry.name
            raise InventoryFailed(f"lock path {path!r}: invalid package name {bad!r}") from None
        direct = path == f"node_modules/{raw}" and pname in names
        out.append(Installed(name, entry.version, path, direct))
    return tuple(sorted(out, key=lambda i: (i.name, i.where)))
