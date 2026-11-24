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
from autohotfix.lanes.npm._manifest import _SECTIONS, LockError, read_lock
from autohotfix.lanes.protocol import InventoryFailed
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


def direct_installed(runner: Runner, tree: Tree) -> dict[str, str]:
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
            names = direct_names(man.decode("utf-8"))
            entries = read_lock(lock.decode("utf-8"))
        except UnicodeDecodeError:
            raise InventoryFailed("package.json or the lock is not UTF-8") from None
        except LockError as e:
            raise InventoryFailed(str(e)) from None
        out: dict[str, str] = {}
        for name in sorted(names):
            entry = entries.get(f"node_modules/{name}")
            if entry is not None and entry.version:
                out[name] = entry.version
        return out
    except _Stop:
        why = next((s.detail for s in lane.steps if not s.ok), "a read did not run")
        raise InventoryFailed(why) from None
    except InventoryFailed:
        raise
    except Exception as e:
        raise InventoryFailed(f"unexpected error: {_exc(e)}") from e
