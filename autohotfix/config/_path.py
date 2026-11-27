# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Proposal path grammar: `name` or `name[key]` segments joined by '.' outside brackets."""

from __future__ import annotations

from typing import Any

# list name -> field that identifies an element
SELECTOR_FIELDS = {
    "hosts": "id",
    "units": "name",
    "vhosts": "name",
    "trees": "path",
    "web": "server",
}
FORBIDDEN_TOP = frozenset({"version", "approved_by", "approved_at", "schema", "hypervisors"})


class PathError(Exception):
    """The proposal path cannot be applied; str() names what failed."""


def parse(path: str) -> list[tuple[str, str | None]]:
    segs: list[tuple[str, str | None]] = []
    i, n = 0, len(path)
    if not path:
        raise PathError("empty path")
    while True:
        j = i
        while j < n and path[j] not in ".[]":
            j += 1
        name = path[i:j]
        if not name:
            raise PathError(f"empty segment at offset {i}")
        key = None
        if j < n and path[j] == "[":
            k = j + 1
            # brackets are opaque: the key ends at the first ']' followed by '.' or the end
            while k < n and not (path[k] == "]" and (k + 1 == n or path[k + 1] == ".")):
                k += 1
            if k >= n:
                raise PathError("unterminated '['")
            key = path[j + 1 : k]
            if not key:
                raise PathError("empty selector")
            j = k + 1
        elif j < n and path[j] == "]":
            raise PathError(f"unexpected ']' at offset {j}")
        segs.append((name, key))
        if j == n:
            return segs
        if path[j] != ".":
            raise PathError(f"unexpected {path[j]!r} at offset {j}")
        i = j + 1


def apply(doc: dict, path: str, value: Any) -> Any:
    """Set `value` at `path` inside `doc` (mutating); return the old value (None if absent)."""
    segs = parse(path)
    if len(segs) == 1 and segs[0][0] in FORBIDDEN_TOP:
        raise PathError(f"'{segs[0][0]}' is set by approval, not by a proposal")
    cur: Any = doc
    for name, key in segs[:-1]:
        if not isinstance(cur, dict) or name not in cur:
            raise PathError(f"no such key '{name}'")
        nxt = cur[name]
        if key is None:
            cur = nxt
            continue
        field = SELECTOR_FIELDS.get(name)
        if field is None:
            raise PathError(f"'{name}' does not take a [selector]")
        if not isinstance(nxt, list):
            raise PathError(f"'{name}' is not a list")
        matches = [e for e in nxt if isinstance(e, dict) and e.get(field) == key]
        if not matches:
            raise PathError(f"no element of '{name}' has {field} = '{key}'")
        cur = matches[0]
    if not isinstance(cur, dict):
        raise PathError("parent of the final key is not an object")
    name, key = segs[-1]
    if key is not None:
        if len(segs) == 1 and name == "hosts":
            return _put_host(cur, key, value)
        raise PathError("the final segment must be a plain key, not a selector")
    old = cur.get(name)
    cur[name] = value
    return old


def _put_host(doc: dict, host_id: str, value: Any) -> Any:
    """Insert a whole host, or replace the one with this id in place; return the old element."""
    if not isinstance(value, dict) or value.get("id") != host_id:
        raise PathError(f"a whole host must be an object whose id is '{host_id}'")
    hosts = doc.get("hosts")
    if hosts is None:
        hosts = doc["hosts"] = []
    if not isinstance(hosts, list):
        raise PathError("'hosts' is not a list")
    for i, e in enumerate(hosts):
        if isinstance(e, dict) and e.get("id") == host_id:
            hosts[i] = value
            return e
    hosts.append(value)
    return None
