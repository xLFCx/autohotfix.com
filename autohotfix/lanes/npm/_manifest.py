# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""npm manifest pin edit and lock-file diff (decision 0010). Pure functions, no I/O.

`sync_package_json` rewrites only the version inside the one `"<name>": "<spec>"` pair of a
direct dependency, keeping the `^`/`~` prefix and every other byte. The lock functions read
`package-lock.json` (v2/v3) and judge each lock path on its own: a package at two paths is
two independent `Change`s.
"""

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote, urlsplit

from autohotfix.engine.decide import Change
from autohotfix.lanes.pins import PinSyncRefused
from autohotfix.versions.pep440 import InvalidVersion
from autohotfix.versions.semver import SemVer, npm_normalize, npm_package_name

_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies")
_REGISTRY = "https://registry.npmjs.org/"


class LockError(Exception):
    """package-lock.json cannot be read as a v2/v3 lock."""


@dataclass(frozen=True)
class LockEntry:
    version: str
    resolved: str | None
    link: bool
    name: str | None = field(default=None, compare=False)  # an alias's real package


def _check_semver(value: str, what: str) -> str:
    try:
        SemVer.parse(value)
    except (InvalidVersion, ValueError, TypeError):
        raise PinSyncRefused(f"{what}: {value!r} is not a SemVer version") from None
    return value


def sync_package_json(text: str, new: Mapping[str, str]) -> str:
    """Return `text` with each named direct dependency's version replaced."""
    for name, version in new.items():
        try:
            npm_package_name(name)
        except ValueError:
            raise PinSyncRefused(f"{name!r} is not an npm package name") from None
        _check_semver(version, name)
    try:
        doc: Any = json.loads(text)
    except ValueError as e:
        raise PinSyncRefused(f"package.json is not valid JSON ({e})") from None
    if not isinstance(doc, dict):
        raise PinSyncRefused("package.json is not a JSON object")
    if "workspaces" in doc:
        raise PinSyncRefused("package.json has workspaces (not supported)")
    out = text
    for name in sorted(new):
        found = [s for s in _SECTIONS if isinstance(doc.get(s), dict) and name in doc[s]]
        if not found:
            raise PinSyncRefused(f"{name} is not a direct dependency")
        if len(found) > 1:
            raise PinSyncRefused(f"{name} is in more than one of {', '.join(found)}")
        spec = doc[found[0]][name]
        prefix = spec[:1] if isinstance(spec, str) and spec[:1] in ("^", "~") else ""
        if not isinstance(spec, str):
            raise PinSyncRefused(f"{name}: spec {spec!r} is not a string")
        try:
            SemVer.parse(spec[len(prefix) :])
        except (InvalidVersion, ValueError, TypeError):
            raise PinSyncRefused(f"{name}: spec {spec!r} is not X.Y.Z, ^X.Y.Z or ~X.Y.Z") from None
        pair = re.compile(r'("' + re.escape(name) + r'"\s*:\s*")' + re.escape(spec) + r'(")')
        if len(pair.findall(out)) != 1:
            raise PinSyncRefused(
                f'{name}: the "{name}": "{spec}" pair is not in the text exactly once'
            )
        repl = prefix + new[name]
        out = pair.sub(lambda m, r=repl: m[1] + r + m[2], out, count=1)
    expected = json.loads(text)
    for name, version in new.items():
        for s in _SECTIONS:
            if isinstance(expected.get(s), dict) and name in expected[s]:
                old_spec = expected[s][name]
                expected[s][name] = (old_spec[:1] if old_spec[:1] in ("^", "~") else "") + version
    try:
        ok = json.loads(out) == expected
    except ValueError:
        ok = False
    if not ok:
        raise PinSyncRefused("edited package.json differs from the original in more than the specs")
    return out


def read_lock(text: str) -> dict[str, LockEntry]:
    """Lock path -> entry, the `""` root skipped. Every key is validated as a lock path."""
    try:
        doc: Any = json.loads(text)
    except ValueError as e:
        raise LockError(f"package-lock.json is not valid JSON ({e})") from None
    if not isinstance(doc, dict):
        raise LockError("package-lock.json is not a JSON object")
    if doc.get("lockfileVersion") not in (2, 3) or isinstance(doc.get("lockfileVersion"), bool):
        raise LockError(f"unsupported lockfileVersion {doc.get('lockfileVersion')!r} (need 2 or 3)")
    packages = doc.get("packages")
    if not isinstance(packages, dict):
        raise LockError("package-lock.json has no `packages` object")
    out: dict[str, LockEntry] = {}
    for path, raw in packages.items():
        if path == "":
            continue
        try:
            npm_normalize(path)
        except ValueError:
            raise LockError(f"invalid lock path {path!r}") from None
        if not path.startswith("node_modules/"):
            raise LockError(f"invalid lock path {path!r}")
        if not isinstance(raw, dict):
            raise LockError(f"{path}: entry is not an object")
        link = raw.get("link") is True
        version = raw.get("version")
        if not isinstance(version, str):
            if not link or version is not None:
                raise LockError(f"{path}: entry has no string version")
            version = ""
        resolved = raw.get("resolved")
        if resolved is not None and not isinstance(resolved, str):
            raise LockError(f"{path}: resolved is not a string")
        name = raw.get("name")
        if name is not None and not isinstance(name, str):
            raise LockError(f"{path}: name is not a string")
        out[path] = LockEntry(version, resolved, link, name)
    return out


def _touched(old: Mapping[str, LockEntry], new: Mapping[str, LockEntry]) -> list[str]:
    return sorted(p for p, e in new.items() if old.get(p) != e)


def lock_changes(
    old: Mapping[str, LockEntry], new: Mapping[str, LockEntry]
) -> tuple[tuple[Change, ...], tuple[str, ...]]:
    """(added or version-changed paths, sorted; removed paths, sorted)."""
    changes = tuple(
        Change(p, old[p].version if p in old else None, new[p].version)
        for p in sorted(new)
        if p not in old or old[p].version != new[p].version
    )
    return changes, tuple(sorted(p for p in old if p not in new))


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def _tarball(resolved: str) -> tuple[str, str] | None:
    """(package name, file) of a registry tarball URL `<registry><name>/-/<file>.tgz` (a scoped
    name may be written `@scope%2fname`), else None."""
    if not resolved.startswith(_REGISTRY):
        return None
    u = urlsplit(resolved)
    if u.query or u.fragment:
        return None
    rest = resolved[len(_REGISTRY) :]
    name, sep, file = rest.partition("/-/")
    if not sep or not file.endswith(".tgz") or "/" in file:
        return None
    name = unquote(name)
    try:
        npm_package_name(name)
    except ValueError:
        return None
    return name, file


def real_package(path: str, entry: LockEntry) -> str:
    """The package a lock path really holds: an alias (`"x": "npm:<real>@<range>"`) has the
    real name in the entry's `name`; otherwise the path's last segment. Launch review r4: the
    registry facts are looked up for THIS name. Call it only on an entry `lock_refusal`
    passed (`alias_refusal` is None)."""
    return entry.name if entry.name is not None else path.rsplit("node_modules/", 1)[-1]


def alias_refusal(path: str, entry: LockEntry) -> str | None:
    """Launch review r4: a reason when the real package of an entry cannot be told, or its
    tarball is another package or version than the lock says. An entry with a `name` (an
    alias) must resolve to a registry tarball of exactly that name and version; an entry
    without one must not resolve to another package's tarball (a hidden alias)."""
    real = real_package(path, entry)
    try:
        npm_package_name(real)
    except ValueError:
        return f"{path}: cannot tell the real package (name {entry.name!r})"
    tgz = _tarball(entry.resolved or "")
    if tgz is None:
        if entry.name is not None:
            return f"{path}: cannot tell the real package ({entry.resolved} is no registry tarball)"
        return None
    got, file = tgz
    if got != real:
        return f"{path}: the lock names {real} but resolves {got}"
    want = f"{real.rsplit('/', 1)[-1]}-{entry.version}.tgz"
    if file != want:
        return f"{path}: resolves {file}, not version {entry.version}"
    return None


def lock_refusal(old: Mapping[str, LockEntry], new: Mapping[str, LockEntry]) -> str | None:
    """A reason when an added or changed entry is a link, has no `resolved` (final review
    I2c), resolves outside the registry, or resolves from another origin (scheme + host)
    than the old entry at the same path (I2b), or its real package cannot be told (an
    alias, launch review r4: `alias_refusal`)."""
    for path in _touched(old, new):
        entry = new[path]
        if entry.link:
            return f"{path} is a link (workspaces are not supported)"
        if entry.resolved is None:
            return f"{path} has no resolved URL in the new lock"
        if not entry.resolved.startswith(_REGISTRY):
            return f"{path} resolves outside the registry ({entry.resolved})"
        was = old.get(path)
        if was is not None and was.resolved is not None:
            a, b = _origin(was.resolved), _origin(entry.resolved)
            if a != b:
                return f"{path} changes origin ({a} -> {b})"
        if (why := alias_refusal(path, entry)) is not None:
            return why
    return None
