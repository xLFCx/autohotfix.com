# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Strict SemVer 2.0.0 (parse, order), the npm major test and npm name validation.

Numeric identifiers carry no leading zeros (SemVer 2.0.0 sections 2 and 9) and at most 16
digits, since remote data feeds this parser. Build metadata is kept for display and ignored
by ordering, equality and hashing (section 10 and 11).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from autohotfix.versions.pep440 import InvalidVersion

__all__ = ["SemVer", "is_major_bump", "npm_normalize", "npm_package_name"]

_NUM = r"(?:0|[1-9][0-9]{0,15})"
_PRE_ID = rf"(?:{_NUM}|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
_BUILD_ID = r"[0-9A-Za-z-]+"
_RE = re.compile(
    rf"(?P<major>{_NUM})\.(?P<minor>{_NUM})\.(?P<patch>{_NUM})"
    rf"(?:-(?P<pre>{_PRE_ID}(?:\.{_PRE_ID})*))?"
    rf"(?:\+(?P<build>{_BUILD_ID}(?:\.{_BUILD_ID})*))?",
    re.ASCII,
)


@dataclass(frozen=True)
class SemVer:
    major: int
    minor: int
    patch: int
    pre: tuple[str, ...] = ()
    build: tuple[str, ...] = field(default=(), compare=False)

    @classmethod
    def parse(cls, s: str) -> SemVer:
        if not isinstance(s, str):
            raise InvalidVersion(str(s))
        m = _RE.fullmatch(s)
        if m is None:
            raise InvalidVersion(s)
        pre = tuple(m["pre"].split(".")) if m["pre"] else ()
        build = tuple(m["build"].split(".")) if m["build"] else ()
        return cls(int(m["major"]), int(m["minor"]), int(m["patch"]), pre, build)

    def __str__(self) -> str:
        out = f"{self.major}.{self.minor}.{self.patch}"
        if self.pre:
            out += "-" + ".".join(self.pre)
        if self.build:
            out += "+" + ".".join(self.build)
        return out

    def __repr__(self) -> str:
        return f"SemVer({str(self)!r})"

    def _key(self) -> tuple[Any, ...]:
        # A release outranks any of its prereleases; numeric ids rank below alphanumeric
        # ones; with equal leading ids the longer list ranks higher (tuple comparison).
        if not self.pre:
            pre: tuple[Any, ...] = (1, ())
        else:
            pre = (0, tuple((0, int(i), "") if i.isdigit() else (1, 0, i) for i in self.pre))
        return (self.major, self.minor, self.patch, pre)

    def __hash__(self) -> int:
        return hash(self._key())

    def __lt__(self, other: object) -> bool:
        return self._key() < other._key() if isinstance(other, SemVer) else NotImplemented

    def __le__(self, other: object) -> bool:
        return self._key() <= other._key() if isinstance(other, SemVer) else NotImplemented

    def __gt__(self, other: object) -> bool:
        return self._key() > other._key() if isinstance(other, SemVer) else NotImplemented

    def __ge__(self, other: object) -> bool:
        return self._key() >= other._key() if isinstance(other, SemVer) else NotImplemented


def is_major_bump(old: SemVer, new: SemVer) -> bool:
    """What npm's caret treats as breaking (decision 0007): the major rises; or the major
    is 0 on both sides and the minor rises; or major and minor are 0 on both and the patch
    rises."""
    if new.major > old.major:
        return True
    if old.major == new.major == 0:
        if new.minor > old.minor:
            return True
        if old.minor == new.minor == 0:
            return new.patch > old.patch
    return False


def is_prerelease(v: SemVer) -> bool:
    return bool(v.pre)


_PART_RE = re.compile(r"[A-Za-z0-9~-][A-Za-z0-9._~-]*", re.ASCII)
_MAX_NAME = 214


def _valid_part(part: str) -> bool:
    # no leading `.` or `_`, so `.`, `..`, `.bin` and `_x` all fail; no empty part
    return _PART_RE.fullmatch(part) is not None


def _name_tokens_ok(tokens: list[str]) -> bool:
    if len(tokens) == 1:  # npm forbids the name `node_modules` itself
        return _valid_part(tokens[0]) and tokens[0] != "node_modules"

    if len(tokens) == 2:
        scope, name = tokens
        return scope.startswith("@") and _valid_part(scope[1:]) and _valid_part(name)
    return False


def npm_package_name(name: str) -> str:
    """A package name (`name` or `@scope/name`); a lock path or anything else raises
    ValueError. Returns the input unchanged."""
    if not isinstance(name, str) or not 0 < len(name) <= _MAX_NAME:
        raise ValueError(f"invalid npm package name: {name!r}")
    if not _name_tokens_ok(name.split("/")):
        raise ValueError(f"invalid npm package name: {name!r}")
    return name


def npm_normalize(name: str) -> str:
    """A package name, or a lock path of one or more `node_modules/<name>` segments.
    Returns the input unchanged; anything else (empty or dot segments, traversal, extra
    slashes, a bare scope) raises ValueError. Lock paths become filesystem paths later."""
    if not isinstance(name, str) or not name:
        raise ValueError(f"invalid npm name: {name!r}")
    if not name.startswith("node_modules/"):
        return npm_package_name(name)
    tokens = name.split("/")
    i = 0
    while i < len(tokens):
        if tokens[i] != "node_modules" or i + 1 >= len(tokens):
            raise ValueError(f"invalid npm lock path: {name!r}")
        n = 2 if tokens[i + 1].startswith("@") else 1
        part = tokens[i + 1 : i + 1 + n]
        if len(part) != n or not _name_tokens_ok(part):
            raise ValueError(f"invalid npm lock path: {name!r}")
        if len("/".join(part)) > _MAX_NAME:
            raise ValueError(f"invalid npm lock path: {name!r}")
        i += 1 + n
    return name
