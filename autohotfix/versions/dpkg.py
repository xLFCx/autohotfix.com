# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Debian/dpkg version order (Debian policy section 5.6.12) as a version scheme, for the apt
lane and OSV `affected` ranges (decisions 0080 r6, 0064 r4).

A version is `[epoch:]upstream[-revision]`: the epoch is a number (default 0), the revision
is whatever follows the LAST hyphen. Upstream and revision compare with dpkg's `verrevcmp`:
alternating non-digit and digit runs; a non-digit run orders `~` before the end of the run,
the end before letters, letters before every other character; a digit run orders numerically.

Equality and hashing follow the normalised parts (epoch 0 is the same as no epoch). dpkg
itself also calls "1.0" and "1.0-0" equal; this scheme does not (the strings differ), and
breaks such a tie on the parts so that the order stays total and agrees with ==.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

__all__ = ["DpkgVersion", "DpkgVersionError", "apt_normalize"]

_EPOCH_RE = re.compile(r"[0-9]{1,9}", re.ASCII)
_UPSTREAM_RE = re.compile(r"[A-Za-z0-9.+~:-]+", re.ASCII)
_UPSTREAM_NO_COLON_RE = re.compile(r"[A-Za-z0-9.+~-]+", re.ASCII)
_REVISION_RE = re.compile(r"[A-Za-z0-9.+~]+", re.ASCII)


class DpkgVersionError(ValueError):
    """A string that is not a Debian version."""


def _weight(c: str) -> int:
    if c == "~":
        return -1
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _verrevcmp(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            wa = _weight(a[i]) if i < len(a) and not a[i].isdigit() else 0
            wb = _weight(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if wa != wb:
                return -1 if wa < wb else 1
            i += 1 if i < len(a) and not a[i].isdigit() else 0
            j += 1 if j < len(b) and not b[j].isdigit() else 0
        si = i
        while i < len(a) and a[i].isdigit():
            i += 1
        sj = j
        while j < len(b) and b[j].isdigit():
            j += 1
        na, nb = int(a[si:i] or "0"), int(b[sj:j] or "0")
        if na != nb:
            return -1 if na < nb else 1
    return 0


@dataclass(frozen=True)
class DpkgVersion:
    epoch: int
    upstream: str
    revision: str = ""

    @classmethod
    def parse(cls, s: str) -> DpkgVersion:
        if not isinstance(s, str):
            raise DpkgVersionError(str(s))
        rest, epoch = s, 0
        head, colon, tail = s.partition(":")
        if colon:
            if _EPOCH_RE.fullmatch(head) is None:
                raise DpkgVersionError(s)
            epoch, rest = int(head), tail
        revision = ""
        upstream = rest
        if "-" in rest:
            upstream, _, revision = rest.rpartition("-")
            if _REVISION_RE.fullmatch(revision) is None:
                raise DpkgVersionError(s)
        allowed = _UPSTREAM_RE if colon else _UPSTREAM_NO_COLON_RE
        if allowed.fullmatch(upstream) is None:
            raise DpkgVersionError(s)
        return cls(epoch, upstream, revision)

    def __str__(self) -> str:
        out = f"{self.epoch}:" if self.epoch else ""
        out += self.upstream
        if self.revision:
            out += "-" + self.revision
        return out

    def __repr__(self) -> str:
        return f"DpkgVersion({str(self)!r})"

    def _cmp(self, other: DpkgVersion) -> int:
        if self.epoch != other.epoch:
            return -1 if self.epoch < other.epoch else 1
        c = _verrevcmp(self.upstream, other.upstream)
        if c == 0:
            c = _verrevcmp(self.revision, other.revision)
        if c == 0:
            # dpkg-equal but spelled differently ("1.0" / "1.0-0"): keep the order total.
            a = (self.upstream, self.revision)
            b = (other.upstream, other.revision)
            c = (a > b) - (a < b)
        return c

    def __lt__(self, other: object) -> bool:
        return self._cmp(other) < 0 if isinstance(other, DpkgVersion) else NotImplemented

    def __le__(self, other: object) -> bool:
        return self._cmp(other) <= 0 if isinstance(other, DpkgVersion) else NotImplemented

    def __gt__(self, other: object) -> bool:
        return self._cmp(other) > 0 if isinstance(other, DpkgVersion) else NotImplemented

    def __ge__(self, other: object) -> bool:
        return self._cmp(other) >= 0 if isinstance(other, DpkgVersion) else NotImplemented


def apt_normalize(name: str) -> str:
    """Lowercase, then require a valid Debian package name."""
    from autohotfix.apt.parse import NAME_RE

    low = name.lower() if isinstance(name, str) else name
    if not isinstance(low, str) or NAME_RE.fullmatch(low) is None:
        raise ValueError(f"invalid apt package name: {name!r}")
    return low
