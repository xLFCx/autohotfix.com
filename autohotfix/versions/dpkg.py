# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Debian/dpkg version order (Debian policy section 5.6.12) as a version scheme, for the apt
lane and OSV `affected` ranges (decisions 0080 r6, 0064 r4).

A version is `[epoch:]upstream[-revision]`: the epoch is a number (default 0), the revision
is whatever follows the LAST hyphen. Upstream and revision compare with dpkg's `verrevcmp`:
alternating non-digit and digit runs; a non-digit run orders `~` before the end of the run,
the end before letters, letters before every other character; a digit run orders numerically.

`parse` canonicalises (epoch default 0, leading zeros of every digit run dropped, a zero digit
run kept as one "0"; an all-zero revision is the absent one) so that values dpkg calls equal ("1.0",
"1.00", "1.0-0", "0:1.0") are == and hash alike; `str` still shows the spelling parsed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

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
        # No int(): remote strings may carry digit runs beyond Python's int limit.
        na, nb = a[si:i].lstrip("0"), b[sj:j].lstrip("0")
        if len(na) != len(nb):
            return -1 if len(na) < len(nb) else 1
        if na != nb:
            return -1 if na < nb else 1
    return 0


def _canon(part: str) -> str:
    """Drop leading zeros of each digit run; a run of zeros stays one "0" (runs never vanish)."""
    return re.sub(r"[0-9]+", lambda m: m[0].lstrip("0") or "0", part)


def _canon_revision(rev: str) -> str:
    """An all-zero revision ("0", "00") is the absent revision; nothing else changes."""
    return "" if rev and not rev.strip("0") else _canon(rev)


@dataclass(frozen=True)
class DpkgVersion:
    epoch: int
    upstream: str
    revision: str = ""
    raw: str = field(default="", compare=False, repr=False)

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
        return cls(epoch, _canon(upstream), _canon_revision(revision), s)

    def __str__(self) -> str:
        if self.raw:
            return self.raw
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
