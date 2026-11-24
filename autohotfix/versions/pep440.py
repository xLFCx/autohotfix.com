# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""A PEP 440 version subset (parse, normalise, order) and PEP 503 name normalisation.

Ordering follows PEP 440 "Summary of permitted suffixes and relative ordering":
`.devN` < `aN` < `bN` < `rcN` < release < `.postN`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

__all__ = ["InvalidVersion", "Version", "is_major_bump", "normalize_name"]


class InvalidVersion(ValueError):
    """The string is not a version this module accepts; the message is the input."""


_VERSION_RE = re.compile(
    r"""
    v?
    (?:(?P<epoch>[0-9]+)!)?
    (?P<release>[0-9]+(?:\.[0-9]+)*)
    (?P<pre>[-_.]?(?P<pre_l>alpha|a|beta|b|preview|pre|c|rc)[-_.]?(?P<pre_n>[0-9]+)?)?
    (?P<post>
        -(?P<post_n1>[0-9]+)
        |[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?
    )?
    (?P<dev>[-_.]?dev[-_.]?(?P<dev_n>[0-9]+)?)?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?
    """,
    re.VERBOSE | re.ASCII,
)

_PRE_SPELLINGS = {
    "alpha": "a",
    "a": "a",
    "beta": "b",
    "b": "b",
    "c": "rc",
    "pre": "rc",
    "preview": "rc",
    "rc": "rc",
}
_PRE_RANK = {"a": 0, "b": 1, "rc": 2}


@dataclass(frozen=True, eq=False)
class Version:
    epoch: int
    release: tuple[int, ...]
    pre: tuple[str, int] | None = None
    post: int | None = None
    dev: int | None = None
    local: str | None = None

    @classmethod
    def parse(cls, s: str) -> Version:
        if not isinstance(s, str):
            raise InvalidVersion(str(s))
        m = _VERSION_RE.fullmatch(s.strip().lower())
        if m is None:
            raise InvalidVersion(s)
        try:
            epoch = int(m["epoch"] or 0)
            release = tuple(int(p) for p in m["release"].split("."))
            pre = None
            if m["pre"] is not None:
                pre = (_PRE_SPELLINGS[m["pre_l"]], int(m["pre_n"] or 0))
            post = None
            if m["post"] is not None:
                post = int(m["post_n1"] or m["post_n2"] or 0)
            dev = int(m["dev_n"] or 0) if m["dev"] is not None else None
        except ValueError:  # int() digit-limit on absurdly long segments
            raise InvalidVersion(s) from None
        local = None
        if m["local"] is not None:
            segs = re.split(r"[-_.]", m["local"])
            try:
                for seg in segs:
                    if seg.isdigit():
                        int(seg)  # ordering needs it numeric; reject the digit-limit case now
            except ValueError:
                raise InvalidVersion(s) from None
            local = ".".join(segs)
        return cls(epoch, release, pre, post, dev, local)

    def __str__(self) -> str:
        out = f"{self.epoch}!" if self.epoch else ""
        out += ".".join(str(n) for n in self.release)
        if self.pre is not None:
            out += f"{self.pre[0]}{self.pre[1]}"
        if self.post is not None:
            out += f".post{self.post}"
        if self.dev is not None:
            out += f".dev{self.dev}"
        if self.local is not None:
            out += f"+{self.local}"
        return out

    def __repr__(self) -> str:
        return f"Version({str(self)!r})"

    def _key(self) -> tuple[Any, ...]:
        release = list(self.release)
        while len(release) > 1 and release[-1] == 0:
            release.pop()
        if self.pre is not None:
            pre = (_PRE_RANK[self.pre[0]], self.pre[1])
        elif self.post is None and self.dev is not None:
            pre = (-1, 0)  # a bare .devN sorts before every alpha
        else:
            pre = (3, 0)
        post = (0, 0) if self.post is None else (1, self.post)
        dev = (1, 0) if self.dev is None else (0, self.dev)
        local: tuple[tuple[int, int, str], ...] = ()
        if self.local is not None:
            local = tuple(
                (1, int(seg), "") if seg.isdigit() else (0, 0, seg) for seg in self.local.split(".")
            )
        return (self.epoch, tuple(release), pre, post, dev, local)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        return self._key() == other._key()

    def __hash__(self) -> int:
        return hash(self._key())

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        return self._key() < other._key()

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        return self._key() <= other._key()

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        return self._key() > other._key()

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        return self._key() >= other._key()


def is_major_bump(old: Version, new: Version) -> bool:
    """True for an epoch change or a rise in the first release segment; while the first
    segment is 0 on both sides, a rise in the second counts too (decision 0007)."""
    if old.epoch != new.epoch:
        return True
    if new.release[0] > old.release[0]:
        return True
    if old.release[0] == new.release[0] == 0:
        second_old = old.release[1] if len(old.release) > 1 else 0
        second_new = new.release[1] if len(new.release) > 1 else 0
        return second_new > second_old
    return False


def is_prerelease(v: Version) -> bool:
    """An alpha/beta/rc or a .devN build; installers skip these unless asked."""
    return v.pre is not None or v.dev is not None


_NAME_RE = re.compile(r"[A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9]")


def normalize_name(name: str) -> str:
    """PEP 503: lowercase, each run of `-_.` becomes one `-`. Invalid PEP 508 names raise."""
    if not isinstance(name, str) or _NAME_RE.fullmatch(name) is None:
        raise ValueError(f"invalid package name: {name!r}")
    return re.sub(r"[-_.]+", "-", name).lower()
