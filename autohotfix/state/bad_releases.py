# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Bad releases in the ledger (decision 0082): one exact package version that a change
rolled back, held on every host and tree of its ecosystem.

Rows, payload `kind` (pip / npm / apt), `package` (normalized as `pkg_holds.normalize`),
`version`, `by`, `reason`:
- `bad_release_set`, host_id = the host that rolled back, plus `tree`, `tag`, `old` (the
  version it went back to, or null for a package the change added) and `cause`
  (`rolled_back` or `rollback_failed`). Written by autohotfix itself (`by` = "autohotfix").
- `bad_release_release`, host_id None: an admin lifted it (`by` and `reason` are theirs).
A bad release is open from its last set row after its last release row ("later" is by
ledger row id). It has no expiry: it only ever matches one exact version, and a newer
release of the package is not held. A row of the wrong shape raises
`controls.ControlUnreadable`: callers treat that as "cannot tell", never as "none".
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime

from autohotfix.state.controls import ControlUnreadable, _text
from autohotfix.state.pkg_holds import PULL_IN, normalize
from autohotfix.state.store import LedgerRow, Store
from autohotfix.versions.scheme import DPKG, NPM, PEP440

SET = "bad_release_set"
RELEASE = "bad_release_release"
_KINDS = frozenset({SET, RELEASE})
LANES = ("pip", "npm", "apt")
CAUSES = ("rolled_back", "rollback_failed")
BY = "autohotfix"  # the `by` of a set row: the change that rolled back, not a person
_SCHEMES = {"pip": PEP440, "npm": NPM, "apt": DPKG}
# The why of a planner/change entry handed no bad releases (None): never "none held" (0021).
NOT_READ = "bad releases not read (decision 0082)"
PREFIX = "bad release: "  # every why of a row a bad release holds starts with it

Key = tuple[str, str, str]  # lane kind, normalized package, version as recorded
# One version as a person may type it to release a bad release (CLI and board): no space,
# control character or wildcard. Covers PEP 440, SemVer and dpkg (`1:2.3-4+deb13u1`, `~`).
VERSION_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9.:+~_-]{0,127}\Z")


@dataclass(frozen=True)
class BadRelease:
    kind: str
    package: str
    version: str
    host: str
    tree: str
    at: str  # the set row's own time (UTC ISO)
    cause: str
    tag: str
    row_id: int


def _kind(r: LedgerRow) -> str:
    k = _text(r, "kind")
    if k not in LANES:
        raise ControlUnreadable(r.id, f"{r.kind} with kind {k!r}")
    return k


def _key(r: LedgerRow) -> Key:
    return (_kind(r), _text(r, "package"), _text(r, "version"))


def _check(r: LedgerRow) -> None:
    _text(r, "by")
    _text(r, "reason")
    if r.kind == RELEASE:
        if r.host_id is not None:
            raise ControlUnreadable(r.id, f"{r.kind} with host_id {r.host_id!r}")
        return
    if not isinstance(r.host_id, str) or not r.host_id:
        raise ControlUnreadable(r.id, f"{r.kind} with host_id {r.host_id!r}")
    _text(r, "tree")
    _text(r, "tag")
    if r.payload.get("cause") not in CAUSES:
        raise ControlUnreadable(r.id, f"{r.kind} with cause {r.payload.get('cause')!r}")
    old = r.payload.get("old")
    if old is not None and (not isinstance(old, str) or not old.strip()):
        raise ControlUnreadable(r.id, f"{r.kind} with old {old!r}")


def open_bad_releases(store: Store) -> dict[Key, BadRelease]:
    """Every open bad release. Raises ControlUnreadable on a row of the wrong shape."""
    out: dict[Key, BadRelease] = {}
    for r in store.ledger(kinds=_KINDS):
        _check(r)
        k = _key(r)
        if r.kind == SET:
            out[k] = BadRelease(*k, str(r.host_id), _text(r, "tree"), r.at,
                                r.payload["cause"], _text(r, "tag"), r.id)  # fmt: skip
        else:
            # a release lifts every open row of the same package and the same version
            for o in [o for o in out if o[:2] == k[:2] and same_version(k[0], o[2], k[2])]:
                out.pop(o)
    return out


def same_version(kind: str, a: str, b: str) -> bool:
    """`a` and `b` are the same version in `kind`'s scheme (1.2 == 1.2.0 for pip). A version
    either scheme cannot parse is compared as text."""
    if a == b:
        return True
    s = _SCHEMES.get(kind)
    if s is None:
        return False
    try:
        return s.parse(a) == s.parse(b)
    except (ValueError, TypeError):
        return False


def held(
    bad: Mapping[Key, BadRelease], kind: str, name: str, version: str | None
) -> BadRelease | None:
    """The open bad release that is exactly `name` `version` in `kind`, or None. The name is
    compared normalized for `kind`; an apt `name:arch` matches its bare name both ways (fails
    toward holding)."""
    if version is None:
        return None
    want = normalize(kind, name)
    for (k, p, v), b in bad.items():
        if k != kind or not same_version(kind, v, str(version)):
            continue
        p = normalize(kind, p)
        if p == want or (kind == "apt" and p.partition(":")[0] == want.partition(":")[0]):
            return b
    return None


def why(b: BadRelease) -> str:
    """The why of a held row (decision 0082)."""
    at = _at(b.at)
    if b.cause == "rollback_failed":
        return (
            f"{PREFIX}{b.package} {b.version} failed on {b.host} {b.tree} at {at} and its "
            "rollback was not proven"
        )
    return f"{PREFIX}{b.package} {b.version} was rolled back on {b.host} {b.tree} at {at}"


def _at(raw: str) -> str:
    try:
        return f"{datetime.fromisoformat(raw).astimezone(UTC):%Y-%m-%d %H:%M} UTC"
    except (TypeError, ValueError):
        return raw


def pulled_in(bad: Mapping[Key, BadRelease], kind: str, changes: Iterable) -> str | None:
    """The why when a change set (`(name, new version)` pairs, or `decide.Change`s) would
    install a bad release, else None. The same words as a pulled-in package hold (0081 r4),
    so every reader of those treats it alike."""
    pairs = sorted((c.name, c.new) if hasattr(c, "new") else tuple(c) for c in changes)
    for name, new in pairs:
        if (b := held(bad, kind, name, new)) is not None:
            return f"{PULL_IN} {normalize(kind, name)} ({why(b)})"
    return None


def real(kind: str, changes: Iterable) -> list:
    """The changes that installed something (`decide.Change`: name, old, new): an added
    package, or a new version; an entry at the same version (1.0 == 1.0.0) is not one."""
    return [c for c in changes if c.old is None or not same_version(kind, c.old, c.new)]


def record(store: Store, host: str, tree: str, kind: str, change, tag: str, cause: str) -> str:
    """One `bad_release_set` row for the one real change (`decide.Change`) of a change that
    `cause` names (decision 0082: only a change of exactly one package records; the caller
    checks). Returns `<package>==<version>`. Raises ValueError for a bad kind or cause or a
    change that installed nothing, and when the row cannot be appended (never silent)."""
    if kind not in LANES or cause not in CAUSES or not real(kind, [change]):
        raise ValueError(f"bad release of kind {kind!r}, cause {cause!r}: {change!r}")
    pkg = normalize(kind, change.name)
    reason = (
        f"{pkg} {change.new} rolled back by change {tag}"
        if cause == "rolled_back"
        else f"{pkg} {change.new} failed in change {tag}; its rollback was not proven"
    )
    payload = {"kind": kind, "package": pkg, "version": change.new, "old": change.old,
               "tree": tree, "tag": tag, "cause": cause, "by": BY, "reason": reason}  # fmt: skip
    store.ledger_append(SET, host, payload)
    return f"{pkg}=={change.new}"
