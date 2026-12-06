# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Each candidate's Origin (``o=``), Label (``l=``), archive (``a=``) and codename (``n=``) from
`apt-cache policy` (decisions 0021, 0043).

`apt-cache policy` with package names lists, per version, the package files that offer it;
only the plain `apt-cache policy` listing carries each file's ``release o=…,l=…`` line. So
two read-only calls: the file listing, then one call for every candidate. A candidate whose
version block is missing, or one of whose files has neither ``o=`` nor ``l=`` (or a value
with a control character), has an UNKNOWN origin (None): never automatic.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass

from autohotfix.apt.probe import AptProbeFailed, _lock_check, _run, _spec, _text
from autohotfix.target.runner import Runner

POLICY_ARGV = ["apt-cache", "policy"]
_FILE = re.compile(r"^ -?\d+ (?P<src>\S.*)$")
_RELEASE = re.compile(r"^ {5}release (?P<fields>.*)$")
_PKG = re.compile(r"^(?P<token>\S+):$")
_VER = re.compile(r"^ (?:\*\*\*| {3}) (?P<ver>\S+) -?\d+$")
_SRC = re.compile(r"^ {8}-?\d+ (?P<src>\S.*)$")
_STATUS = "/var/lib/dpkg/status"
# apt's `release` keys come from a fixed set; a value may itself contain a comma (a Label
# like ``Foo, Inc``), so a field ends only at a comma followed by one of these keys.
_FIELD_SPLIT = re.compile(r",(?=[voanlcb]=)")


@dataclass(frozen=True)
class Files:
    """What the package files offering one version say about themselves.

    ``origins``: the Origin (``o=``) and Label (``l=``) values; ``suites``: the archive
    (``a=``) and codename (``n=``) values. Each is None when it cannot be read: some file
    has none of its fields, or a value with a control character. Empty never occurs in a
    candidate's value; a single file's value is empty when it has none of its fields.
    """

    origins: frozenset[str] | None
    suites: frozenset[str] | None


UNREAD = Files(None, None)


def _pick(fields: str, keys: tuple[str, ...]) -> frozenset[str] | None:
    """The values of ``keys`` on one `release` line; None when a value is not printable."""
    out: set[str] = set()
    for part in _FIELD_SPLIT.split(fields):
        key, sep, value = part.partition("=")
        if sep and key in keys:
            if not value or not value.isprintable():
                return None
            out.add(value)
    return frozenset(out)


def _names(fields: str) -> Files:
    return Files(_pick(fields, ("o", "l")), _pick(fields, ("a", "n")))


def parse_files(text: str) -> dict[str, Files]:
    """The `Package files:` listing: source text -> its Files (empty sets: no such fields)."""
    out: dict[str, Files] = {}
    src: str | None = None
    for line in text.splitlines():
        if m := _FILE.match(line):
            src = m["src"]
            out.setdefault(src, Files(frozenset(), frozenset()))
        elif src is not None and (m := _RELEASE.match(line)):
            out[src] = _names(m["fields"])
        elif not line.startswith("     "):
            src = None
    return out


def parse_versions(text: str) -> dict[str, dict[str, tuple[str, ...]]]:
    """Package blocks: token -> version -> the package files offering it (dpkg status left out)."""
    out: dict[str, dict[str, tuple[str, ...]]] = {}
    pkg: dict[str, tuple[str, ...]] | None = None
    ver: str | None = None
    for line in text.splitlines():
        if m := _PKG.match(line):
            pkg = out.setdefault(m["token"], {})
            ver = None
        elif pkg is not None and (m := _VER.match(line)):
            ver = m["ver"]
            pkg.setdefault(ver, ())
        elif pkg is not None and ver is not None and (m := _SRC.match(line)):
            pkg[ver] += () if m["src"] == _STATUS else (m["src"],)
    return out


_CAND = re.compile(r"^ {2}Candidate: (?P<ver>\S+)$")


def parse_candidates(text: str) -> dict[str, str | None]:
    """Package blocks: token -> its `Candidate:` version (None for ``(none)``)."""
    out: dict[str, str | None] = {}
    pkg: str | None = None
    for line in text.splitlines():
        if m := _PKG.match(line):
            pkg = m["token"]
        elif pkg is not None and (m := _CAND.match(line)):
            out[pkg] = None if m["ver"] == "(none)" else m["ver"]
    return out


def _call(runner: Runner, argv: list[str]) -> str:
    what = "apt-cache policy"
    res = _run(runner, argv, what)
    _lock_check(res, what)
    if res.rc != 0:
        raise AptProbeFailed(f"{what}: rc {res.rc}")
    return _text(res.stdout)


def _merge(parts: list[frozenset[str] | None]) -> frozenset[str] | None:
    if not parts or any(not p for p in parts):
        return None
    return frozenset().union(*parts)  # type: ignore[arg-type]


def candidate_files(runner: Runner, wanted: Mapping[str, str]) -> dict[str, Files]:
    """token -> the Files of every file offering version ``wanted[token]`` ("" means the
    package's `Candidate:` version, for held-back and phased names); a part is None when
    that cannot be read (also when the package has no candidate). A failed call raises
    AptProbeFailed (did_not_run)."""
    if not wanted:
        return {}
    tokens = [_spec(t) for t in wanted]
    wanted = dict(wanted)
    files = parse_files(_call(runner, list(POLICY_ARGV)))
    vtext = _call(runner, [*POLICY_ARGV, "--", *tokens])
    versions = parse_versions(vtext)
    cands = parse_candidates(vtext)
    out: dict[str, Files] = {}
    for tok in tokens:
        ver = wanted[tok] or cands.get(tok) or ""
        srcs = versions.get(tok, {}).get(ver, ()) if ver else ()
        got = [files.get(s, UNREAD) for s in srcs]
        out[tok] = Files(_merge([g.origins for g in got]), _merge([g.suites for g in got]))
    return out
