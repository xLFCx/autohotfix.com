# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Each candidate's Origin (``o=``) and Label (``l=``) from `apt-cache policy` (decisions 0021,
0043).

`apt-cache policy` with package names lists, per version, the package files that offer it;
only the plain `apt-cache policy` listing carries each file's ``release o=…,l=…`` line. So
two read-only calls: the file listing, then one call for every candidate. A candidate whose
version block is missing, or one of whose files has neither ``o=`` nor ``l=`` (or a value
with a control character), has an UNKNOWN origin (None): never automatic.
"""

from __future__ import annotations

import re
from collections.abc import Mapping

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


def _names(fields: str) -> frozenset[str] | None:
    """{o, l} values of one `release` line; None when a value is not printable."""
    out: set[str] = set()
    for part in _FIELD_SPLIT.split(fields):
        key, sep, value = part.partition("=")
        if sep and key in ("o", "l"):
            if not value or not value.isprintable():
                return None
            out.add(value)
    return frozenset(out)


def parse_files(text: str) -> dict[str, frozenset[str] | None]:
    """The `Package files:` listing: source text -> its {Origin, Label} (empty: neither)."""
    out: dict[str, frozenset[str] | None] = {}
    src: str | None = None
    for line in text.splitlines():
        if m := _FILE.match(line):
            src = m["src"]
            out.setdefault(src, frozenset())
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


def _call(runner: Runner, argv: list[str]) -> str:
    what = "apt-cache policy"
    res = _run(runner, argv, what)
    _lock_check(res, what)
    if res.rc != 0:
        raise AptProbeFailed(f"{what}: rc {res.rc}")
    return _text(res.stdout)


def candidate_origins(
    runner: Runner, wanted: Mapping[str, str]
) -> dict[str, frozenset[str] | None]:
    """token -> the Origins and Labels of every file offering version ``wanted[token]``, or
    None when that cannot be read. A failed call raises AptProbeFailed (did_not_run)."""
    if not wanted:
        return {}
    tokens = [_spec(t) for t in wanted]
    files = parse_files(_call(runner, list(POLICY_ARGV)))
    versions = parse_versions(_call(runner, [*POLICY_ARGV, "--", *tokens]))
    out: dict[str, frozenset[str] | None] = {}
    for tok in tokens:
        srcs = versions.get(tok, {}).get(wanted[tok], ())
        names = [files.get(s) for s in srcs]
        if not srcs or any(not n for n in names):
            out[tok] = None
        else:
            out[tok] = frozenset().union(*names)
    return out
