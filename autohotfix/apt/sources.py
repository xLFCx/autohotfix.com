# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The installed SOURCE packages of a host, for the OSV check (decision 0064 amended, 0080).

OSV keys Debian and Ubuntu advisories by source package and source version (`openssl`, not
`libssl3t64`), so one fixed `dpkg-query` (behind `apt.probe.ENV`) lists every package with its
source; each distinct (source, source version) is queried once and maps back to its binaries.
A probe that could not run, or a row of the wrong shape, raises `AptProbeFailed` (0021): an
unreadable listing is never "nothing installed".

Installed means dpkg's status letter `i` (`ii`, and `hi`: a held package is still installed,
and holding is one way the host's apt sources stop offering a fix). The source version falls
back to the binary version when dpkg prints none.
"""

from __future__ import annotations

from autohotfix.apt.parse import ARCH_RE, NAME_RE, VERSION_RE
from autohotfix.apt.probe import AptProbeFailed, _run, _text
from autohotfix.target.runner import Runner

QUERY_FORMAT = (
    "${binary:Package}\\t${source:Package}\\t${source:Version}\\t"
    "${Version}\\t${db:Status-Abbrev}\\n"
)
_WHAT = "dpkg-query (source packages)"
# The OS releases OSV has Debian/Ubuntu data for (state/discovered.py SUPPORTED), as ecosystems.
ECOSYSTEMS = {
    "debian-12": "Debian:12",
    "debian-13": "Debian:13",
    "ubuntu-22.04": "Ubuntu:22.04:LTS",
    "ubuntu-24.04": "Ubuntu:24.04:LTS",
}

Sources = dict[tuple[str, str], tuple[str, ...]]


def ecosystem(os_name: str) -> str | None:
    """The OSV ecosystem of an `os_facts` name (`debian-13`), or None: no check for it."""
    return ECOSYSTEMS.get(os_name)


def _binary(token: str) -> bool:
    base, sep, arch = token.partition(":")
    return bool(NAME_RE.fullmatch(base)) and (not sep or bool(ARCH_RE.fullmatch(arch)))


def installed_sources(runner: Runner) -> Sources:
    """(source, source version) -> the installed binaries built from it, sorted."""
    res = _run(runner, ["dpkg-query", "-W", "-f", QUERY_FORMAT], _WHAT)
    if res.rc != 0:
        raise AptProbeFailed(f"{_WHAT}: rc {res.rc}")
    out: dict[tuple[str, str], set[str]] = {}
    rows = 0
    for line in _text(res.stdout).splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) != 5:
            raise AptProbeFailed(f"{_WHAT}: unreadable row")
        binary, source, sver, bver, status = parts
        rows += 1
        if status.strip()[1:2] != "i":  # not installed (rc, un, ...): not on the host
            continue
        version = sver or bver
        if not (_binary(binary) and NAME_RE.fullmatch(source) and VERSION_RE.fullmatch(version)):
            raise AptProbeFailed(f"{_WHAT}: unreadable name or version")
        out.setdefault((source, version), set()).add(binary)
    if not out:
        why = "empty listing" if not rows else "no installed package"
        raise AptProbeFailed(f"{_WHAT}: {why}")
    return {k: tuple(sorted(v)) for k, v in out.items()}
