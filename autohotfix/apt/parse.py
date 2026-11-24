# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Parse `apt-get --simulate upgrade` and `dpkg-query` output (decisions 0001, 0028, 0036).

Pure: text in, values out. Every name, version and architecture is validated
with the same regexes the apply uses for `pkg=version` (decision 0043), so a
value that reaches a command line has been through here first.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]+$")
VERSION_RE = re.compile(r"^[A-Za-z0-9.+~:-]+$")
ARCH_RE = re.compile(r"^[a-z0-9-]+$")

_INST = re.compile(
    r"^Inst (?P<name>\S+)(?: \[(?P<old>[^\]]+)\])? "
    r"\((?P<new>\S+) (?P<origin>.+) \[(?P<arch>[^\]]+)\]\)(?: \[[^\]]*\])*$"
)
_REMV = re.compile(r"^(?:Remv|Purg) (?P<name>\S+)(?: \[[^\]]+\])*$")
_SERVICE = re.compile(r"^/(?:usr/)?lib/systemd/system/[^/]+\.service$")
_HEADERS = {
    "The following packages have been kept back:": "held_back",
    "The following upgrades have been deferred due to phasing:": "deferred",
}


class AptParseError(ValueError):
    """A line apt or dpkg printed does not have the shape we rely on."""


@dataclass(frozen=True)
class AptUpgrade:
    """`name` is the bare package name; `token` is the name as apt printed it."""

    name: str
    old: str
    new: str
    arch: str
    origin: str
    token: str = field(default="", compare=False)

    @property
    def qualified(self) -> str:
        """`name`, or `name:arch` when apt printed the architecture (multiarch)."""
        return self.token or self.name


@dataclass(frozen=True)
class SimResult:
    upgrades: tuple[AptUpgrade, ...]
    held_back: tuple[str, ...]
    deferred: tuple[str, ...]
    new: tuple[str, ...]
    removed: tuple[str, ...]


def _check(rx: re.Pattern[str], value: str, what: str, line: str) -> str:
    if not rx.fullmatch(value):
        raise AptParseError(f"{line!r}: invalid {what} {value!r}")
    return value


def _token(token: str, line: str) -> tuple[str, str | None]:
    """Split `name` or `name:arch`, validating both parts."""
    name, sep, arch = token.partition(":")
    _check(NAME_RE, name, "package name", line)
    if sep:
        _check(ARCH_RE, arch, "architecture", line)
    return name, (arch if sep else None)


def _inst(m: re.Match[str], line: str) -> tuple[str, AptUpgrade | None]:
    name, _ = _token(m["name"], line)
    new = _check(VERSION_RE, m["new"], "version", line)
    arch = _check(ARCH_RE, m["arch"], "architecture", line)
    if m["old"] is None:
        return m["name"], None
    old = _check(VERSION_RE, m["old"], "version", line)
    return m["name"], AptUpgrade(name, old, new, arch, m["origin"].strip(), m["name"])


def parse_simulate(text: str) -> SimResult:
    """Read the Inst/Remv lines and the kept-back / phased-deferral lists."""
    upgrades: list[AptUpgrade] = []
    lists: dict[str, list[str]] = {"held_back": [], "deferred": [], "new": [], "removed": []}
    section: str | None = None
    for line in text.splitlines():
        if section and line.startswith(" "):
            for tok in line.split():
                _token(tok, line)
                lists[section].append(tok)
            continue
        section = _HEADERS.get(line.strip())
        if section:
            continue
        verb = line.split(None, 1)[0] if line.strip() else ""
        if verb == "Inst":
            m = _INST.match(line)
            if not m:
                raise AptParseError(line)
            name, up = _inst(m, line)
            if up is None:
                lists["new"].append(name)
            else:
                upgrades.append(up)
        elif verb in ("Remv", "Purg"):
            m = _REMV.match(line)
            if not m:
                raise AptParseError(line)
            _token(m["name"], line)
            lists["removed"].append(m["name"])
    return SimResult(
        tuple(upgrades),
        tuple(lists["held_back"]),
        tuple(lists["deferred"]),
        tuple(lists["new"]),
        tuple(lists["removed"]),
    )


def parse_dpkg_query(text: str) -> dict[str, str]:
    """`dpkg-query -W -f '${binary:Package}\\t${Version}\\t${db:Status-Abbrev}\\n'` -> key: version.

    The key is the exact `binary:Package` string (`name`, or `name:arch` for a
    multiarch package); a repeated key is an error. Callers query exactly the
    names they need, so every row must be `ii`.

    Only fully installed (`ii`) rows are returned; any other status is an error,
    because a half-configured package has no trustworthy "current version".
    """
    out: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) != 3:
            raise AptParseError(line)
        _token(parts[0], line)
        name = parts[0]
        if name in out:
            raise AptParseError(f"{line!r}: duplicate package {name!r}")
        version = _check(VERSION_RE, parts[1], "version", line)
        if parts[2].strip() != "ii":
            raise AptParseError(f"{line!r}: status {parts[2].strip()!r} is not 'ii'")
        out[name] = version
    return out


def ships_service(dpkg_l_text: str) -> bool:
    """True when a `dpkg -L` listing contains a systemd .service unit file (decision 0036)."""
    return any(_SERVICE.match(line.strip()) for line in dpkg_l_text.splitlines())


def deb_filename(name: str, version: str, arch: str) -> str:
    """The cache file name apt uses: the epoch colon becomes %3a."""
    _check(NAME_RE, name, "package name", name)
    _check(VERSION_RE, version, "version", version)
    _check(ARCH_RE, arch, "architecture", arch)
    return f"{name}_{version.replace(':', '%3a')}_{arch}.deb"
