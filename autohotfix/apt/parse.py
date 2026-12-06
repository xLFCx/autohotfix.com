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
_SERVICE = re.compile(r"^/(?:usr/)?lib/systemd/system/(?P<unit>[^/]+\.service)$")
INIT_D = "/etc/init.d/"
_INITD = re.compile("^" + re.escape(INIT_D) + r"(?P<script>[^/]+)$")
_VERSIONED = re.compile(r"^(?P<name>\S+) \((?P<old>\S+) => (?P<new>\S+)\)$")
_SUMMARY = re.compile(r"^\d+ upgraded, .* and (?P<n>\d+) not upgraded\.$")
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
    # token -> (installed, candidate) for a kept-back or deferred entry apt printed as
    # `name (old => new)` (APT::Get::Show-Versions=1, ruling R23); bare-listed names: absent.
    versions: dict[str, tuple[str, str]] = field(default_factory=dict)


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


def _section_names(line: str, versions: dict[str, tuple[str, str]]) -> list[str]:
    """Bare names (`  a b c`), or one `name (old => new)` entry (APT::Get::Show-Versions=1),
    whose (old, new) goes into `versions` (ruling R23: the candidate of a kept-back or phased
    package)."""
    body = line.strip()
    m = _VERSIONED.fullmatch(body)
    if m:
        _token(m["name"], line)
        old = _check(VERSION_RE, m["old"], "version", line)
        new = _check(VERSION_RE, m["new"], "version", line)
        versions[m["name"]] = (old, new)
        return [m["name"]]
    toks = body.split()
    for tok in toks:
        _token(tok, line)
    return toks


def parse_simulate(text: str, *, upgrade: bool = True) -> SimResult:
    """Read the Inst/Remv lines and the kept-back / phased-deferral lists.

    For an `upgrade` simulate with apt's summary line, its "N not upgraded" must equal the
    number of kept-back plus deferred names read: a list we could not see is never "nothing
    held". An `install` simulate (``upgrade=False``) counts every other upgradable package
    as not upgraded without listing them, so the check does not apply.
    """
    upgrades: list[AptUpgrade] = []
    lists: dict[str, list[str]] = {"held_back": [], "deferred": [], "new": [], "removed": []}
    versions: dict[str, tuple[str, str]] = {}
    section: str | None = None
    not_upgraded: int | None = None
    for line in text.splitlines():
        if section and line.startswith(" "):
            lists[section] += _section_names(line, versions)
            continue
        if m := _SUMMARY.match(line.strip()):
            not_upgraded = int(m["n"])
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
    listed = len(lists["held_back"]) + len(lists["deferred"])
    if upgrade and not_upgraded is not None and not_upgraded != listed:
        raise AptParseError(f"{not_upgraded} not upgraded, but {listed} kept back or deferred")
    return SimResult(
        tuple(upgrades),
        tuple(lists["held_back"]),
        tuple(lists["deferred"]),
        tuple(lists["new"]),
        tuple(lists["removed"]),
        versions,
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


def shipped_units(dpkg_l_text: str) -> tuple[str, ...]:
    """The service units a `dpkg -L` listing ships, sorted: each systemd `.service` file, and
    each `/etc/init.d/<script>` as the `<script>.service` systemd generates for it."""
    out: set[str] = set()
    for line in dpkg_l_text.splitlines():
        if m := _SERVICE.match(line.strip()):
            out.add(m["unit"])
        elif m := _INITD.match(line.strip()):
            out.add(f"{m['script']}.service")
    return tuple(sorted(out))


_TEMPLATE = re.compile(r"^[^@/]+@\.[A-Za-z]+$")


def is_template_unit(unit: str) -> bool:
    """A template unit FILE (`name@.service`, any `@.<type>`): it has no state of its own."""
    return bool(_TEMPLATE.match(unit))


def ships_service(dpkg_l_text: str) -> bool:
    """True when a `dpkg -L` listing ships a systemd .service unit or an init.d script (0036)."""
    return bool(shipped_units(dpkg_l_text))


def deb_filename(name: str, version: str, arch: str) -> str:
    """The cache file name apt uses: the epoch colon becomes %3a."""
    _check(NAME_RE, name, "package name", name)
    _check(VERSION_RE, version, "version", version)
    _check(ARCH_RE, arch, "architecture", arch)
    return f"{name}_{version.replace(':', '%3a')}_{arch}.deb"
