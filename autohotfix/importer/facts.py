# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Facts read in the import's login session, and the privilege check (decision 0053 r3, r4)."""

from __future__ import annotations

import ipaddress
import shlex
from dataclasses import dataclass
from typing import Protocol

from autohotfix.config.addr import canonical
from autohotfix.hypervisor.base import HvFailed
from autohotfix.hypervisor.identity import target_macs
from autohotfix.importer import ImportRefused
from autohotfix.target._ssh_common import _USER_RE
from autohotfix.target.runner import Result, Runner

_OS = {
    ("debian", "12"): "debian-12",
    ("debian", "13"): "debian-13",
    ("ubuntu", "22.04"): "ubuntu-22.04",
    ("ubuntu", "24.04"): "ubuntu-24.04",
}
# decision 0053 r4: a line of `sudo -n -l` must be exactly one of these (an entry with
# exceptions such as `ALL, !/usr/bin/su` is not ALL).
_NOPASSWD_ALL = frozenset({"(ALL : ALL) NOPASSWD: ALL", "(ALL) NOPASSWD: ALL"})


@dataclass(frozen=True)
class ImportFacts:
    uid: int
    os: str
    from_addr: str
    macs: frozenset[str]
    # the appliance's own source address towards the host (fix round 1, I1); None: not read
    appliance_addr: str | None = None


class SessionRunner(Runner, Protocol):
    def ssh_connection(self) -> Result:
        """The remote ``$SSH_CONNECTION`` (the Runner's ``env -i`` would clear it)."""
        ...


def _clean(text: str) -> str:
    """os-release is the host's text: keep it printable and short in a message."""
    return "".join(ch if 0x20 <= ord(ch) <= 0x7E else "?" for ch in text)[:40]


def _ok(r: Result) -> bool:
    return r.rc == 0 and not r.timed_out and not r.overflow


def _uid(runner: Runner) -> int:
    r = runner.run(["id", "-u"], timeout=30.0)
    text = r.stdout.decode("ascii", "replace").strip()
    if not _ok(r) or not text.isdigit() or not text.isascii():
        raise ImportRefused("facts", "cannot read the user id (id -u failed)", True)
    return int(text)


def _os(runner: Runner) -> str:
    r = runner.run(["cat", "/etc/os-release"], timeout=30.0)
    if not _ok(r):
        raise ImportRefused("facts", "cannot read /etc/os-release", True)
    fields: dict[str, str] = {}
    for line in r.stdout.decode("utf-8", "replace").splitlines():
        key, sep, value = line.partition("=")
        if sep and key in ("ID", "VERSION_ID"):
            try:
                parts = shlex.split(value)
            except ValueError:
                parts = []
            fields[key] = parts[0] if len(parts) == 1 else value
    got = _OS.get((fields.get("ID", ""), fields.get("VERSION_ID", "")))
    if got is None:
        raise ImportRefused(
            "facts",
            f"unsupported OS: ID={_clean(fields.get('ID', ''))!r} "
            f"VERSION_ID={_clean(fields.get('VERSION_ID', ''))!r}; only debian 12/13 and "
            "ubuntu 22.04/24.04 are supported",
        )
    return got


def _from_addr(runner: SessionRunner) -> str:
    r = runner.ssh_connection()
    if not _ok(r):
        raise ImportRefused("facts", "cannot read SSH_CONNECTION", True)
    parts = r.stdout.decode("ascii", "replace").split()
    try:
        if len(parts) != 4:
            raise ValueError
        return canonical(str(ipaddress.ip_address(parts[0])))
    except ValueError:
        raise ImportRefused(
            "facts", "cannot read the appliance address from SSH_CONNECTION"
        ) from None


def read(runner: SessionRunner) -> ImportFacts:
    """uid, OS, the appliance address as the host sees it, and the host's MACs."""
    uid = _uid(runner)
    os_ = _os(runner)
    from_addr = _from_addr(runner)
    try:
        macs = target_macs(runner)
    except HvFailed as e:
        raise ImportRefused("facts", str(e), True) from None
    return ImportFacts(uid, os_, from_addr, macs)


def privilege(runner: Runner, user: str, uid: int) -> None:
    """uid 0, or sudo without a password for ALL (decision 0053 r4). Raises ImportRefused."""
    if not _USER_RE.fullmatch(user):
        raise ValueError(f"not a POSIX username: {user!r}")
    if uid == 0:
        return
    r = runner.run(["sudo", "-n", "true"], timeout=30.0)
    if r.timed_out or r.overflow:
        raise ImportRefused("privilege", "the sudo check did not complete", True)
    if r.rc != 0:
        raise ImportRefused("privilege", f"user {user} cannot run sudo without a password")
    r = runner.run(["sudo", "-n", "-l"], timeout=30.0)
    if not _ok(r):
        raise ImportRefused("privilege", "the sudo check did not complete", True)
    lines = {ln.strip() for ln in r.stdout.decode("utf-8", "replace").splitlines()}
    if not lines & _NOPASSWD_ALL:
        raise ImportRefused("privilege", f"user {user}'s sudo rights are not NOPASSWD: ALL")
