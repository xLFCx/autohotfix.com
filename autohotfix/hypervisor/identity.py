# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The target's own MAC addresses, for the guest identity proof (decision 0048 rule 1)."""

import re

from autohotfix.hypervisor.base import HvFailed
from autohotfix.target.runner import Runner, TargetUnreachable

_LINE = re.compile(r"^\d+: \S+")
_MAC = re.compile(r"\blink/ether\s+(\S+)")
_VALID = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")


def target_macs(runner: Runner) -> frozenset[str]:
    """Lowercase MACs from `ip -o link`, all-zero ignored. Any failure is HvFailed (did_not_run)."""
    try:
        res = runner.run(["ip", "-o", "link"], timeout=30.0)
    except TargetUnreachable as e:
        raise HvFailed(f"cannot read the host's MAC addresses: {e}") from e
    if res.timed_out or res.rc != 0 or res.overflow:
        raise HvFailed("cannot read the host's MAC addresses: ip -o link failed")
    macs: set[str] = set()
    lines = res.stdout.decode("utf-8", "replace").splitlines()
    for line in (ln for ln in lines if ln.strip()):
        if not _LINE.match(line):
            raise HvFailed(f"unparseable ip -o link line: {line[:60]!r}")
        m = _MAC.search(line)
        if m is None:
            continue  # loopback, tunnels: no ethernet address
        mac = m.group(1).lower()
        if not _VALID.fullmatch(mac):
            raise HvFailed(f"unparseable MAC in ip -o link: {mac[:30]!r}")
        if mac != "00:00:00:00:00:00":
            macs.add(mac)
    if not macs:
        raise HvFailed("the host reports no MAC addresses")
    return frozenset(macs)
