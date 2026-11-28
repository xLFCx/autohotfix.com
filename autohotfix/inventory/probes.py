# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Inventory section type and the OS probe (decision 0054 r1, r9).

Every probe returns a Section; a probe that could not run is ok=False with a reason and is
never read as empty data.
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass
from typing import Any

from autohotfix.target.runner import Result, Runner, TargetUnreachable


@dataclass(frozen=True)
class Section:
    ok: bool
    data: Any
    why: str = ""


@dataclass(frozen=True)
class OsFacts:
    os: str
    kernel: str
    reboot_required: bool


def fail(why: str) -> Section:
    return Section(False, None, why)


def run_ok(
    runner: Runner, argv: list[str], what: str, *, timeout: float = 30.0
) -> tuple[Result | None, str]:
    """(result, "") when the command ran with rc 0; (None, reason) otherwise."""
    try:
        res = runner.run(argv, timeout=timeout)
    except TargetUnreachable:
        return None, f"{what}: unreachable"
    if res.timed_out:
        return None, f"{what}: timed out"
    if res.overflow:
        return None, f"{what}: output larger than the cap"
    if res.rc != 0:
        return None, f"{what}: rc {res.rc}"
    return res, ""


def _os_name(text: str) -> str | None:
    fields: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep and key in ("ID", "VERSION_ID"):
            try:
                parts = shlex.split(value)
            except ValueError:
                return None
            if len(parts) != 1:
                return None
            fields[key] = parts[0]
    if not fields.get("ID") or not fields.get("VERSION_ID"):
        return None
    return f"{fields['ID']}-{fields['VERSION_ID']}"


def os_facts(runner: Runner) -> Section:
    osr, why = run_ok(runner, ["cat", "/etc/os-release"], "os-release")
    if osr is None:
        return fail(why)
    name = _os_name(osr.stdout.decode("utf-8", "replace"))
    if name is None:
        return fail("os-release: no usable ID and VERSION_ID")
    uname, why = run_ok(runner, ["uname", "-r"], "uname")
    if uname is None:
        return fail(why)
    kernel = uname.stdout.decode("utf-8", "replace").strip()
    if not kernel:
        return fail("uname: empty output")
    try:
        rr = runner.run(["test", "-e", "/var/run/reboot-required"], timeout=30.0)
    except TargetUnreachable:
        return fail("reboot-required: unreachable")
    if rr.timed_out or rr.overflow or rr.rc not in (0, 1):
        if rr.timed_out:
            return fail("reboot-required: timed out")
        if rr.overflow:
            return fail("reboot-required: output larger than the cap")
        return fail(f"reboot-required: rc {rr.rc}")
    return Section(True, OsFacts(name, kernel, rr.rc == 0))
