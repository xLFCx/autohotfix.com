# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Boot facts of one host (decision 0049): what is running, which boot, what is newest.

Read-only probes, each a fixed argv list through the runner (decision 0043; the one
`sh -c` text is a constant with no config value in it). A probe that could not run raises
`BootProbeFailed`: "could not look" is never reported as "nothing to do" (decision 0021).
"""

from __future__ import annotations

from dataclasses import dataclass

from autohotfix.target.runner import Result, Runner, TargetUnreachable

UNAME = ["uname", "-r"]
BOOT_ID = ["cat", "/proc/sys/kernel/random/boot_id"]
REBOOT_REQUIRED = ["test", "-e", "/var/run/reboot-required"]
NEWEST_KERNEL = [
    "sh",
    "-c",
    "v=$(linux-version list) && printf '%s\\n' \"$v\" | linux-version sort --reverse",
]


class BootProbeFailed(Exception):
    """A boot-fact probe could not run or returned an unusable answer."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class BootFacts:
    running: str  # `uname -r`
    boot_id: str  # /proc/sys/kernel/random/boot_id: changes on every boot
    reboot_required: bool  # /var/run/reboot-required exists
    newest: str | None  # newest installed kernel version, None when none is listed


def _run(runner: Runner, argv: list[str], ok: tuple[int, ...] = (0,)) -> Result:
    what = " ".join(argv[:3])
    try:
        res = runner.run(argv, timeout=30.0)
    except TargetUnreachable as e:
        raise BootProbeFailed(f"{what}: unreachable") from e
    if res.timed_out:
        raise BootProbeFailed(f"{what}: timed out")
    if res.overflow:
        raise BootProbeFailed(f"{what}: output larger than the cap")
    if res.rc not in ok:
        raise BootProbeFailed(f"{what}: rc {res.rc}")
    return res


def _one_line(res: Result, what: str) -> str:
    text = res.stdout.decode("utf-8", "replace").strip()
    if not text:
        raise BootProbeFailed(f"{what}: empty answer")
    return text


def boot_facts(runner: Runner, kernel: bool = True) -> BootFacts:
    """``kernel=False`` skips the newest-kernel probe (a container has no kernel of its own)."""
    running = _one_line(_run(runner, UNAME), "uname -r")
    boot_id = _one_line(_run(runner, BOOT_ID), "boot_id")
    required = _run(runner, REBOOT_REQUIRED, ok=(0, 1)).rc == 0
    newest = None
    if kernel:
        listed = _run(runner, NEWEST_KERNEL).stdout.decode("utf-8", "replace").splitlines()
        newest = next((ln.strip() for ln in listed if ln.strip()), None)
    return BootFacts(running, boot_id, required, newest)
