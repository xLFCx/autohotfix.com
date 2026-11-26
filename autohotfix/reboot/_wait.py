# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Send a reboot and wait for the host to come back (decision 0049 rules 5 and 8).

`send` runs one fixed argv (`systemctl reboot`, or `grub-reboot <entry>` before the
fallback's reboot). For the reboot, rc 0, an unreachable target and a timeout all count as
SENT: the host may already be going down (rule 5). Only another rc is "not sent".
`wait_boot` polls the boot facts every `POLL_S` until the boot id differs from the one
before the reboot, up to `UP_TIMEOUT_S`. An unreachable host, a probe that cannot run and an
answer with the old boot id are all normal while the host restarts: they keep waiting.
"""

from __future__ import annotations

from collections.abc import Callable

from autohotfix.lanes.result import Step
from autohotfix.reboot.facts import BootFacts
from autohotfix.target.runner import Runner, TargetUnreachable

UP_TIMEOUT_S = 900.0
POLL_S = 5.0
REBOOT_ARGV = ["systemctl", "reboot"]
_SEND_TIMEOUT = 60.0


def _exc(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:200]


def send_reboot(runner: Runner, name: str = "systemctl reboot") -> Step:
    """ok True = sent (rule 5); ok False = the command answered rc N: not sent."""
    try:
        res = runner.run(list(REBOOT_ARGV), timeout=_SEND_TIMEOUT)
    except TargetUnreachable:
        return Step(name, True, "sent: the connection dropped")
    except Exception as e:  # noqa: BLE001 - it may have been sent: wait, never re-send
        return Step(name, True, f"sent (assumed): {_exc(e)}")
    if res.timed_out:
        return Step(name, True, "sent: timed out")
    if res.rc == 0:
        return Step(name, True, "sent")
    err = res.stderr.decode("utf-8", "replace").strip()[-200:]
    return Step(name, False, f"not sent: rc {res.rc}: {err}")


def grub_reboot(runner: Runner, entry: str) -> Step:
    """`grub-reboot <entry>`: boot that entry once. Only rc 0 is ok (it does not reboot).
    `entry` is a validated menuentry id path (`change._ENTRY_RE`); grub-reboot takes no `--`."""
    name = "grub-reboot"
    try:
        res = runner.run(["grub-reboot", entry], timeout=_SEND_TIMEOUT)
    except Exception as e:  # noqa: BLE001 - unreachable or worse: next_entry unknown
        return Step(name, False, f"could not run: {_exc(e)}")
    if res.timed_out or res.overflow or res.rc != 0:
        why = "timed out" if res.timed_out else f"rc {res.rc}"
        err = res.stderr.decode("utf-8", "replace").strip()[-200:]
        return Step(name, False, f"{why}: {err}" if err else why)
    return Step(name, True, f"next boot: {entry}")


def wait_boot(
    runner: Runner,
    facts: Callable[..., BootFacts],
    old_boot_id: str,
    sleep: Callable[[float], None],
    clock: Callable[[], float],
) -> tuple[BootFacts | None, Step]:
    """(the facts of the new boot, its step), or (None, a failed step) at the deadline."""
    start = clock()
    deadline = start + UP_TIMEOUT_S
    last = "no answer yet"
    while (left := deadline - clock()) > 0:
        sleep(min(POLL_S, left))
        try:
            got = facts(runner, kernel=False)
        except Exception as e:  # noqa: BLE001 - BootProbeFailed while it restarts: normal
            last = (getattr(e, "reason", None) or _exc(e))[:80]
            continue
        if got.boot_id != old_boot_id:
            return got, Step("back up", True, f"new boot id after {clock() - start:g}s")
        last = "still the old boot id"
    why = f"no new boot id within {UP_TIMEOUT_S:g}s (last: {last})"
    return None, Step("back up", False, why)
