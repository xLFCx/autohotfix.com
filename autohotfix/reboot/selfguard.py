# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The appliance never reboots or restarts the host it runs on (ruling P, decision 0049).

Before any write of a reboot or a container restart, the target's `/etc/machine-id` (a fixed
argv read, decision 0043) is compared with the appliance's own (`local_machine_id`, a seam on
`RebootFns`). Equal: `needs_you` "this host runs the appliance: reboot it by hand". Either
read failing, or an answer that is not a machine id, is `did_not_run`: "could not look" is
never "not the same host" (decision 0021).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path

from autohotfix.target.runner import Runner

MACHINE_ID_ARGV = ["cat", "/etc/machine-id"]
LOCAL_MACHINE_ID = Path("/etc/machine-id")
SELF = "this host runs the appliance: reboot it by hand"
_ID_RE = re.compile(r"[0-9a-f]{32}")
_READ_S = 30.0


def _valid(text: str, where: str) -> str:
    mid = text.strip()
    if not _ID_RE.fullmatch(mid):
        raise ValueError(f"{where} /etc/machine-id is not a machine id: {mid[:40]!r}")
    return mid


def local_machine_id() -> str:
    """The appliance's own machine id; raises when it cannot be read or is not one."""
    return _valid(LOCAL_MACHINE_ID.read_text(encoding="ascii"), "local")


def target_machine_id(runner: Runner) -> str:
    res = runner.run(list(MACHINE_ID_ARGV), timeout=_READ_S)
    if res.timed_out or res.overflow or res.rc != 0:
        why = (
            "timed out" if res.timed_out else "output overflow" if res.overflow else f"rc {res.rc}"
        )
        raise ValueError(f"cat /etc/machine-id on the target: {why}")
    return _valid(res.stdout.decode("ascii", "replace"), "the target's")


def self_guard(runner: Runner, local: Callable[[], str]) -> tuple[str, str] | None:
    """None when the target is another machine; else (status, why) and nothing is sent."""
    try:
        theirs = target_machine_id(runner)
        mine = local()
    except Exception as e:  # noqa: BLE001 - cannot tell: never "not the same host"
        why = getattr(e, "reason", None) or f"{type(e).__name__}: {e}"
        return "did_not_run", f"cannot tell whether the target runs the appliance: {why}"[:300]
    if theirs == mine:
        return "needs_you", SELF
    return None
