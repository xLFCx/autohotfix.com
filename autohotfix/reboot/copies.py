# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The reboot change's proof that every package's apt rollback copy is still on the host
(ruling S, decisions 0028, 0049), read before any write: the way back of the install."""

from __future__ import annotations

from collections.abc import Sequence

from autohotfix.apt.preview import AptRow
from autohotfix.target.runner import Runner

UNRECORDED = "no rollback copy was recorded for"  # a person re-plans: needs_you (not a probe)


def missing_copy(runner: Runner, packages: Sequence[AptRow]) -> str | None:
    """None when every copy exists (`test -f <copy>`, an argv list), else "rollback copy
    missing: <path>", or, when a package has no recorded copy, "no rollback copy was recorded
    for <pkg>; re-run the plan" (the caller makes that one needs_you). Raises RuntimeError when the probe could not
    answer."""
    for a in packages:
        if not a.rollback_deb:
            return f"{UNRECORDED} {a.up.qualified}; re-run the plan"
        res = runner.run(["test", "-f", a.rollback_deb], timeout=30.0)
        if res.timed_out or res.overflow or res.rc not in (0, 1):
            raise RuntimeError(f"test -f {a.rollback_deb} failed (rc {res.rc})")
        if res.rc == 1:
            return f"rollback copy missing: {a.rollback_deb}"
    return None
