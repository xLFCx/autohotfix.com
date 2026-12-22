# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""One more try for a READ-ONLY command whose ssh connection dropped (decision 0021).

One lost connection on a check after an install would otherwise count as a check that could
not run, and roll a good update back. NEVER use this for a command that changes anything: a
dropped connection may have run it already.
"""

from __future__ import annotations

import time

from autohotfix.target.runner import Result, Runner, TargetUnreachable

RETRY_S = 2.0


def run_read(runner: Runner, argv: list[str], *, timeout: float) -> Result:
    """``runner.run`` as the SSH user, sent again once after RETRY_S when the target was
    unreachable. A timeout or any other answer is returned as it is; a second
    TargetUnreachable is raised."""
    try:
        return runner.run(argv, timeout=timeout)
    except TargetUnreachable:
        time.sleep(RETRY_S)
        return runner.run(argv, timeout=timeout)
