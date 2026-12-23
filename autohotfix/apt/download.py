# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Fetch the exact packages before the change starts (decision 0083).

`apt-get install` downloads and installs in one command, so a mirror that does not answer
looks like a failed install: a rollback of nothing and a needs-human row. The same install
runs first with `--download-only`; only when every package is in apt's cache does the change
start. A failure here has installed nothing, so the caller reports `did_not_run` (0021).
"""

from __future__ import annotations

import time
from collections.abc import Sequence

from autohotfix.apt.probe import AptProbeFailed, _lock_check, _run, _text
from autohotfix.lanes.result import Step
from autohotfix.target.runner import Runner

DOWNLOAD_STEP = "package download"
DOWNLOAD_TIMEOUT = 1800.0  # all tries together
DOWNLOAD_TRIES = 3
DOWNLOAD_PAUSE_S = 5.0
_DETAIL_MAX = 300
_FETCH_MARKS = ("failed to fetch", "unable to fetch")
DOWNLOAD = [
    "apt-get", "install", "-q", "-y", "--download-only",
    "--only-upgrade", "--no-remove", "--no-install-recommends",
    "-o", "Acquire::http::Timeout=15", "-o", "Acquire::https::Timeout=15", "--",
]  # fmt: skip


def download(runner: Runner, specs: Sequence[str]) -> Step:
    """Fetch ``specs`` (name=version) into apt's cache. A fetch error is tried again, up to
    DOWNLOAD_TRIES within DOWNLOAD_TIMEOUT: each try asks the mirrors again and keeps what
    already arrived. Raises AptBusy on a held lock and AptProbeFailed on anything else."""
    what = "apt-get install --download-only"
    end = time.monotonic() + DOWNLOAD_TIMEOUT
    for n in range(1, DOWNLOAD_TRIES + 1):
        left = max(1.0, end - time.monotonic())
        res = _run(runner, [*DOWNLOAD, *specs], what, timeout=left)
        if res.rc == 0:
            return Step(DOWNLOAD_STEP, True, "" if n == 1 else f"try {n} of {DOWNLOAD_TRIES}")
        _lock_check(res, what)
        text = _text(res.stdout + b"\n" + res.stderr)
        errors = [ln.strip() for ln in text.splitlines() if ln.startswith("E:")]
        why = ("; ".join(errors) or text.strip()[-_DETAIL_MAX:])[:_DETAIL_MAX]
        again = any(m in text.lower() for m in _FETCH_MARKS)
        if not again or n == DOWNLOAD_TRIES or time.monotonic() + DOWNLOAD_PAUSE_S >= end:
            tries = "" if n == 1 else f" after {n} tries"
            raise AptProbeFailed(f"{what}: rc {res.rc}{tries}: {why}")
        time.sleep(DOWNLOAD_PAUSE_S)
    raise AssertionError("unreachable")
