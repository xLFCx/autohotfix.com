# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`run --progress PATH` (decision 0081 r1): the host and lane the pass is on, for the Activity
page. Written at each host start (lane `start`) and each lane start (`pip`/`npm` per tree, `apt`,
`os` for the stale-library scan and restarts, `reboot`), removed when the pass ends. Best effort:
a write that fails never changes the run; the page reads a missing file as "no detail"."""

from __future__ import annotations

from contextlib import suppress
from pathlib import Path

from autohotfix.appliance import joblog


def note(ctx, host: str, lane: str) -> None:
    path = getattr(ctx, "progress", None)
    if path is None:
        return
    try:
        joblog.progress_write(Path(path), host, lane, ctx.now().isoformat())
    except Exception:  # noqa: BLE001 - progress is detail, never a result
        done(ctx)  # an older host/lane must not stay up as if current


def done(ctx) -> None:
    path = getattr(ctx, "progress", None)
    if path is not None:
        with suppress(OSError):
            Path(path).unlink(missing_ok=True)
