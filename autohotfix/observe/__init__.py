# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Observation: counts only, folded hourly (decision 0056)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class Sample:
    """One 5-minute sample of one host. None: that section failed or the gap rule dropped it."""

    host_id: str
    at: datetime
    load_per_core: float | None
    conns: dict[str, int] | None
    sessions: int | None
    requests: dict[str, int] | None
    job_starts: int | None
    job_seconds: float | None
    missing: tuple[str, ...]
