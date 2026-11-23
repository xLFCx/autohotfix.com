# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""What a lane run reports (decision 0021: passed / failed / did_not_run + all_checks_ran)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from autohotfix.engine.decide import Decision

Outcome = Literal["passed", "failed", "did_not_run"]


@dataclass(frozen=True)
class Step:
    name: str
    ok: bool
    detail: str


@dataclass(frozen=True)
class LaneResult:
    outcome: Outcome
    all_checks_ran: bool
    decision: Decision | None
    steps: tuple[Step, ...]
    backups: tuple[str, ...]
    root_drift: tuple[str, ...]
