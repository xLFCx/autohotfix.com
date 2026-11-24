# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""What a lane run reports (decision 0021: passed / failed / did_not_run + all_checks_ran)."""

from __future__ import annotations

from dataclasses import dataclass, field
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
    # Facts a later rollback needs (plan 3). install_sent: the install command was handed to
    # the runner (True even when it timed out, the host dropped, or the runner raised).
    install_sent: bool = False
    # normalised name -> version from the pre-plan fingerprint; empty if it never ran.
    before: dict[str, str] = field(default_factory=dict)
    # post-install fingerprint; None if it was not read.
    after: dict[str, str] | None = None
    # None = no restore attempted; True = restore verified; False = attempted, not verified.
    manifest_restored: bool | None = None
    # normalised name -> download URL from pip's dry-run report (string URLs only).
    artifacts: dict[str, str] = field(default_factory=dict)
    # A write to the tree's manifests may have happened before the install (npm writes
    # package.json and the lock first). With install_sent False and manifest_restored not
    # True, the caller still rolls back (final review I1). pip never sets it.
    write_sent: bool = False
    # apt: the whole-system package snapshot taken before the write (name -> 'version\tstatus').
    # Rollback compares against it; the ledger records only its count and digest.
    pkg_snapshot: dict[str, str] = field(default_factory=dict, repr=False)

    # Holds dicts, so it can never be hashed. Said explicitly: a frozen dataclass would
    # otherwise generate a __hash__ that only fails when called.
    __hash__ = None  # type: ignore[assignment]


@dataclass(frozen=True)
class RollbackResult:
    """A lane's rollback (decision 0022): ok only when proven (0026)."""

    ok: bool
    all_checks_ran: bool
    steps: tuple[Step, ...]
