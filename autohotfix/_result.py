# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The outcome of one shared action (decisions 0069 r2, 0070 r3), re-exported by `actions`."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Result:
    """`code` 0 is done; any other is the CLI's exit code for that refusal (`out` its text)."""

    code: int
    out: dict | str | tuple
