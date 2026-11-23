# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The one timestamp format autohotfix writes: UTC, always microseconds, `+00:00` offset."""

from __future__ import annotations

from datetime import UTC, datetime


def utc_now_iso() -> str:
    # Fixed-width (always microseconds) so string comparison orders instants.
    return datetime.now(UTC).isoformat(timespec="microseconds")
