# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Vulnerability detection (decision 0064): the value types the OSV client returns."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Vuln:
    """One OSV entry that affects an installed package version."""

    id: str
    alias: str | None
    doc: dict = field(hash=False)

    @property
    def label(self) -> str:
        return self.id if self.alias is None else f"{self.id} ({self.alias})"


__all__ = ["Vuln"]
