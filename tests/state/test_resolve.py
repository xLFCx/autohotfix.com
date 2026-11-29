# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""resolve_state passes a non-loop OSError through unchanged (plan 16 final review)."""

from __future__ import annotations

from pathlib import Path

import pytest

from autohotfix.state._resolve import resolve_state


def test_resolve_state_passes_other_oserror_through(monkeypatch, tmp_path):
    """resolve() failing with FileNotFoundError is that error, not an UnboundLocalError."""

    def boom(self, strict=False):
        raise FileNotFoundError(2, "gone", str(self))

    monkeypatch.setattr(Path, "resolve", boom)
    with pytest.raises(FileNotFoundError):
        resolve_state(tmp_path / "state.db")
