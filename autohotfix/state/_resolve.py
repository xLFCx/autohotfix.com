# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Resolve a state path, turning a symlink loop into OSError(ELOOP) (plan 16, 0021, 0032)."""

from __future__ import annotations

import errno
import os
from pathlib import Path


def resolve_state(path: Path) -> Path:
    """`Path.resolve()`, but a loop always raises OSError(ELOOP): Python 3.12 raises
    RuntimeError and 3.13 returns the looping path unchanged, so both are caught here."""
    p = Path(path)
    try:
        out = p.resolve()
    except RuntimeError:
        raise OSError(errno.ELOOP, "symlink loop", str(path)) from None
    try:
        os.stat(out)
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise OSError(errno.ELOOP, "symlink loop", str(path)) from None
        # any other error (a missing file): resolve alone is what the callers always did
    return out
