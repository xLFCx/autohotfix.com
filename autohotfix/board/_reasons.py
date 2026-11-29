# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Value-free cannot-tell reasons: never an address, a topic or a path (decision 0068 r5 r7)."""

from __future__ import annotations

import re
from pathlib import Path

from autohotfix._secret import SecretProblem
from autohotfix.config.load import ConfigError
from autohotfix.state.readonly import StateTooOld

_SEG = re.compile(r"\A[a-z_][a-z0-9_]{0,40}(\[[0-9]{1,6}\])*\Z")


def _shown_path(e: ConfigError) -> str:
    """The validator's own shown path (an unknown key shows its parent, structurally); a segment
    that is not a plain schema-style name or index still becomes <key>."""
    segs = e.shown_path.split(".")
    return ".".join(g if g == "$" or _SEG.match(g) else "<key>" for g in segs)[:200]


def _state_reason(bad: str) -> str:
    """check_state words name the state path: the board shows only a coarse class (0068 r7)."""
    if " not found" in bad:
        return "the state database was not found"
    if bad.endswith(("database is locked", "database is busy")):  # the suffix, never a substring
        return "the state database is busy; try again"  # the same text as _act._why
    if bad.startswith("cannot read"):
        return "the state database cannot be read"
    return "the state database is not usable (an autohotfix command on this host says why)"


def _reason(e: Exception) -> str:
    """A value-free cannot-tell reason (0068 r5 r7): never an address, a topic or a path."""
    name = type(e).__name__
    if isinstance(e, ConfigError):
        return f"{name}: {Path(e.file).name}: config invalid at {_shown_path(e)}"
    if isinstance(e, SecretProblem):
        return f"{name}: {e.name or 'secret file'}: {e.why or 'rejected'}"
    if isinstance(e, StateTooOld):  # fixed text: migration versions only
        return f"{name}: {e}"
    if isinstance(e, OSError):
        return f"{name}: {e.strerror or 'cannot read'}"  # strerror carries no filename
    return f"{name}: cannot read the state database"
