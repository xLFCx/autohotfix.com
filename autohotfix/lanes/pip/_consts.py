# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""pip-only constants: quiet flags and the time limits of pip's own commands."""

from __future__ import annotations

_PIP_QUIET = ("--no-input", "--disable-pip-version-check")
_T_FP, _T_PLAN, _T_INSTALL = 120.0, 600.0, 1800.0
_LEFT_AT_NEW = "the venv may be left at the new versions (package rollback is not done here)"
