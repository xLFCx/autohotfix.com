# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""npm-only constants: file names, quiet flags and the time limits of npm's own commands."""

from __future__ import annotations

LOCK = "package-lock.json"
HIDDEN_LOCK = "node_modules/.package-lock.json"
_NPM_QUIET = ("--no-audit", "--no-fund", "--no-update-notifier")
_T_NODE, _T_LS, _T_RESOLVE, _T_CI = 120.0, 300.0, 600.0, 900.0
_LEFT_AT_NEW = "node_modules may be left at the new versions (package rollback is not done here)"
