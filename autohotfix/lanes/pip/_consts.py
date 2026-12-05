# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""pip-only constants: quiet flags, the one index (0002, amended 2026-12-05), and the time limits of pip's own
commands."""

from __future__ import annotations

_PIP_QUIET = ("--no-input", "--disable-pip-version-check")
# 0002 (amended 2026-12-05, B5): pip consults pypi.org and nothing else. PIP_CONFIG_FILE set
# to the null device makes pip load no config file at all (the global, the venv's, the
# owner's): --isolated alone still loads the global and site files, so their extra-index-url
# would stay. --isolated drops PIP_* variables.
PYPI_SIMPLE = "https://pypi.org/simple/"
PYPI_FILES = "https://files.pythonhosted.org/"
_PIP_ENV = ("env", "PIP_CONFIG_FILE=/dev/null")
_PIP_INDEX = ("--isolated", "--index-url", PYPI_SIMPLE)
_T_FP, _T_PLAN, _T_INSTALL = 120.0, 600.0, 1800.0
_LEFT_AT_NEW = "the venv may be left at the new versions (package rollback is not done here)"
