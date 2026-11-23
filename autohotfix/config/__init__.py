# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Config: load, validate, version. The engine and the board read live config via load_live."""

from autohotfix.config.load import ConfigError, load_config
from autohotfix.config.write import load_live

__all__ = ["ConfigError", "load_config", "load_live"]
