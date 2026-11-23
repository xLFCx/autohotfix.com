# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Load and validate a schema-1 config file. Any problem raises ConfigError (engine refuses)."""

from __future__ import annotations

import json
from pathlib import Path

from autohotfix.config._validate import Failure, build_config, parse_pickup
from autohotfix.config.model import Config

__all__ = ["ConfigError", "load_config", "parse_pickup"]


class ConfigError(Exception):
    def __init__(self, file: str, json_path: str, problem: str) -> None:
        self.file = file
        self.json_path = json_path
        self.problem = problem
        super().__init__(f"{file}: {json_path}: {problem}")


def _no_dupes(pairs: list[tuple[str, object]]) -> dict:
    out: dict = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate key '{k}'")
        out[k] = v
    return out


def load_config(path: Path) -> Config:
    name = str(path)
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise ConfigError(name, "$", f"cannot read file: {e}") from e
    try:
        data = json.loads(text, object_pairs_hook=_no_dupes)
    except (ValueError, RecursionError) as e:
        raise ConfigError(name, "$", f"not valid JSON: {e}") from e
    try:
        return build_config(data)
    except Failure as f:
        raise ConfigError(name, f.json_path, f.problem) from None
    except RecursionError:
        raise ConfigError(name, "$", "nesting too deep") from None
