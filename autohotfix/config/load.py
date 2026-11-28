# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Load and validate a schema-1 config file. Any problem raises ConfigError (engine refuses)."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

from autohotfix.config._validate import Failure, build_config, parse_pickup
from autohotfix.config.model import Config

__all__ = ["ConfigError", "load_config", "parse_pickup", "validate_doc"]


class ConfigError(Exception):
    def __init__(
        self, file: str, json_path: str, problem: str, shown_path: str | None = None
    ) -> None:
        self.file = file
        self.json_path = json_path
        self.shown_path = json_path if shown_path is None else shown_path  # no document keys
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
    """Load and validate one config file. Refuses a file readable by group or others: a
    config names hosts, users and commands, and is only ever written 0600."""
    name = str(path)
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError as e:
        raise ConfigError(name, "$", f"cannot read file: {e}") from e
    with os.fdopen(fd, "rb") as f:  # mode checked on the open file, not the name (no TOCTOU)
        mode = stat.S_IMODE(os.fstat(f.fileno()).st_mode)
        if mode & 0o077:
            raise ConfigError(
                name, "$", f"insecure mode {mode:o} (must not be accessible by group or others)"
            )
        try:
            text = f.read().decode("utf-8")
        except (OSError, UnicodeDecodeError) as e:
            raise ConfigError(name, "$", f"cannot read file: {e}") from e
    try:
        data = json.loads(text, object_pairs_hook=_no_dupes)
    except (ValueError, RecursionError) as e:
        raise ConfigError(name, "$", f"not valid JSON: {e}") from e
    return validate_doc(data, name)


def validate_doc(data: object, name: str) -> Config:
    """The full validation `load_config` runs, on a document already in memory (decision 0060
    r1: a proposal is checked against the config with its value applied, nothing written).
    `name` is the file name the ConfigError reports."""
    try:
        return build_config(data)
    except Failure as f:
        raise ConfigError(name, f.json_path, f.problem, f.shown_path) from None
    except RecursionError:
        raise ConfigError(name, "$", "nesting too deep") from None
