# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Versioned config directory: `v<N>.json` files, never overwritten, 0600, atomic."""

from __future__ import annotations

import fcntl
import json
import os
import re
import secrets
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from autohotfix.config.load import ConfigError, load_config

_VERSION_RE = re.compile(r"v(0|[1-9][0-9]*)\.json")
LOCK_NAME = ".approve.lock"


def config_dir_versions(d: Path) -> list[int]:
    """Every N with a file named exactly `v<N>.json` (loadable or not), ascending."""
    out = []
    for p in Path(d).iterdir():
        m = _VERSION_RE.fullmatch(p.name)
        if m and p.is_file():
            out.append(int(m.group(1)))
    return sorted(out)


def scan_versions(d: Path) -> tuple[int | None, list[tuple[Path, str]]]:
    """(highest loadable version, [(path, error)] for newer files that failed to load)."""
    d = Path(d)
    bad: list[tuple[Path, str]] = []
    for n in reversed(config_dir_versions(d)):
        p = d / f"v{n}.json"
        try:
            load_config(p)
        except ConfigError as e:
            bad.append((p, str(e)))
            continue
        return n, bad
    return None, bad


def current_version(d: Path) -> int | None:
    """Highest `v<N>.json` that loads; corrupt newer files are skipped (caller reports them)."""
    return scan_versions(d)[0]


def next_number(d: Path) -> int:
    """One past the highest existing number, corrupt files included (never reuse a name)."""
    nums = config_dir_versions(d)
    return (nums[-1] if nums else 0) + 1


@contextmanager
def config_lock(d: Path) -> Iterator[None]:
    """Exclusive cross-process lock for a whole read-check-write on the config dir."""
    fd = os.open(Path(d) / LOCK_NAME, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)  # closing releases the flock


def _fsync_dir(d: Path) -> None:
    fd = os.open(d, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_version(d: Path, doc: dict) -> Path:
    """Write `doc` as `v<doc["version"]>.json`: temp file, fsync, validate, link, fsync dir.

    Raises FileExistsError if that version exists (never replaces), ConfigError if the document
    does not validate (nothing is linked). Mode 0600.
    """
    d = Path(d)
    version = doc.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        raise ConfigError(str(d), "$.version", "must be a positive integer")
    final = d / f"v{version}.json"
    tmp = d / f".tmp-{secrets.token_hex(8)}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=2, sort_keys=False, allow_nan=False)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        try:
            load_config(tmp)
        except ConfigError as e:
            raise ConfigError(str(final), e.json_path, e.problem) from None
        os.link(tmp, final)  # fails with FileExistsError if final exists
    finally:
        tmp.unlink(missing_ok=True)
    _fsync_dir(d)
    return final
