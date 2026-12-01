# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Versioned config directory: `v<N>.json` files, never overwritten, 0600, atomic."""

from __future__ import annotations

import fcntl
import json
import os
import re
import secrets
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from autohotfix.config.load import ConfigError, load_config
from autohotfix.config.model import Config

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


def has_version(cfg_dir: Path) -> bool:
    """True when any `v<N>.json` exists (loadable or not). An OSError propagates: the caller
    cannot tell (decision 0073 r11)."""
    return bool(config_dir_versions(cfg_dir))


def load_version(p: Path, n: int) -> Config:
    """load_config, plus: the document's version must equal the N in its file name."""
    cfg = load_config(p)
    if cfg.version != n:
        raise ConfigError(
            str(p), "$.version", f"file name says version {n} but the document says {cfg.version}"
        )
    return cfg


def scan_versions(d: Path) -> tuple[int | None, list[tuple[Path, str]]]:
    """(highest loadable version, [(path, error)] for newer files that failed to load).

    A file whose document `version` differs from the N in `v<N>.json` counts as corrupt.
    """
    d = Path(d)
    bad: list[tuple[Path, str]] = []
    for n in reversed(config_dir_versions(d)):
        p = d / f"v{n}.json"
        try:
            load_version(p, n)
        except ConfigError as e:
            bad.append((p, str(e)))
            continue
        return n, bad
    return None, bad


def current_version(d: Path) -> int | None:
    """Highest `v<N>.json` that loads; corrupt newer files are skipped (caller reports them).

    For approve/rollback BASE selection only. Anything that ACTS on the config (the engine,
    the board) must use load_live, which refuses instead of running an older config.
    """
    return scan_versions(d)[0]


def load_live(cfg_dir: Path) -> tuple[int, Config]:
    """The live config: (N, Config) for the HIGHEST-numbered `v<N>.json`.

    The engine and the board MUST read config through this. It never falls back: raises
    ConfigError (the caller's run is did-not-run) when the directory is missing or holds no
    `v<N>.json`, or when the highest-numbered one does not load or its document version is
    not N. Silently running an older config after a corrupt newest one would undo an
    approval without anyone seeing it.
    """
    d = Path(cfg_dir)
    try:
        nums = config_dir_versions(d)
    except OSError as e:
        raise ConfigError(str(d), "$", f"cannot read config directory: {e}") from e
    if not nums:
        raise ConfigError(str(d), "$", "no config version exists")
    n = nums[-1]
    return n, load_version(d / f"v{n}.json", n)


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


def tighten_dir(d: Path) -> None:
    """The config dir is owner-only (0700); an existing looser dir is tightened."""
    if stat.S_IMODE(os.stat(d).st_mode) & 0o077:
        os.chmod(d, 0o700)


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
    tighten_dir(d)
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
            raise ConfigError(str(final), e.json_path, e.problem, e.shown_path) from None
        os.link(tmp, final)  # fails with FileExistsError if final exists
    finally:
        tmp.unlink(missing_ok=True)
    _fsync_dir(d)
    return final
