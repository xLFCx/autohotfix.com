# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Read one secret file: hypervisor connections and alert channels (decisions 0044, 0050 r4).

The file is a regular file (never a symlink), mode 0600, owned by the running user, one line of
UTF-8 with no control characters and no surrounding whitespace. A problem names the path and the
rule that failed, never any part of the contents.
"""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path

MAX_BYTES = 4096
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


class SecretProblem(Exception):
    """A secret file that must not be used. `reason` never contains the secret."""

    def __init__(self, reason: str, *, name: str = "", why: str = "") -> None:
        self.reason = reason
        self.name = name  # the file's base name only: safe to show on a page
        self.why = why
        super().__init__(reason)

    def __str__(self) -> str:
        return self.reason


def mode_problem(st: os.stat_result) -> str:
    if not stat.S_ISREG(st.st_mode):
        return "not a regular file"
    if stat.S_IMODE(st.st_mode) != 0o600:
        return f"mode {stat.S_IMODE(st.st_mode):04o} is not 0600"
    if st.st_uid != os.getuid():
        return f"owned by uid {st.st_uid}, not the running user"
    return ""


def fail(path: Path, why: str) -> SecretProblem:
    return SecretProblem(
        f"secret file {path}: {why} (decision 0044)", name=Path(path).name, why=why
    )


def checked_stat(path: Path) -> os.stat_result:
    """lstat + the file rules (regular, 0600, ours)."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        raise fail(path, "missing") from None
    except OSError as e:
        raise fail(path, f"cannot stat: {e.strerror}") from None
    if why := mode_problem(st):
        raise fail(path, why)
    return st


def read_secret_file(path: Path) -> str:
    """The one-line secret text of `path`, or SecretProblem."""
    st = checked_stat(path)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        raise fail(path, f"cannot open: {e.strerror}") from None
    with os.fdopen(fd, "rb") as f:
        st2 = os.fstat(f.fileno())
        if (st2.st_dev, st2.st_ino) != (st.st_dev, st.st_ino) or mode_problem(st2):
            raise fail(path, "changed while being read")
        raw = f.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise fail(path, f"larger than {MAX_BYTES} bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise fail(path, "not valid UTF-8") from None
    text = text.removesuffix("\n")
    if not text.strip():
        raise fail(path, "empty")
    if _CTRL_RE.search(text):
        raise fail(path, "must be one line with no control characters")
    if text != text.strip():
        raise fail(path, "leading or trailing whitespace")
    return text
