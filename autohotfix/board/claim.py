# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The appliance's one-time claim code (decision 0078 r1).

The code is 8 Crockford base32 symbols, shown `XXXX-XXXX`. It is stored only as the password-style
scrypt line in `<secrets_dir>/board-claim` (0600, decision 0044 file rules), never in plaintext.
Nothing here logs, raises or returns a stored code; only `new_code` returns a fresh one, for the
`board claim-reset` stdout line.
"""

from __future__ import annotations

import os
import secrets
import threading
from pathlib import Path

from autohotfix._secret import read_secret_file
from autohotfix.board import auth

CLAIM_FILE = "board-claim"
ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_READ_AS = str.maketrans({"O": "0", "I": "1", "L": "1"})
# One claim at a time in this process: the check, the password write and the code removal are
# one step, so a code works once even for two requests that arrive together.
LOCK = threading.Lock()


def new_code() -> str:
    raw = "".join(secrets.choice(ALPHABET) for _ in range(8))
    return f"{raw[:4]}-{raw[4:]}"


def normalise(text: str) -> str | None:
    """`XXXX-XXXX`, or None when the input is not 8 alphabet symbols once upper-cased, `-` and
    spaces removed, `O` read as `0` and `I`/`L` as `1`."""
    if not isinstance(text, str) or not text.isascii():
        return None
    raw = text.upper().replace("-", "").replace(" ", "").translate(_READ_AS)
    if len(raw) != 8 or any(ch not in ALPHABET for ch in raw):
        return None
    return f"{raw[:4]}-{raw[4:]}"


def write_claim(secrets_dir: Path, code: str) -> None:
    """Store the code's hash 0600 through a temp name and an atomic rename (0044)."""
    norm = normalise(code)
    if norm is None:
        raise ValueError("not a claim code")
    auth._write_secret_line(Path(secrets_dir) / CLAIM_FILE, auth.hash_password(norm))


def read_claim(secrets_dir: Path) -> str | None:
    """The stored hash line; None only when the file is absent. A present file the 0044 rules
    reject raises SecretProblem ("cannot tell", never "no claim")."""
    path = Path(secrets_dir) / CLAIM_FILE
    try:
        os.lstat(path)
    except FileNotFoundError:
        return None
    return read_secret_file(path)


def check_claim(text: str, stored: str) -> bool:
    """True only for the stored code, however it was typed (see `normalise`)."""
    norm = normalise(text)
    return norm is not None and auth.check_password(norm, stored)


def consume(secrets_dir: Path, password: str) -> bool:
    """Write the admin password, then remove the claim file and fsync the directory.

    PasswordTooShort leaves the claim in place. Returns True when both directory syncs
    succeeded; False means the password IS written and live but may not survive a power cut.
    """
    d = Path(secrets_dir)
    synced = auth.write_password(d, password)
    try:
        os.unlink(d / CLAIM_FILE)
    except FileNotFoundError:
        pass
    try:
        dfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        return False
    return synced
