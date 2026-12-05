# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The appliance's own key for one imported host (decision 0053 r5, r9; decision 0044).

``ssh-keygen -q -t ed25519 -N '' -C autohotfix-<id> -f <keys_dir>/host-<id>.key`` through the
LocalRunner. The private key must come out a regular file of mode 0600 owned by us; the
public line is rebuilt from its validated parts. An existing key file is never overwritten.
Any failure deletes what the call made and refuses before anything reached the target.
"""

from __future__ import annotations

import base64
import binascii
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from autohotfix.discover.scan import fingerprint
from autohotfix.importer import ImportRefused
from autohotfix.localrun import LocalRunner
from autohotfix.target._ssh_common import _BAD_PATH_CHARS
from autohotfix.target.keys import key_file

# decision 0053 r9: `h_` + 8 lowercase hex
IMPORT_ID_RE = re.compile(r"\Ah_[0-9a-f]{8}\Z")
_ED_PREFIX = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
_STEP = "key"


@dataclass(frozen=True)
class PubKey:
    line: str  # "ssh-ed25519 <base64> autohotfix-<id>"
    sha256: str  # "SHA256:<43 base64>", the key's fingerprint


def _paths(keys_dir: Path, host_id: str) -> tuple[Path, Path]:
    if not isinstance(host_id, str) or not IMPORT_ID_RE.fullmatch(host_id):
        raise ValueError(f"not an import host id: {host_id!r}")
    priv = key_file(keys_dir, host_id)
    return priv, priv.with_name(priv.name + ".pub")


def delete(keys_dir: Path, host_id: str) -> None:
    """Remove the host's key pair; a missing file is fine."""
    for p in _paths(keys_dir, host_id):
        try:
            os.unlink(p)
        except FileNotFoundError:
            pass


def _refuse(keys_dir: Path, host_id: str, why: str) -> ImportRefused:
    delete(keys_dir, host_id)
    return ImportRefused(_STEP, why, True)


def _read_pub(p: Path) -> str:
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file")
        return os.read(fd, 4096).decode("ascii")
    finally:
        os.close(fd)


def generate(lr: LocalRunner, keys_dir: Path, host_id: str) -> PubKey:
    priv, pub = _paths(keys_dir, host_id)
    if str(priv).startswith(("~", "-")) or _BAD_PATH_CHARS.search(str(priv)):
        raise ValueError(f"unsafe character in path: {str(priv)!r}")
    if not Path(keys_dir).is_dir():
        raise ImportRefused(_STEP, f"the keys directory {keys_dir} does not exist", True)
    for p in (priv, pub):
        if os.path.lexists(p):  # never overwritten, never deleted: not ours
            raise ImportRefused(_STEP, f"{p} already exists", True)
    argv = ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"autohotfix-{host_id}",
            "-f", str(priv)]  # fmt: skip
    r = lr.run(argv, timeout=30.0)
    if r.rc == 127:
        raise _refuse(keys_dir, host_id, "ssh-keygen is not installed")
    if r.rc != 0 or r.timed_out:
        why = "timed out" if r.timed_out else f"rc {r.rc}"
        raise _refuse(keys_dir, host_id, f"ssh-keygen failed ({why})")
    try:
        st = os.lstat(priv)
    except OSError:
        raise _refuse(keys_dir, host_id, "ssh-keygen wrote no private key") from None
    mode = stat.S_IMODE(st.st_mode)
    if not stat.S_ISREG(st.st_mode) or mode != 0o600 or st.st_uid != os.getuid():
        raise _refuse(keys_dir, host_id, f"the new private key is not ours with mode 0600 "
                      f"(mode {mode:04o})")  # fmt: skip
    got = _pub_of(pub, host_id)
    if got is None:
        raise _refuse(keys_dir, host_id, "the new public key is not the ed25519 key asked for")
    return got


def _pub_of(pub: Path, host_id: str) -> PubKey | None:
    """The validated ed25519 public key commented ``autohotfix-<host_id>``, else None."""
    try:
        parts = _read_pub(pub).strip().split(" ")
        blob = base64.b64decode(parts[1], validate=True) if len(parts) == 3 else b""
    except (OSError, UnicodeDecodeError, binascii.Error, ValueError):
        parts, blob = [], b""
    if (
        len(parts) != 3
        or parts[0] != "ssh-ed25519"
        or parts[2] != f"autohotfix-{host_id}"
        or len(blob) != 51
        or not blob.startswith(_ED_PREFIX)
    ):
        return None
    b64 = base64.b64encode(blob).decode()
    return PubKey(f"ssh-ed25519 {b64} autohotfix-{host_id}", fingerprint(blob))


def read_pub(keys_dir: Path, host_id: str) -> PubKey | None:
    """The appliance's existing public key for an imported host (re-key, launch review B3), read
    no-follow; None when it is missing or not the ed25519 key an import made."""
    return _pub_of(_paths(keys_dir, host_id)[1], host_id)
