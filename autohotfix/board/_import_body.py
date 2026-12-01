# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The secret-form body reader and the key temp-dir cleanup (decisions 0073 r4, r5, 0074 r4).

The body is read into a ``bytearray``. The caller names the secret fields (``password`` and
``key`` for `POST /act/import`, ``secret`` for `POST /act/hv_add`) and its body limit. Those
fields are percent-decoded straight into bytearrays and never become ``str``; the other fields
are parsed to text, multi-valued (the repeated ``host=`` checkboxes). The raw body is zeroed
before ``read`` returns. Copies that WSGI itself hands over are the documented 0053 limit.
Nothing here puts a field value in a log line or an exception.
"""

from __future__ import annotations

import os
import shutil
import stat
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qs, unquote_plus

IMPORT_MAX_BODY = 32768  # bytes (0073 r4)
KEY_DIR_PREFIX = "autohotfix-board-key-"  # the pasted key's private temp dir (0073 r5)
SECRET_FIELDS = ("password", "key")
_FORM_TYPE = "application/x-www-form-urlencoded"
_HEX = {c: int(chr(c), 16) for c in b"0123456789abcdefABCDEF"}


@dataclass
class ImportForm:
    fields: dict[str, list[str]]
    secrets: dict[str, bytearray] = field(default_factory=dict, repr=False)

    @property
    def password(self) -> bytearray | None:
        return self.secrets.get("password")

    @property
    def key(self) -> bytearray | None:
        return self.secrets.get("key")

    def wipe(self) -> None:
        """Zero every secret in place (its length is kept)."""
        for b in self.secrets.values():
            _zero(b)


def _zero(b: bytearray) -> None:
    b[:] = bytes(len(b))  # same length: overwritten in place, never reallocated


def _decoded_len(src) -> int | None:
    """The decoded length of one form value, or None for a bad percent-escape."""
    n, i = 0, 0
    while i < len(src):
        if src[i] == 0x25:  # '%'
            if i + 3 > len(src) or src[i + 1] not in _HEX or src[i + 2] not in _HEX:
                return None
            i += 3
        else:
            i += 1
        n += 1
    return n


def _unquote_into(src, out: bytearray) -> bool:
    """Percent-decode ``src`` into ``out`` (pre-sized by ``_decoded_len``). False: bad escape.

    The brief's decoder, writing by index into a pre-sized buffer so no partial copy of the
    secret is left behind by a reallocation, and decoding hex digits through a table instead of
    a 2-character ``str``.
    """
    i = j = 0
    while i < len(src):
        c = src[i]
        if c == 0x2B:  # '+'
            out[j] = 0x20
            i += 1
        elif c == 0x25:  # '%'
            if i + 3 > len(src) or src[i + 1] not in _HEX or src[i + 2] not in _HEX:
                return False
            out[j] = _HEX[src[i + 1]] * 16 + _HEX[src[i + 2]]
            i += 3
        else:
            out[j] = c
            i += 1
        j += 1
    return True


def _length(environ: dict) -> int | None:
    """The Content-Length, or None when it is not a non-negative integer (shared with app)."""
    raw = (environ.get("CONTENT_LENGTH") or "0").strip()
    return int(raw) if raw.isascii() and raw.isdigit() else None


def _read_raw(environ: dict, n: int) -> bytearray | None:
    """Exactly ``n`` body bytes in a bytearray, or None for a short body."""
    buf = bytearray(n)
    stream = environ["wsgi.input"]
    got = 0
    if hasattr(stream, "readinto"):
        with memoryview(buf) as mv:
            while got < n:
                k = stream.readinto(mv[got:])
                if not k:
                    break
                got += k
    else:  # the immutable chunk is the 0053 limit
        while got < n:
            chunk = stream.read(n - got)
            if not chunk:
                break
            buf[got : got + len(chunk)] = chunk
            got += len(chunk)
    if got != n:
        _zero(buf)
        return None
    return buf


def _parse(body: bytearray, secret_fields: tuple[str, ...]) -> ImportForm | int:
    secrets: dict[str, bytearray] = {}
    plain: list[bytes] = []
    form = ImportForm({})
    try:
        with memoryview(body) as mv:
            start = 0
            while start <= len(body):
                end = body.find(b"&", start)
                end = len(body) if end < 0 else end
                if end > start:
                    eq = body.find(b"=", start, end)
                    name_end = end if eq < 0 else eq
                    name = unquote_plus(
                        bytes(body[start:name_end]).decode("ascii"), errors="strict"
                    )
                    if name in secret_fields:
                        if name in secrets:
                            return 400  # a repeated secret field
                        with mv[name_end + 1 : end] if eq >= 0 else mv[0:0] as val:
                            size = _decoded_len(val)
                            if size is None:
                                return 400
                            secrets[name] = out = bytearray(size)
                            if not _unquote_into(val, out):
                                return 400
                    else:
                        plain.append(bytes(body[start:end]))
                start = end + 1
        qs = b"&".join(plain).decode("ascii")
        form.fields = parse_qs(qs, keep_blank_values=True, encoding="utf-8", errors="strict")
        form.secrets = secrets
        return form
    except UnicodeDecodeError:
        return 400  # a non-secret field that is not UTF-8 (the exception text is not shown)
    finally:
        if form.secrets is not secrets:
            for b in secrets.values():  # refused: nothing of the secrets is kept
                _zero(b)


def read(
    environ: dict,
    secret_fields: tuple[str, ...] = SECRET_FIELDS,
    max_body: int = IMPORT_MAX_BODY,
) -> ImportForm | int:
    """The form with ``secret_fields`` in bytearrays, or the HTTP status to answer: 413 over
    ``max_body`` or a bad length (the body is not read), 400 for a body that is not ASCII
    application/x-www-form-urlencoded, a short body, a repeated or badly escaped secret field,
    or a field that is not UTF-8."""
    n = _length(environ)
    if n is None or n > max_body:
        return 413
    ctype = (environ.get("CONTENT_TYPE") or "").split(";")[0].strip().lower()
    if ctype and ctype != _FORM_TYPE:
        return 400
    body = _read_raw(environ, n)
    if body is None:
        return 400
    try:
        if not body.isascii():
            return 400
        return _parse(body, secret_fields)
    finally:
        _zero(body)


def remove_leftovers(tmp: Path) -> int:
    """Remove ``KEY_DIR_PREFIX`` directories in ``tmp`` owned by this uid; the count removed.

    Symlinks, files and other users' directories are left alone; nothing is followed.
    A second board started by the same uid while the first one runs an import would remove the
    first one's live key dir: accepted, one board per appliance and the sweep runs only at start
    (spec section 6)."""
    removed, uid = 0, os.getuid()
    try:
        names = os.listdir(tmp)
    except OSError:
        return 0
    for name in names:
        if not name.startswith(KEY_DIR_PREFIX):
            continue
        path = Path(tmp) / name
        try:
            st = os.lstat(path)
        except OSError:
            continue
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != uid:
            continue
        try:
            shutil.rmtree(path)  # rmtree never follows symlinks inside the dir
        except OSError:
            continue
        removed += 1
    return removed
