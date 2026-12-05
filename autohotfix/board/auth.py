# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Board admin password, login throttle and sessions (decisions 0067 r1-r4 r8, 0044).

The password is stored only as `scrypt$16384$8$1$<salt b64>$<hash b64>` in
`<secrets_dir>/board-admin.scrypt`, written 0600 through a temp name and an atomic rename.
Sessions live in memory only. Nothing here logs or raises a password, a hash or a token.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import secrets
import sys
import threading
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from autohotfix._secret import read_secret_file

PASSWORD_FILE = "board-admin.scrypt"
MIN_LEN = 12
IDLE = timedelta(minutes=30)
ABSOLUTE = timedelta(hours=12)
FAILS = 5
WINDOW = timedelta(minutes=15)
LOCKOUT = timedelta(seconds=60)
CHANNELS = ("front", "tunnel", "claim")  # one failure window each (0077 r6, 0078 r1)
MAX_LOGIN_TOKENS = 1000
_N, _R, _P, _SALT, _DK = 16384, 8, 1, 16, 32
_PREFIX = f"scrypt${_N}${_R}${_P}$"


class PasswordTooShort(ValueError):
    """A password under MIN_LEN; the text never holds the password."""


def _scrypt(pw: str, salt: bytes) -> bytes:
    return hashlib.scrypt(pw.encode("utf-8"), salt=salt, n=_N, r=_R, p=_P, dklen=_DK)


def hash_password(pw: str, salt: bytes | None = None) -> str:
    salt = secrets.token_bytes(_SALT) if salt is None else salt
    b64 = lambda b: base64.b64encode(b).decode("ascii")
    return f"{_PREFIX}{b64(salt)}${b64(_scrypt(pw, salt))}"


def _parse(stored: str) -> tuple[bytes, bytes] | None:
    parts = stored.split("$") if isinstance(stored, str) else []
    if len(parts) != 6 or "$".join(parts[:4]) + "$" != _PREFIX:
        return None
    try:
        salt = base64.b64decode(parts[4], validate=True)
        want = base64.b64decode(parts[5], validate=True)
    except (binascii.Error, ValueError):
        return None
    return (salt, want) if len(salt) == _SALT and len(want) == _DK else None


def valid_hash(stored: str) -> bool:
    """True when ``stored`` has the 0067 r1 format (checked without hashing anything)."""
    return _parse(stored) is not None


def check_password(pw: str, stored: str) -> bool:
    """True only for the right password; a malformed `stored` is False plus one safe line."""
    parsed = _parse(stored)
    if parsed is None:
        sys.stderr.write("board: password file unreadable\n")
        return False
    salt, want = parsed
    return hmac.compare_digest(_scrypt(pw, salt), want)


def read_password(secrets_dir: Path) -> str | None:
    """The stored hash line; None only when the file is absent (decision 0044).

    A present file that fails the 0044 rules raises SecretProblem: the caller must treat that as
    "cannot tell", never as "no password yet" (that would open the set-password page).
    """
    path = Path(secrets_dir) / PASSWORD_FILE
    try:
        os.lstat(path)
    except FileNotFoundError:
        return None
    return read_secret_file(path)


def password_stamp(stored: str) -> str:
    """A short stamp of the stored password line (0078 r2): a session holds the stamp of the line
    it was made under and ends when the line changes. It is a hash of the line, never the line."""
    return hashlib.sha256(stored.encode("utf-8")).hexdigest()[:16]


def write_password(secrets_dir: Path, pw: str) -> bool:
    """Atomically write the hash 0600 (temp name, fsync, rename). PasswordTooShort under MIN_LEN.

    Returns True when the directory entry was also fsynced. False means the password IS written
    and live but the directory sync failed (0021: written, not "failed"); the caller warns.
    """
    if len(pw) < MIN_LEN:
        raise PasswordTooShort(f"password must be at least {MIN_LEN} characters (decision 0067)")
    return _write_secret_line(Path(secrets_dir) / PASSWORD_FILE, hash_password(pw))


def _write_secret_line(path: Path, line: str) -> bool:
    """Write one line to `path` 0600 through a temp name, fsync and an atomic rename, then fsync
    the directory. Returns that directory sync's result (False: written, but it may not survive a
    power cut). Shared by the password and the claim code (0067 r1, 0078 r1, 0044)."""
    d, name = path.parent, path.name
    tmp = d / f".{name}.{secrets.token_hex(8)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        try:
            os.fchmod(fd, 0o600)  # whatever the umask (0067 r1, 0044)
        except BaseException:
            os.close(fd)
            raise
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(line + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    try:  # after the rename the line is live: a failure here is a warning, not a refusal
        dfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        return False
    return True


@dataclass
class Session:
    token: str = field(repr=False)
    csrf: str = field(repr=False)
    created: datetime
    last: datetime
    message: str | None = field(default=None, repr=False)
    pending_cert: tuple[str, bytes] | None = field(default=None, repr=False)  # 0074 r2
    stamp: str = field(default="", repr=False)  # password_stamp of the line it was made under


class Sessions:
    """In-memory sessions, the login throttle and the pre-login tokens (decision 0067 r2-r4)."""

    def __init__(self, clock: Callable[[], datetime]) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._sessions: dict[str, Session] = {}
        self._fail_log: dict[str, list[datetime]] = {c: [] for c in CHANNELS}
        self._locked_until: dict[str, datetime | None] = {c: None for c in CHANNELS}
        self._login_tokens: OrderedDict[str, None] = OrderedDict()

    @property
    def _fails(self) -> list[datetime]:
        """The tunnel's failure window (the name the pre-0077 tests read)."""
        return self._fail_log["tunnel"]

    @staticmethod
    def _channel(channel: str) -> str:
        if channel not in CHANNELS:
            raise ValueError(f"unknown login channel: {channel!r}")
        return channel

    def _is_locked(self, now: datetime, channel: str) -> bool:
        until = self._locked_until[channel]
        return until is not None and now < until

    def locked(self, channel: str = "tunnel") -> bool:
        """Is this listener's login throttled (decisions 0067 r3, 0077 r6)?"""
        self._channel(channel)
        with self._lock:
            return self._is_locked(self._clock(), channel)

    def login(self, pw_ok: bool, channel: str = "tunnel", stamp: str = "") -> str | None:
        """A new session token, or None (wrong password, or locked: even the right one).

        Failures are counted and throttled per channel, `front` or `tunnel` (0077 r6, amending
        0067 r3): a LAN guesser cannot lock the SSH-tunnel login.
        """
        self._channel(channel)
        with self._lock:
            now = self._clock()
            if self._is_locked(now, channel):
                return None  # does not extend the lock
            if not pw_ok:
                fails = [t for t in self._fail_log[channel] if now - t < WINDOW] + [now]
                self._fail_log[channel] = fails
                what = "claim failed" if channel == "claim" else "login failed"
                where = " on the front" if channel == "front" else ""
                sys.stderr.write(f"board: {what}{where} ({len(fails)} in window)\n")
                if len(fails) >= FAILS:
                    self._locked_until[channel] = now + LOCKOUT
                return None
            self._fail_log[channel] = []
            self._locked_until[channel] = None
            s = Session(secrets.token_urlsafe(32), secrets.token_urlsafe(32), now, now, stamp=stamp)
            self._sessions[s.token] = s
            return s.token

    def get(self, token: str | None, stamp: str | None = None) -> Session | None:
        """The live session (idle time refreshed), or None; an expired one is deleted. With
        `stamp`, a session made under another password line is deleted too (0078 r2)."""
        if not isinstance(token, str):
            return None
        with self._lock:
            s = self._sessions.get(token)
            if s is None:
                return None
            now = self._clock()
            if now - s.created >= ABSOLUTE or now - s.last >= IDLE:
                del self._sessions[token]
                return None
            if stamp is not None and not hmac.compare_digest(
                s.stamp.encode("ascii", "replace"), stamp.encode("ascii", "replace")
            ):
                del self._sessions[token]
                return None
            s.last = now
            return s

    def _live(self, token: str) -> Session | None:
        """The unexpired session (idle time NOT refreshed), caller holds the lock."""
        s = self._sessions.get(token)
        if s is None:
            return None
        now = self._clock()
        if now - s.created >= ABSOLUTE or now - s.last >= IDLE:
            del self._sessions[token]
            return None
        return s

    def touch(self, token: str | None) -> None:
        """Refresh a live session's idle time (0067 r4, 0073 r7); no-op for an unknown or
        expired token (an expired one is deleted, as get() does)."""
        if not isinstance(token, str):
            return
        with self._lock:
            s = self._live(token)
            if s is not None:
                s.last = self._clock()

    def say(self, token: str | None, text: str) -> None:
        """Leave one message for the next page of a live session; never creates a session."""
        self._put(token, text, replace=True)

    def say_if_empty(self, token: str | None, text: str) -> None:
        """say(), unless a message is already waiting: a put-back never hides a newer one."""
        self._put(token, text, replace=False)

    def _put(self, token: str | None, text: str, *, replace: bool) -> None:
        if not isinstance(token, str):
            return
        with self._lock:
            s = self._live(token)
            if s is not None and (replace or s.message is None):
                s.message = text

    def take(self, token: str | None) -> str | None:
        """The session's pending message, cleared by the read; None for an unknown session."""
        if not isinstance(token, str):
            return None
        with self._lock:
            s = self._live(token)
            if s is None:
                return None
            text, s.message = s.message, None
            return text

    def set_pending_cert(self, token: str | None, url: str, fp: bytes) -> None:
        """Remember the certificate this session read (0074 r2); never creates a session."""
        if not isinstance(token, str):
            return
        with self._lock:
            s = self._live(token)
            if s is not None:
                s.pending_cert = (url, fp)

    def clear_pending_cert(
        self, token: str | None, only: tuple[str | None, bytes | None] | None = None
    ) -> None:
        """Drop the pending certificate; with `only`, just while it still equals `only`."""
        if not isinstance(token, str):
            return
        with self._lock:
            s = self._live(token)
            if s is not None and (only is None or s.pending_cert == only):
                s.pending_cert = None

    def pending_cert(self, token: str | None) -> tuple[str, bytes] | None:
        """The session's pending certificate; read only, not consumed."""
        if not isinstance(token, str):
            return None
        with self._lock:
            s = self._live(token)
            return None if s is None else s.pending_cert

    def logout(self, token: str | None) -> None:
        with self._lock:
            self._sessions.pop(token, None) if isinstance(token, str) else None

    def login_token(self) -> str:
        t = secrets.token_urlsafe(32)
        with self._lock:
            self._login_tokens[t] = None
            while len(self._login_tokens) > MAX_LOGIN_TOKENS:
                self._login_tokens.popitem(last=False)
        return t

    def check_login_token(self, token: str | None) -> bool:
        """True once per issued pre-login token (consumed by the check)."""
        if not isinstance(token, str):
            return False
        with self._lock:
            return self._login_tokens.pop(token, 1) is None
