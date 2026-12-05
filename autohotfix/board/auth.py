# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Board admin password, login throttle and sessions (decisions 0067 r1-r5 r8, 0044).

The password is stored only as `scrypt$16384$8$1$<salt b64>$<hash b64>` in
`<secrets_dir>/board-admin.scrypt`, written 0600 through a temp name and an atomic rename.
Sessions live in memory only. Nothing here logs or raises a password, a hash or a token.

The throttle (0067 r3, 0077 r6, 0078 r1, as amended 2026-12-05; launch review r1 / r9 I2) keeps
one failure window per CLIENT on the `front` and `claim` channels, and the one window it always
had on the `tunnel`. A device that keeps failing locks only itself. Client keys come from
`board._client` and are kept only as a keyed digest (a per-process random key), never as text.

Per-client state is bounded, `MAX_CLIENTS` buckets per channel. When a new client fails and the
table is full: buckets with no failure left in the window and no lock are dropped first; then the
OLDEST bucket that is not locked is evicted (an attacker churning addresses can only push out
unlocked buckets, never a lock, its own included); if every tracked bucket is locked, the failure
counts in one shared `overflow` window that NEVER locks. Locking it would refuse every newcomer,
the admin included: exactly the global lockout this replaces. Reaching it needs `MAX_CLIENTS`
buckets locked at once, i.e. at least `MAX_CLIENTS` scrypt failures a minute, which only the two
scrypt slots (`_login._HASH_SLOTS`) bound; an
overflow guess costs the same slot time as any other, so the attacker gains no guessing rate.
nginx's `limit_req` does NOT bound this: it keys each full address, and a churning attacker has a
new one for each try. Only the two scrypt slots bound it, so how close an attacker can get to the
cap depends on how fast this machine runs scrypt (a slow appliance CPU puts it further away).

The pre-login token (0067 r5 as amended 2026-12-05) is stateless: `<nonce>.<expiry>.<mac>`, an
HMAC under the same per-process key, so minting holds no state and nothing can evict a token.
It is set as the `ahf_login` cookie and posted back in the form, so only the browser holding the
cookie can use it. One use is kept with a bounded set of SPENT nonces: a token is spent only by a
POST that passed the lock check and holds a scrypt slot, just before the scrypt check (login) or
just before the claim lock (claim: inside the lock it may still be refused, for an appliance
already claimed, a replaced code or a client locked meanwhile, and the token stays spent). A
claim whose two passwords differ, or are short, spends nothing. Evicting an entry re-enables only
that token, for the browser that already spent it. An expired token that is otherwise this
process's own is `expired`, not `bad`: the page comes back with a fresh token and EXPIRED_TEXT.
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
CHANNELS = ("front", "tunnel", "claim")  # 0077 r6, 0078 r1; front and claim per client
MAX_CLIENTS = 4096  # tracked client buckets per channel (about 1 MiB at most)
LOGIN_TOKEN_TTL = timedelta(hours=1)
MAX_SPENT_TOKENS = 4096
EXPIRED_TEXT = "This page expired; enter it again."
_UNKNOWN_KEY = "unknown"  # board._client.UNKNOWN: a front request with no usable address
_OVERFLOW_KEY = "overflow"  # counts, never locks (module docstring)
_RESERVED = (_UNKNOWN_KEY, _OVERFLOW_KEY)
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


@dataclass
class _Bucket:
    """One client's failure window (the times of failures still inside WINDOW) and lock."""

    fails: list[datetime] = field(default_factory=list)
    until: datetime | None = None


class Sessions:
    """In-memory sessions, the login throttle and the pre-login tokens (decision 0067 r2-r5)."""

    def __init__(self, clock: Callable[[], datetime]) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._key = secrets.token_bytes(32)  # this process only: digests and token MACs
        self._sessions: dict[str, Session] = {}
        # per channel: bucket key -> bucket, oldest failure first (move_to_end on each failure)
        self._buckets: dict[str, OrderedDict[str, _Bucket]] = {c: OrderedDict() for c in CHANNELS}
        self._spent: OrderedDict[str, int] = OrderedDict()  # spent nonce digest -> expiry

    @property
    def _fails(self) -> list[datetime]:
        """The tunnel's failure window (the name the pre-0077 tests read)."""
        b = self._buckets["tunnel"].get("")
        return [] if b is None else list(b.fails)

    @staticmethod
    def _channel(channel: str) -> str:
        if channel not in CHANNELS:
            raise ValueError(f"unknown login channel: {channel!r}")
        return channel

    def _digest(self, text: str) -> str:
        return hmac.new(self._key, text.encode("utf-8"), hashlib.sha256).hexdigest()[:32]

    def _bucket_key(self, channel: str, client: str | None) -> str:
        """The tunnel is one window whatever `client` says; on the front and the claim a missing
        client (or board._client.UNKNOWN) is the shared unknown bucket, any other a digest."""
        if channel == "tunnel":
            return ""
        if client is None or client == _UNKNOWN_KEY:
            return _UNKNOWN_KEY
        return "c" + self._digest(f"client\0{client}")

    @staticmethod
    def _is_locked(b: _Bucket | None, now: datetime) -> bool:
        return b is not None and b.until is not None and now < b.until

    def _stale(self, b: _Bucket, now: datetime) -> bool:
        return not self._is_locked(b, now) and all(now - t >= WINDOW for t in b.fails)

    def _bucket_for_failure(self, channel: str, key: str, now: datetime) -> tuple[str, _Bucket]:
        """The bucket a new failure goes in; makes room under MAX_CLIENTS (module docstring)."""
        table = self._buckets[channel]
        b = table.get(key)
        if b is not None or key in _RESERVED or key == "":
            return key, table.setdefault(key, _Bucket()) if b is None else b
        tracked = [k for k in table if k not in _RESERVED]
        if len(tracked) >= MAX_CLIENTS:
            for k in tracked:
                if self._stale(table[k], now):
                    del table[k]
            tracked = [k for k in table if k not in _RESERVED]
        if len(tracked) >= MAX_CLIENTS:
            oldest = next((k for k in tracked if not self._is_locked(table[k], now)), None)
            if oldest is None:
                return _OVERFLOW_KEY, table.setdefault(_OVERFLOW_KEY, _Bucket())
            del table[oldest]
        return key, table.setdefault(key, _Bucket())

    def locked(self, channel: str = "tunnel", client: str | None = None) -> bool:
        """Is this client's login throttled on this channel (decisions 0067 r3, 0077 r6)? A
        client with no failures of its own is never locked (on the tunnel: the one window)."""
        self._channel(channel)
        with self._lock:
            b = self._buckets[channel].get(self._bucket_key(channel, client))
            return self._is_locked(b, self._clock())

    def failures(self, channel: str = "tunnel", client: str | None = None) -> int:
        """How many failures of this client are inside the window (for tests and checks)."""
        self._channel(channel)
        with self._lock:
            b = self._buckets[channel].get(self._bucket_key(channel, client))
            now = self._clock()
            return 0 if b is None else sum(1 for t in b.fails if now - t < WINDOW)

    def login(
        self, pw_ok: bool, channel: str = "tunnel", stamp: str = "", client: str | None = None
    ) -> str | None:
        """A new session token, or None (wrong password, or this client locked: even the right
        one).

        Failures are counted and throttled per channel (0077 r6, amending 0067 r3) and, on the
        front and the claim, per client (amended 2026-12-05): one LAN device locks only itself.
        """
        self._channel(channel)
        with self._lock:
            now = self._clock()
            key = self._bucket_key(channel, client)
            table = self._buckets[channel]
            if self._is_locked(table.get(key), now):
                return None  # does not extend the lock
            if not pw_ok:
                key, b = self._bucket_for_failure(channel, key, now)
                b.fails = [t for t in b.fails if now - t < WINDOW][-(FAILS - 1) :] + [now]
                table.move_to_end(key)
                what = "claim failed" if channel == "claim" else "login failed"
                where = " on the front" if channel == "front" else ""
                n = len(b.fails)
                sys.stderr.write(f"board: {what}{where} ({n} in window)\n")
                if n >= FAILS and key != _OVERFLOW_KEY:
                    b.until = now + LOCKOUT
                return None
            table.pop(key, None)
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
        """A fresh pre-login token, `<nonce>.<expiry>.<mac>` (0067 r5 as amended 2026-12-05).
        Stateless: minting stores nothing, so no number of mints can evict an earlier token."""
        nonce = secrets.token_urlsafe(32)
        exp = int((self._clock() + LOGIN_TOKEN_TTL).timestamp())
        return f"{nonce}.{exp}.{self._token_mac(nonce, exp)}"

    def _token_mac(self, nonce: str, exp: int) -> str:
        mac = hmac.new(self._key, f"login\0{nonce}\0{exp}".encode("ascii"), hashlib.sha256)
        return base64.urlsafe_b64encode(mac.digest()).decode("ascii").rstrip("=")

    def token_state(self, token: str | None) -> str:
        """`ok` (this process minted it, unexpired, unspent), `expired` (minted here, expired),
        or `bad` (anything else, a spent token included). Spends nothing. The caller has already
        required the token to equal the `ahf_login` cookie."""
        if not isinstance(token, str) or len(token) > 200 or not token.isascii():
            return "bad"
        parts = token.split(".")
        if len(parts) != 3 or not parts[1].isdigit() or len(parts[1]) > 12:
            return "bad"
        nonce, exp_text, mac = parts
        if exp_text != str(int(exp_text)):  # canonical only: no leading zero
            return "bad"
        exp = int(exp_text)
        if not hmac.compare_digest(
            mac.encode("ascii"), self._token_mac(nonce, exp).encode("ascii")
        ):
            return "bad"
        with self._lock:
            now = int(self._clock().timestamp())
            if now >= exp:
                return "expired"
            return "bad" if self._digest(f"nonce\0{nonce}") in self._spent else "ok"

    def spend_login_token(self, token: str | None) -> bool:
        """Spend an `ok` token: True once, then False (one use, 0067 r5)."""
        if self.token_state(token) != "ok":
            return False
        nonce, exp_text, _ = token.split(".")  # type: ignore[union-attr]
        with self._lock:
            now = int(self._clock().timestamp())
            if now >= int(exp_text):
                return False
            while self._spent and next(iter(self._spent.values())) <= now:
                self._spent.popitem(last=False)  # expired anyway: token_state refuses it
            spent = self._digest(f"nonce\0{nonce}")
            if spent in self._spent:
                return False
            self._spent[spent] = int(exp_text)
            while len(self._spent) > MAX_SPENT_TOKENS:
                self._spent.popitem(last=False)
            return True

    def check_login_token(self, token: str | None) -> bool:
        """True once per token this process minted, until it expires (consumed by the check)."""
        return self.spend_login_token(token)
