# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Board password, throttle and sessions (decisions 0067 r1-r4 r8, 0044)."""

from __future__ import annotations

import base64
import os
from datetime import UTC, datetime, timedelta

import pytest

from autohotfix._secret import SecretProblem
from autohotfix.board import auth

PW = "correct-horse-battery-example"
T0 = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)


class Clock:
    def __init__(self) -> None:
        self.t = T0

    def __call__(self) -> datetime:
        return self.t

    def adv(self, **kw) -> None:
        self.t += timedelta(**kw)


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def sessions(clock):
    return auth.Sessions(clock)


def test_hash_roundtrip_and_format():
    """decision 0067 r1: scrypt$16384$8$1$salt$hash, 16-byte salt, 32-byte hash."""
    h = auth.hash_password(PW)
    parts = h.split("$")
    assert parts[:4] == ["scrypt", "16384", "8", "1"] and len(parts) == 6
    assert len(base64.b64decode(parts[4], validate=True)) == 16
    assert len(base64.b64decode(parts[5], validate=True)) == 32
    assert auth.check_password(PW, h)
    assert auth.hash_password(PW) != h  # a fresh salt each time
    assert auth.hash_password(PW, salt=b"s" * 16) == auth.hash_password(PW, salt=b"s" * 16)


def test_wrong_password_false():
    """decision 0067 r2."""
    assert not auth.check_password("wrong-password-example", auth.hash_password(PW))


@pytest.mark.parametrize(
    "stored",
    [
        "",
        "garbage",
        "scrypt$16384$8$1$AAAA",
        "scrypt$16384$8$1$AAAA$BBBB$CCCC",
        "scrypt$1024$8$1$" + "A" * 24 + "$" + "A" * 44,
        "bcrypt$16384$8$1$" + "A" * 24 + "$" + "A" * 44,
        "scrypt$16384$8$1$!!!!$!!!!",
    ],
)
def test_malformed_stored_false(stored, capsys):
    """decision 0067 r8: a malformed file is False with one safe line."""
    assert auth.check_password(PW, stored) is False
    err = capsys.readouterr().err
    assert err == "board: password file unreadable\n"


def test_short_password_refused(tmp_path):
    """decision 0067 r1: at least 12 characters."""
    with pytest.raises(ValueError) as e:
        auth.write_password(tmp_path, "short-pw")
    assert "short-pw" not in str(e.value)
    assert not (tmp_path / auth.PASSWORD_FILE).exists()


def test_password_file_0600(tmp_path):
    """decision 0067 r1 and decision 0044: 0600, round-trips, no temp left behind."""
    tmp_path.chmod(0o700)
    auth.write_password(tmp_path, PW)
    p = tmp_path / auth.PASSWORD_FILE
    assert oct(p.stat().st_mode & 0o777) == "0o600"
    stored = auth.read_password(tmp_path)
    assert stored is not None and auth.check_password(PW, stored)
    assert PW not in p.read_text()
    assert os.listdir(tmp_path) == [auth.PASSWORD_FILE]
    auth.write_password(tmp_path, PW + "-2")  # replace
    assert auth.check_password(PW + "-2", auth.read_password(tmp_path))


def test_read_password_absent_none_bad_raises(tmp_path):
    """decision 0044: absent is None; a present, rejected file raises (never reads as 'no password')."""
    assert auth.read_password(tmp_path) is None
    p = tmp_path / auth.PASSWORD_FILE
    p.write_text(auth.hash_password(PW) + "\n")
    p.chmod(0o644)
    with pytest.raises(SecretProblem):
        auth.read_password(tmp_path)


def test_idle_expiry_30min(sessions, clock):
    """decision 0067 r4."""
    tok = sessions.login(True)
    clock.adv(minutes=29)
    assert sessions.get(tok) is not None  # refreshes idle
    clock.adv(minutes=29)
    assert sessions.get(tok) is not None
    clock.adv(minutes=31)
    assert sessions.get(tok) is None
    clock.adv(minutes=1)
    assert sessions.get(tok) is None  # and it is gone


def test_session_absolute_expiry_even_when_active(sessions, clock):
    """decision 0067 r4: a request every 10 minutes is cut off at 12 hours."""
    tok = sessions.login(True)
    for _ in range(12 * 6 - 1):
        clock.adv(minutes=10)
        assert sessions.get(tok) is not None
    clock.adv(minutes=10)  # 12 h exactly after login
    assert sessions.get(tok) is None


def test_logout_kills_token(sessions):
    """decision 0067 r4."""
    tok = sessions.login(True)
    assert sessions.get(tok)
    sessions.logout(tok)
    assert sessions.get(tok) is None
    sessions.logout(tok)  # idempotent
    sessions.logout("never-issued")


def test_session_tokens_are_distinct_and_unknown_is_none(sessions):
    a, b = sessions.login(True), sessions.login(True)
    assert a != b and len(a) >= 43
    assert sessions.get("nope") is None and sessions.get("") is None
    assert sessions.get(None) is None
    assert sessions.get(a).csrf != sessions.get(b).csrf


def test_throttle_sixth_attempt_refused_even_if_right(sessions, capsys):
    """decision 0067 r3 and r8: 5 failures lock for 60 s; the right password is refused."""
    for i in range(5):
        assert not sessions.locked()
        assert sessions.login(False) is None
    assert sessions.locked()
    assert sessions.login(True) is None
    assert capsys.readouterr().err.splitlines() == [
        f"board: login failed ({n} in window)" for n in range(1, 6)
    ]


def test_locked_attempts_do_not_extend_lock(sessions, clock):
    """decision 0067 r3."""
    for _ in range(5):
        sessions.login(False)
    clock.adv(seconds=59)
    assert sessions.login(False) is None
    clock.adv(seconds=2)  # 61 s after the lock began
    assert not sessions.locked()
    assert sessions.login(True) is not None


def test_throttle_lifts_after_60s(sessions, clock):
    """decision 0067 r3."""
    for _ in range(5):
        sessions.login(False)
    clock.adv(seconds=59)
    assert sessions.locked()
    clock.adv(seconds=1)
    assert not sessions.locked()
    assert sessions.login(True) is not None


def test_success_clears_count(sessions):
    """decision 0067 r3."""
    for _ in range(4):
        sessions.login(False)
    assert sessions.login(True) is not None
    for _ in range(4):
        assert sessions.login(False) is None
    assert not sessions.locked()


def test_failures_outside_window_forgotten(sessions, clock):
    """decision 0067 r3: a rolling 15 minutes."""
    for _ in range(4):
        sessions.login(False)
    clock.adv(minutes=15, seconds=1)
    sessions.login(False)
    assert not sessions.locked()


def test_session_repr_hides_tokens(sessions):
    """decision 0044 and decision 0067 r8."""
    tok = sessions.login(True)
    s = sessions.get(tok)
    assert tok not in repr(s) and s.csrf not in repr(s)
    assert tok not in str(s)


def test_login_token_one_use_and_never_evicted(sessions):
    """decision 0067 r5 (pre-login token, amended 2026-12-05): one use, and stateless, so later
    mints never evict an earlier token (launch review r1 MINOR)."""
    t = sessions.login_token()
    assert sessions.check_login_token(t)
    assert not sessions.check_login_token(t)
    assert not sessions.check_login_token("forged") and not sessions.check_login_token(None)
    first = sessions.login_token()
    for _ in range(1001):
        sessions.login_token()
    assert sessions.check_login_token(first)


def test_no_password_in_any_output(tmp_path, sessions, capsys):
    """decision 0067 r8 and decision 0044: a sentinel through every failure path."""
    seen = []
    for stored in ("", "x$y", auth.hash_password("another-password-here")):
        auth.check_password(PW, stored)
    for _ in range(6):
        sessions.login(False)
    with pytest.raises(ValueError) as e:
        auth.write_password(tmp_path, PW[:5])
    seen += [str(e.value), repr(e.value)]
    out = capsys.readouterr()
    seen += [out.out, out.err]
    s = sessions.get(sessions.login(True) or "")
    seen.append(repr(s))
    assert not any(PW in x or PW[:5] in x for x in seen if x)


def test_valid_hash():
    """decision 0067 r1: valid_hash checks the stored format without hashing."""
    assert auth.valid_hash(auth.hash_password(PW))
    assert not auth.valid_hash("scrypt$garbage")


def test_message_shown_once(sessions):
    """decisions 0067 r2 and 0069 r4: a message left with say() is read once by take()."""
    tok = sessions.login(True)
    sessions.say(tok, "done")
    assert sessions.take(tok) == "done"
    assert sessions.take(tok) is None


def test_message_not_shared_between_sessions(sessions):
    """decisions 0067 r2 and 0069 r4: one session's message never reaches another session."""
    a, b = sessions.login(True), sessions.login(True)
    sessions.say(a, "refused")
    assert sessions.take(b) is None
    assert sessions.take(a) == "refused"


def test_take_leaves_idle_time_alone(sessions, clock):
    """decisions 0067 r4 and 0069 r4: reading the one-shot message does not refresh the
    session's idle time, so a take at minute 29 leaves it to expire at minute 30 of silence."""
    tok = sessions.login(True)
    sessions.say(tok, "hello")
    clock.adv(minutes=29)
    assert sessions.take(tok) == "hello"
    clock.adv(minutes=2)  # 31 minutes since the login (`last`): take() did not move it
    assert sessions.get(tok) is None


def test_say_never_creates_a_session_and_unknown_or_expired_is_none(sessions, clock):
    """decisions 0067 r2 and 0069 r4: say() on an unknown token creates nothing; take() on an
    unknown, None or expired token is None."""
    sessions.say("nope", "x")
    assert sessions.get("nope") is None and sessions.take("nope") is None
    assert sessions.take(None) is None
    sessions.say(None, "x")
    tok = sessions.login(True)
    sessions.say(tok, "late")
    clock.adv(minutes=31)
    assert sessions.take(tok) is None


def test_password_file_0600_under_umask_0277(tmp_path, monkeypatch):
    """decision 0067 r1, 0044: the file is exactly 0600 whatever the umask; the directory is fsynced."""
    sdir = tmp_path / "secrets"
    sdir.mkdir(mode=0o700)
    synced: list[bool] = []
    real = os.fsync

    def rec(fd):
        synced.append(os.path.isdir(f"/proc/self/fd/{fd}"))
        return real(fd)

    monkeypatch.setattr(os, "fsync", rec)
    old = os.umask(0o277)
    try:
        auth.write_password(sdir, PW)
    finally:
        os.umask(old)
    assert (sdir / auth.PASSWORD_FILE).stat().st_mode & 0o777 == 0o600
    assert synced[-1] is True and False in synced  # file first, then the directory


def test_fchmod_failure_closes_fd_and_unlinks_temp(tmp_path, monkeypatch):
    """decision 0067 r1, 0044: a failing fchmod leaks no fd and leaves no temp file."""
    sdir = tmp_path / "secrets"
    sdir.mkdir(mode=0o700)
    closed: list[int] = []
    real_close = os.close
    monkeypatch.setattr(os, "close", lambda fd: (closed.append(fd), real_close(fd))[1])

    def boom(fd, mode):
        raise OSError("no")

    monkeypatch.setattr(os, "fchmod", boom)
    with pytest.raises(OSError):
        auth.write_password(sdir, PW)
    assert closed and list(sdir.iterdir()) == []


def test_write_password_returns_false_when_dir_sync_fails(tmp_path, monkeypatch):
    """decision 0021, 0044: the file is live and True/False reports only the directory sync."""
    sdir = tmp_path / "secrets"
    sdir.mkdir(mode=0o700)
    assert auth.write_password(sdir, PW) is True
    real = os.fsync

    def flaky(fd):
        if os.path.isdir(f"/proc/self/fd/{fd}"):
            raise OSError(5, "io")
        return real(fd)

    monkeypatch.setattr(os, "fsync", flaky)
    assert auth.write_password(sdir, PW) is False
    assert auth.check_password(PW, (sdir / auth.PASSWORD_FILE).read_text().strip())


def test_put_back_never_overwrites_newer_message(sessions):
    """decisions 0069 r4 r5 and 0021: a page that failed puts its message back with
    say_if_empty(); a newer message (an action that finished meanwhile) is never overwritten,
    and with no message waiting the put-back is kept. Unknown or None tokens create nothing."""
    tok = sessions.login(True)
    sessions.say(tok, "done: newer")
    sessions.say_if_empty(tok, "refused: older")
    assert sessions.take(tok) == "done: newer"
    sessions.say_if_empty(tok, "refused: older")
    assert sessions.take(tok) == "refused: older"
    sessions.say_if_empty("nope", "x")
    sessions.say_if_empty(None, "x")
    assert sessions.get("nope") is None


def test_front_lockout_spares_tunnel(sessions, capsys):
    """decision 0077 r6 (0067 r3): 5 bad front logins lock the front; the tunnel still logs in."""
    for _ in range(5):
        assert sessions.login(False, "front") is None
    assert sessions.locked("front")
    assert not sessions.locked("tunnel")
    assert sessions.login(True, "front") is None
    assert sessions.login(True, "tunnel") is not None
    assert sessions.locked("front")
    assert capsys.readouterr().err.splitlines() == [
        f"board: login failed on the front ({n} in window)" for n in range(1, 6)
    ]


def test_tunnel_lockout_spares_front(sessions):
    """decision 0077 r6."""
    for _ in range(5):
        sessions.login(False, "tunnel")
    assert sessions.locked("tunnel")
    assert not sessions.locked("front")
    assert sessions.login(True, "front") is not None
    assert sessions.login(True, "tunnel") is None


def test_success_clears_own_channel_only(sessions):
    """decision 0077 r6: a success clears only its own window."""
    for _ in range(4):
        sessions.login(False, "front")
        sessions.login(False, "tunnel")
    assert sessions.login(True, "tunnel") is not None
    sessions.login(False, "front")  # the front's 5th, not the 1st
    assert sessions.locked("front")
    for _ in range(4):
        assert sessions.login(False, "tunnel") is None
    assert not sessions.locked("tunnel")


@pytest.mark.parametrize("bad", ["", "Front", "lan", None])
def test_bad_channel_value_error(sessions, bad):
    with pytest.raises(ValueError):
        sessions.login(True, bad)
    with pytest.raises(ValueError):
        sessions.locked(bad)
