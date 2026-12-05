# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Install, verify and undo the appliance's line in a target's authorized_keys (decision
0053 r5, r6, r7a). Other people's files: no other line is ever edited or removed.

``add`` and ``remove`` each run ONE constant ``sh -c`` text (decision 0043); the user is a
positional argument after ``--`` (checked against ``_USER_RE``) and the line arrives only on
stdin, checked against a fixed shape first. The home directory comes from ``getent passwd``,
never ``~user`` expansion. ``.ssh`` or ``authorized_keys`` that is a symlink, is not a
directory / regular file, or is not owned by the user refuses before any change (exit 3, a
fixed code on stderr, mapped here to a fixed text; host text is never shown).

Both scripts run under ``LC_ALL=C`` with ``grep -a``: a text-mode grep treats a file with a
NUL or invalid UTF-8 as binary and silently drops lines. The remove proves before its ``mv``
that only our lines went (see ``_scripts.REMOVE_SCRIPT``): its size check holds only if
grep's output is an in-order subsequence of its input lines (grep -v's contract), so the
result must also ``cmp`` equal to a positional ``sed`` delete of the line numbers ``grep -n``
reported, and the file must not have changed (size, mtime, inode) since the first read.
Otherwise it refuses with the file untouched. A failed append is cut back to the old size
(a file the install created is removed); if that fails, the refusal says a partial line may
remain. The backup is copied into a private ``mktemp`` file and renamed with ``mv -n``: a
file or symlink at the backup name is never written through, replaced or deleted.

The remove REPLACES the file's inode (a temp file in the same directory, then ``mv``): the
mode and group are kept (GNU ``chmod``/``chgrp --reference``, fine for the Debian/Ubuntu
scope), but ACLs, extended attributes and hard links are not.

The scripts run AS the login user, never through sudo: the file is the login user's own
(``~<ssh_user>/.ssh/authorized_keys``), so the user's own rights are enough, new files are
the user's without a chown, and a symlink planted in that directory can never steer a root
write elsewhere. The script checks ``id -un`` equals the user and refuses otherwise.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path

from autohotfix.importer import ImportRefused, LoginKey
from autohotfix.importer._scripts import ADD_SCRIPT, INSPECT_SCRIPT, REMOVE_SCRIPT
from autohotfix.importer.known_hosts import remember as remember_host_key  # noqa: F401
from autohotfix.importer.session import LoginSession
from autohotfix.localrun import LocalRunner
from autohotfix.target._ssh_common import _USER_RE
from autohotfix.target.runner import Result, Runner, TargetUnreachable

# from="<addr>",restrict ssh-ed25519 <51-byte blob> autohotfix-h_<8 hex> (decision 0053 r5, r9)
_LINE_RE = re.compile(
    r'\Afrom="(?P<addr>[0-9A-Fa-f:.]{2,45})",restrict ssh-ed25519 [A-Za-z0-9+/]{68} '
    r"autohotfix-h_[0-9a-f]{8}\Z"
)
_AK = "~{u}/.ssh/authorized_keys"
_REFUSALS = {
    "bad-line": "the key line was not received intact",
    "not-the-user": "the script did not run as {u}",
    "no-user": "user {u} has no passwd entry",
    "bad-home": "user {u}'s home is not an existing absolute directory",
    "dir-symlink": "~{u}/.ssh is a symlink",
    "dir-not-dir": "~{u}/.ssh is not a directory",
    "dir-owner": "~{u}/.ssh is not owned by {u}",
    "file-symlink": _AK + " is a symlink",
    "file-not-regular": _AK + " is not a regular file",
    "file-owner": _AK + " is not owned by {u}",
    "backup-appeared": _AK + ".bak.<date>-autohotfix appeared during the backup; it was kept",
    "changed": _AK + " changed while the remove ran; it was not changed by the remove",
    "unproven": "the remove could not prove that every other line is kept; "
    + _AK
    + " was not changed",
}
PARTIAL_LINE = (
    "the undo FAILED; a partial autohotfix line may remain in authorized_keys; remove it by hand"
)
_FAIL_RE = re.compile(r"\Aautohotfix-failed: ([a-z-]{1,20})\Z")
_COMMENT_RE = re.compile(r"\Aautohotfix-h_[0-9a-f]{8}\Z")
_KEY_RE = re.compile(r"\A[A-Za-z0-9+/]{68}\Z")


def authorized_line(from_addr: str, pub_line: str) -> str:
    """``from="<addr>",restrict <pub>``, checked against the one shape ``add`` accepts."""
    return _check_line(f'from="{from_addr}",restrict {pub_line}')


def _check_line(line: str) -> str:
    m = _LINE_RE.fullmatch(line) if isinstance(line, str) else None
    if m is None:
        raise ValueError("not an autohotfix authorized_keys line")
    try:
        ipaddress.ip_address(m.group("addr"))
    except ValueError:
        raise ValueError("the from= value is not an IP address") from None
    return line


def _check(user: str, line: str) -> None:
    if not isinstance(user, str) or not _USER_RE.fullmatch(user):
        raise ValueError(f"not a POSIX username: {user!r}")
    _check_line(line)


def _lines(b: bytes) -> list[str]:
    return b.decode("utf-8", "replace").splitlines()


def _refusal(r: Result, user: str) -> str:
    if r.rc != 3 or r.timed_out:
        return ""
    codes = [ln[len("autohotfix-refused: ") :] for ln in _lines(r.stderr)]
    known = [c for c in codes if c in _REFUSALS]
    return _REFUSALS[known[0]].format(u=user) if known else ""


def _fail_codes(r: Result) -> list[str]:
    return [m.group(1) for ln in _lines(r.stderr) if (m := _FAIL_RE.fullmatch(ln))]


def _how(r: Result) -> str:
    if r.timed_out:
        return "timed out"
    codes = _fail_codes(r)
    return f"rc {r.rc}" + (f", {codes[0]}" if codes else "")


def _run(runner: Runner, script: str, user: str, line: str, step: str) -> Result:
    try:
        return runner.run(
            ["sh", "-c", script, "--", user], input=(line + "\n").encode(), timeout=60.0
        )
    except TargetUnreachable:
        raise ImportRefused(
            step, "the connection failed while the script ran", after_write=True
        ) from None


def _ok(r: Result, *markers: str) -> bool:
    out = _lines(r.stdout)
    return r.rc == 0 and not r.timed_out and not r.overflow and bool(out) and out[-1] in markers


def add(runner: Runner, user: str, line: str) -> None:
    """Append ``line`` to the user's authorized_keys unless the exact line is there."""
    _check(user, line)
    r = _run(runner, ADD_SCRIPT, user, line, "install")
    if _ok(r, "autohotfix-install: added", "autohotfix-install: present"):
        return
    if why := _refusal(r, user):
        raise ImportRefused("install", f"{why}; nothing was changed")
    if "append-undo" in _fail_codes(r):
        raise ImportRefused("install", PARTIAL_LINE, after_write=True)
    raise ImportRefused(
        "install",
        f"the install did not complete ({_how(r)}); authorized_keys may have changed",
        after_write=True,
    )


def remove(runner: Runner, user: str, line: str) -> str:
    """Remove exactly ``line`` (every exact copy of it) and nothing else. Returns
    ``"removed"`` or ``"absent"`` (the line was not there: nothing changed).

    The byte-count proof assumes grep's output is an in-order subsequence of its input
    lines; the positional ``sed``/``cmp`` cross-check removes that assumption."""
    _check(user, line)
    r = _run(runner, REMOVE_SCRIPT, user, line, "undo")
    for word in ("removed", "absent"):
        if _ok(r, f"autohotfix-remove: {word}"):
            return word
    if why := _refusal(r, user):
        raise ImportRefused("undo", why)
    raise ImportRefused("undo", f"the remove did not complete ({_how(r)})")


class _NewKeySession(LoginSession):
    """The import's ssh options over ONLY the new key: no password, no agent, no prompt."""

    def __init__(self, lr: LocalRunner, addr: str, user: str, key: Path, kh: Path) -> None:
        super().__init__(lr, addr, user, LoginKey(Path(key)), kh)
        self._auth = [
            "-o", "BatchMode=yes", "-o", "PreferredAuthentications=publickey",
            "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
            "-o", "IdentitiesOnly=yes", "-i", str(key),
        ]  # fmt: skip


def verify(
    lr: LocalRunner, addr: str, user: str, key: Path, known_hosts_tmp: Path, uid: int
) -> None:
    """A fresh ssh with the new key only runs ``id -u``, which must be ``uid`` (0053 r6)."""
    try:
        s = _NewKeySession(lr, addr, user, key, known_hosts_tmp)
    except ImportRefused:  # refused before any ssh call
        raise ImportRefused(
            "verify", "the new key file is not a readable regular file; nothing was sent"
        ) from None
    try:
        r = s.run(["id", "-u"], timeout=30.0)
    except ImportRefused as e:
        why = {
            "login": "the target did not accept the new key",
            "host_key": "the host key no longer matches the pinned key",
        }.get(e.step, e.why)
        raise ImportRefused("verify", why) from None
    except TargetUnreachable:
        raise ImportRefused("verify", "the connection with the new key failed") from None
    text = r.stdout.decode("ascii", "replace").strip()
    if r.rc != 0 or r.timed_out or r.overflow or not (text.isascii() and text.isdigit()):
        raise ImportRefused("verify", f"id -u over the new key did not answer ({_how(r)})")
    if int(text) != uid:
        raise ImportRefused("verify", f"the new key logged in as uid {int(text)}, not {uid}")


def inspect(runner: Runner, user: str, comment: str, key: str) -> list[str]:
    """The user's authorized_keys lines that hold ``comment`` (``autohotfix-<id>``) or the key
    blob ``key`` (base64) as a field, read by a constant read-only script (re-key, launch review
    B3; p27 G5: matching on the key too, so a line with our key and a word after the comment, or
    another comment, is seen). Raises ImportRefused (step ``rekey``); nothing is ever changed."""
    if not isinstance(user, str) or not _USER_RE.fullmatch(user):
        raise ValueError(f"not a POSIX username: {user!r}")
    if not isinstance(comment, str) or not _COMMENT_RE.fullmatch(comment):
        raise ValueError("not an autohotfix key comment")
    if not isinstance(key, str) or not _KEY_RE.fullmatch(key):
        raise ValueError("not an ed25519 key blob")
    try:
        r = runner.run(
            ["sh", "-c", INSPECT_SCRIPT, "--", user],
            input=f"{comment} {key}\n".encode(),
            timeout=60.0,
        )
    except TargetUnreachable:
        raise ImportRefused("rekey", "the connection failed while reading authorized_keys",
                            True) from None  # fmt: skip
    if _ok(r, "autohotfix-inspect: done", "autohotfix-inspect: none"):
        # split on \n ONLY, as sshd does: str.splitlines() would drop a CRLF line's \r (and split
        # on \x0b \x0c \x1c-\x1e \x85), so the line read would not be the line in the file and
        # the exact-line remove would miss it (fix round 1, I2). Any other control character
        # stays in the line, which then fails `_check_line` and is refused.
        text = r.stdout.decode("utf-8", "replace")
        lines = text.split("\n")[:-1]  # the output ends with the marker line and its \n
        return [ln for ln in lines[:-1] if comment in ln.split() or key in ln.split()]
    if why := _refusal(r, user):
        raise ImportRefused("rekey", f"{why}; nothing was changed")
    raise ImportRefused("rekey", f"authorized_keys could not be read ({_how(r)})", True)


def line_key(line: str) -> str | None:
    """The ``ssh-ed25519 <base64> autohotfix-<id>`` part of an appliance line, else None."""
    try:
        _check_line(line)
    except ValueError:
        return None
    return line.split(",restrict ", 1)[1]
