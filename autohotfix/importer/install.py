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
_COMMON = r"""set -u
umask 077
refuse() { printf 'autohotfix-refused: %s\n' "$1" >&2; exit 3; }
fail() { printf 'autohotfix-failed: %s\n' "$1" >&2; exit 4; }
u=$1
line=$(cat) || fail stdin
case $line in ''|*'
'*) refuse bad-line ;; esac
[ "$(id -un)" = "$u" ] || refuse not-the-user
me=$(id -u) || fail id
pw=$(getent passwd -- "$u") || refuse no-user
h=$(printf '%s\n' "$pw" | cut -d: -f6)
case $h in /*) ;; *) refuse bad-home ;; esac
[ -d "$h" ] || refuse bad-home
d=$h/.ssh
f=$d/authorized_keys
[ ! -L "$d" ] || refuse dir-symlink
if [ -e "$d" ]; then
  [ -d "$d" ] || refuse dir-not-dir
  [ "$(stat -c %u -- "$d")" = "$me" ] || refuse dir-owner
fi
[ ! -L "$f" ] || refuse file-symlink
if [ -e "$f" ]; then
  [ -f "$f" ] || refuse file-not-regular
  [ "$(stat -c %u -- "$f")" = "$me" ] || refuse file-owner
fi
"""
ADD_SCRIPT = (
    _COMMON
    + r"""if [ -e "$f" ]; then
  grep -qxF -e "$line" -- "$f"; rc=$?
  [ "$rc" -ne 0 ] || { echo 'autohotfix-install: present'; exit 0; }
  [ "$rc" -eq 1 ] || fail grep
  b=$f.bak.$(date +%Y%m%d)-autohotfix
  if [ ! -e "$b" ] && [ ! -L "$b" ]; then cp -p -- "$f" "$b" || fail backup; fi
  if [ -s "$f" ]; then
    last=$(tail -c 1 -- "$f" | od -An -tx1 | tr -d ' \n')
    [ "$last" = 0a ] || printf '\n' >> "$f" || fail append
  fi
  printf '%s\n' "$line" >> "$f" || fail append
else
  [ -e "$d" ] || mkdir -m 700 -- "$d" || fail mkdir
  (set -C; printf '%s\n' "$line" > "$f") || fail create
  chmod 600 -- "$f" || fail chmod
fi
grep -qxF -e "$line" -- "$f" || fail not-added
echo 'autohotfix-install: added'
"""
)
REMOVE_SCRIPT = (
    _COMMON
    + r"""[ -e "$f" ] || { echo 'autohotfix-remove: absent'; exit 0; }
grep -qxF -e "$line" -- "$f"; rc=$?
[ "$rc" -ne 1 ] || { echo 'autohotfix-remove: absent'; exit 0; }
[ "$rc" -eq 0 ] || fail grep
t=$(mktemp -- "$d/.authorized_keys.autohotfix.XXXXXX") || fail mktemp
grep -vxF -e "$line" -- "$f" > "$t"; rc=$?
[ "$rc" -le 1 ] || { rm -f -- "$t"; fail grep; }
chmod --reference="$f" -- "$t" || { rm -f -- "$t"; fail mode; }
chgrp --reference="$f" -- "$t" || { rm -f -- "$t"; fail group; }
mv -f -- "$t" "$f" || { rm -f -- "$t"; fail mv; }
grep -qxF -e "$line" -- "$f"; rc=$?
[ "$rc" -eq 1 ] || fail still-present
echo 'autohotfix-remove: removed'
"""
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
}
_FAIL_RE = re.compile(r"\Aautohotfix-failed: ([a-z-]{1,20})\Z")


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


def _how(r: Result) -> str:
    if r.timed_out:
        return "timed out"
    codes = [m.group(1) for ln in _lines(r.stderr) if (m := _FAIL_RE.fullmatch(ln))]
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
    raise ImportRefused(
        "install",
        f"the install did not complete ({_how(r)}); authorized_keys may have changed",
        after_write=True,
    )


def remove(runner: Runner, user: str, line: str) -> None:
    """Remove exactly ``line`` (every exact copy of it) and nothing else; absent is fine."""
    _check(user, line)
    r = _run(runner, REMOVE_SCRIPT, user, line, "undo")
    if _ok(r, "autohotfix-remove: removed", "autohotfix-remove: absent"):
        return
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
        r = _NewKeySession(lr, addr, user, key, known_hosts_tmp).run(["id", "-u"], timeout=30.0)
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
