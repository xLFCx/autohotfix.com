# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Installing and removing the appliance's line in a target's authorized_keys (decision
0053 r5, r6; decision 0043: the script text is constant, the line arrives only on stdin).

The fixed scripts really run here, under the local ``sh``, against a temporary home: a
``getent`` shim on PATH points the current user at it. No host and no network.
"""

from __future__ import annotations

import base64
import os
import pwd
import re
import stat
import struct
import subprocess
from pathlib import Path

import pytest

from autohotfix.importer import ImportRefused, install
from autohotfix.target._ssh_common import _USER_RE
from autohotfix.target.runner import Call, Result, TargetUnreachable

USER = pwd.getpwuid(os.getuid()).pw_name
pytestmark = pytest.mark.skipif(not _USER_RE.fullmatch(USER), reason="odd local user name")


def _blob(tail: bytes) -> bytes:
    kind = b"ssh-ed25519"
    return struct.pack(">I", len(kind)) + kind + struct.pack(">I", len(tail)) + tail


def pub(tail: bytes = b"N" * 32, host_id: str = "h_1a2b3c4d") -> str:
    return f"ssh-ed25519 {base64.b64encode(_blob(tail)).decode()} autohotfix-{host_id}"


LINE = f'from="198.51.100.7",restrict {pub()}'
LINE_B = f'from="198.51.100.7",restrict {pub(b"M" * 32, "h_99887766")}'
OTHER = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ other@web1.example"


class ShRunner:
    """A target Runner that runs argv under the local sh, with a getent shim for USER."""

    def __init__(self, tmp: Path, shims: dict[str, str] | None = None) -> None:
        self.home = tmp / "home"
        self.home.mkdir(exist_ok=True)
        self.bin = tmp / "bin"
        self.bin.mkdir(exist_ok=True)
        entry = f"{USER}:x:{os.getuid()}:{os.getgid()}::{self.home}:/bin/sh"
        all_shims = {
            "getent": f'[ "$1 $2 $3" = "passwd -- {USER}" ] && echo "{entry}" && exit 0\nexit 2',
            **(shims or {}),
        }
        for name, body in all_shims.items():
            p = self.bin / name
            p.write_text(f"#!/bin/sh\n{body}\n")
            p.chmod(0o755)
        self.calls: list[Call] = []

    @property
    def ak(self) -> Path:
        return self.home / ".ssh" / "authorized_keys"

    def run(self, argv, *, as_user=None, input=None, timeout=120.0, home=None) -> Result:
        self.calls.append(Call(list(argv), as_user, input, timeout, home))
        env = {"PATH": f"{self.bin}:/usr/bin:/bin", "LANG": "C.UTF-8"}
        p = subprocess.run(
            argv, input=input or b"", capture_output=True, env=env, timeout=30, check=False
        )
        return Result(p.returncode, p.stdout, p.stderr)


def _ssh(r: ShRunner, mode: int = 0o700) -> Path:
    d = r.home / ".ssh"
    d.mkdir(mode=mode)
    d.chmod(mode)
    return d


def _backups(r: ShRunner) -> list[Path]:
    return sorted((r.home / ".ssh").glob("authorized_keys.bak.*"))


def _assert_constant_call(call: Call, script: str) -> None:
    """decision 0043: one constant script; the user a positional after `--`; line on stdin."""
    assert call.argv == ["sh", "-c", script, "--", USER]
    assert call.as_user is None
    assert call.input == (LINE + "\n").encode() or call.input == (LINE_B + "\n").encode()
    assert not any("ssh-ed25519" in a or "198.51.100.7" in a for a in call.argv)


def test_scripts_are_constants_with_no_line_in_them():
    for s in (install.ADD_SCRIPT, install.REMOVE_SCRIPT):
        assert isinstance(s, str) and "ssh-ed25519" not in s and "$1" in s
        assert "~" not in s  # the home comes from getent, never ~user expansion
        assert 'getent passwd -- "$u"' in s


def test_install_appends_after_unterminated_last_line(tmp_path):
    """decision 0053 r5: the other lines are kept byte for byte; a newline is added first."""
    r = ShRunner(tmp_path)
    _ssh(r)
    old = f"{OTHER}\nssh-ed25519 AAAAC3Nz last@web1.example"
    r.ak.write_bytes(old.encode())
    r.ak.chmod(0o600)
    install.add(r, USER, LINE)
    assert r.ak.read_bytes() == (old + "\n" + LINE + "\n").encode()
    _assert_constant_call(r.calls[0], install.ADD_SCRIPT)


def test_install_after_terminated_last_line_adds_no_blank_line(tmp_path):
    r = ShRunner(tmp_path)
    _ssh(r)
    r.ak.write_text(OTHER + "\n")
    install.add(r, USER, LINE)
    assert r.ak.read_text() == f"{OTHER}\n{LINE}\n"


def test_install_is_idempotent(tmp_path):
    """decision 0053 r5: appended only if the exact line is absent."""
    r = ShRunner(tmp_path)
    _ssh(r)
    r.ak.write_text(f"{OTHER}\n{LINE}\n")
    r.ak.chmod(0o600)
    before = r.ak.read_bytes()
    install.add(r, USER, LINE)
    install.add(r, USER, LINE)
    assert r.ak.read_bytes() == before
    assert _backups(r) == []  # no change, so no backup either
    _assert_constant_call(r.calls[1], install.ADD_SCRIPT)


def test_install_twice_from_empty_adds_one_line(tmp_path):
    r = ShRunner(tmp_path)
    install.add(r, USER, LINE)
    install.add(r, USER, LINE)
    assert r.ak.read_text() == LINE + "\n"


@pytest.mark.parametrize("what", ["file", "dir"])
def test_install_refuses_symlinked_authorized_keys(tmp_path, what):
    """A symlinked authorized_keys or .ssh refuses before any change (Review Focus 4)."""
    r = ShRunner(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "authorized_keys").write_text(OTHER + "\n")
    if what == "file":
        _ssh(r)
        r.ak.symlink_to(elsewhere / "authorized_keys")
    else:
        (r.home / ".ssh").symlink_to(elsewhere)
    with pytest.raises(ImportRefused) as e:
        install.add(r, USER, LINE)
    assert e.value.step == "install" and not e.value.after_write and not e.value.did_not_run
    assert "symlink" in e.value.why
    assert (elsewhere / "authorized_keys").read_text() == OTHER + "\n"
    assert list(elsewhere.iterdir()) == [elsewhere / "authorized_keys"]  # no backup there


def test_install_creates_ssh_dir_0700_file_0600(tmp_path):
    """decision 0053 r5: `.ssh` 0700 and the file 0600 when missing; no backup of nothing."""
    r = ShRunner(tmp_path)
    install.add(r, USER, LINE)
    d = r.home / ".ssh"
    assert stat.S_IMODE(d.stat().st_mode) == 0o700
    assert stat.S_IMODE(r.ak.stat().st_mode) == 0o600
    assert r.ak.stat().st_uid == os.getuid()
    assert r.ak.read_text() == LINE + "\n"
    assert _backups(r) == []


def test_install_into_existing_empty_dir_creates_file_0600(tmp_path):
    r = ShRunner(tmp_path)
    _ssh(r)
    install.add(r, USER, LINE)
    assert stat.S_IMODE(r.ak.stat().st_mode) == 0o600 and r.ak.read_text() == LINE + "\n"


def test_install_backup_taken_once(tmp_path):
    """decision 0053 r5: authorized_keys.bak.<YYYYMMDD>-autohotfix before the first change,
    `cp -p` (mode kept); a second change the same day keeps that first backup."""
    r = ShRunner(tmp_path)
    _ssh(r)
    r.ak.write_text(OTHER + "\n")
    r.ak.chmod(0o640)
    install.add(r, USER, LINE)
    (b,) = _backups(r)
    assert re.fullmatch(r"authorized_keys\.bak\.\d{8}-autohotfix", b.name)
    assert b.read_text() == OTHER + "\n" and stat.S_IMODE(b.stat().st_mode) == 0o640
    install.add(r, USER, LINE_B)
    assert _backups(r) == [b] and b.read_text() == OTHER + "\n"
    assert r.ak.read_text() == f"{OTHER}\n{LINE}\n{LINE_B}\n"


@pytest.mark.parametrize("target", ["dir", "file"])
def test_install_refuses_a_file_not_owned_by_the_user(tmp_path, target):
    """The owner is read with stat; a `stat` shim reports another uid for one path."""
    which = "/.ssh" if target == "dir" else "/authorized_keys"
    shim = f'case "$4" in *{which}) echo 4242; exit 0;; esac\nexec /usr/bin/stat "$@"'
    r = ShRunner(tmp_path, {"stat": shim})
    _ssh(r)
    r.ak.write_text(OTHER + "\n")
    with pytest.raises(ImportRefused) as e:
        install.add(r, USER, LINE)
    assert e.value.step == "install" and "not owned by" in e.value.why
    assert r.ak.read_text() == OTHER + "\n" and _backups(r) == []


def test_install_refuses_when_not_running_as_the_user(tmp_path):
    r = ShRunner(
        tmp_path, {"id": 'case "$1" in -un) echo someoneelse;; *) /usr/bin/id "$@";; esac'}
    )
    with pytest.raises(ImportRefused) as e:
        install.add(r, USER, LINE)
    assert e.value.step == "install" and not (r.home / ".ssh").exists()


@pytest.mark.parametrize(
    "bad",
    [
        "",
        LINE + "\n" + OTHER,
        "ssh-ed25519 AAAA autohotfix-h_1a2b3c4d",  # no from= restriction
        LINE.replace("restrict", "no-pty"),
        LINE.replace("198.51.100.7", 'x",command="/bin/sh'),
    ],
)
def test_bad_line_is_refused_before_any_call(tmp_path, bad):
    r = ShRunner(tmp_path)
    with pytest.raises(ValueError):
        install.add(r, USER, bad)
    with pytest.raises(ValueError):
        install.remove(r, USER, bad)
    assert r.calls == []


def test_bad_user_is_refused_before_any_call(tmp_path):
    r = ShRunner(tmp_path)
    with pytest.raises(ValueError):
        install.add(r, "-oProxyCommand=x", LINE)
    assert r.calls == []


@pytest.mark.parametrize(
    "outcome",
    [Result(1, b"", b"sh: 1: boom"), Result(-1, b"", b"timeout", True), Result(0, b"", b"")],
)
def test_install_that_may_have_written_is_after_write(outcome):
    """An install that did not end in its own `added`/`present` may have changed the file."""

    class R:
        def run(self, argv, **kw):
            return outcome

    with pytest.raises(ImportRefused) as e:
        install.add(R(), USER, LINE)
    assert e.value.step == "install" and e.value.after_write


def test_install_connection_lost_is_after_write():
    class R:
        def run(self, argv, **kw):
            raise TargetUnreachable("192.0.2.5", "Connection closed by 192.0.2.5")

    with pytest.raises(ImportRefused) as e:
        install.add(R(), USER, LINE)
    assert e.value.after_write


# ---- remove ----


def test_remove_removes_exactly_the_one_line_and_keeps_mode(tmp_path):
    """decision 0053 r6: the undo removes exactly the installed line, never another."""
    r = ShRunner(tmp_path)
    _ssh(r)
    near = LINE + " "  # not the exact line: kept
    r.ak.write_text(f"{OTHER}\n{near}\n{LINE}\nssh-ed25519 AAAAC3Nz last\n")
    r.ak.chmod(0o640)
    install.remove(r, USER, LINE)
    assert r.ak.read_text() == f"{OTHER}\n{near}\nssh-ed25519 AAAAC3Nz last\n"
    assert stat.S_IMODE(r.ak.stat().st_mode) == 0o640
    assert [p.name for p in (r.home / ".ssh").iterdir()] == ["authorized_keys"]  # no temp left
    _assert_constant_call(r.calls[0], install.REMOVE_SCRIPT)


def test_remove_undoes_an_install_byte_for_byte_after_terminated_file(tmp_path):
    r = ShRunner(tmp_path)
    _ssh(r)
    r.ak.write_text(OTHER + "\n")
    install.add(r, USER, LINE)
    install.remove(r, USER, LINE)
    assert r.ak.read_text() == OTHER + "\n"


@pytest.mark.parametrize("state", ["no-dir", "no-file", "no-line"])
def test_remove_of_an_absent_line_changes_nothing(tmp_path, state):
    r = ShRunner(tmp_path)
    if state != "no-dir":
        _ssh(r)
    if state == "no-line":
        r.ak.write_text(OTHER + "\n")
    install.remove(r, USER, LINE)
    if state == "no-line":
        assert r.ak.read_text() == OTHER + "\n"
    assert not r.ak.exists() or state == "no-line"


def test_remove_refuses_a_symlinked_file(tmp_path):
    r = ShRunner(tmp_path)
    _ssh(r)
    real = tmp_path / "real"
    real.write_text(LINE + "\n")
    r.ak.symlink_to(real)
    with pytest.raises(ImportRefused) as e:
        install.remove(r, USER, LINE)
    assert e.value.step == "undo" and "symlink" in e.value.why
    assert real.read_text() == LINE + "\n"


# ---- fix round 1: bytes a text-mode grep would drop (binary-looking files) ----

LATIN1 = b"ssh-rsa AAAAB3Nza jos\xe9@web1.example"
NUL = b"ssh-ed25519 AAAAC3Nz with\x00nul"
CRLF = b"ssh-rsa AAAAB3Nza crlf@web1.example\r"
OURS = LINE.encode()

ODD_FILES = {
    "latin1": [LATIN1, OURS, b"tail"],
    "nul": [b"head", NUL, OURS, b"after-the-nul"],
    "crlf": [CRLF, OURS, CRLF],
    "ours-twice": [b"a", OURS, b"b", OURS, b"c"],
    "near-misses": [OURS + b"\r", OURS + b" ", b" " + OURS, OURS + b"\x00", OURS, b"z"],
    "empty-lines": [b"", OURS, b"", b""],
}


def _body(lines, terminated=True):
    return b"\n".join(lines) + (b"\n" if terminated else b"")


def _without_ours(lines, terminated=True):
    """The exact expected result: our lines gone, every other byte kept."""
    kept = [ln for ln in lines if ln != OURS]
    if not terminated and lines[-1] == OURS:
        return b"".join(ln + b"\n" for ln in kept)
    return _body(kept, terminated) if kept else b""


@pytest.mark.parametrize("terminated", [True, False])
@pytest.mark.parametrize("name", sorted(ODD_FILES))
def test_remove_keeps_every_other_byte_of_a_binary_looking_file(tmp_path, name, terminated):
    """decision 0053 r6: a Latin-1 comment, a NUL, CRLF lines, an unterminated last line or
    our line twice: the remove drops only our exact line and keeps every other byte."""
    r = ShRunner(tmp_path)
    _ssh(r)
    lines = ODD_FILES[name]
    r.ak.write_bytes(_body(lines, terminated))
    install.remove(r, USER, LINE)
    assert r.ak.read_bytes() == _without_ours(lines, terminated)


def test_remove_of_our_unterminated_last_line(tmp_path):
    r = ShRunner(tmp_path)
    _ssh(r)
    r.ak.write_bytes(LATIN1 + b"\n" + OURS)
    install.remove(r, USER, LINE)
    assert r.ak.read_bytes() == LATIN1 + b"\n"


@pytest.mark.parametrize("name", sorted(ODD_FILES))
def test_add_dedups_and_keeps_bytes_in_a_binary_looking_file(tmp_path, name):
    """The add's exact-line test is byte-exact too: our line already there is found (no
    duplicate), and a new line is appended after the file's own bytes."""
    r = ShRunner(tmp_path)
    _ssh(r)
    body = _body(ODD_FILES[name])
    r.ak.write_bytes(body)
    install.add(r, USER, LINE)
    assert r.ak.read_bytes() == body  # already present
    r.ak.write_bytes(_without_ours(ODD_FILES[name], False))
    before = r.ak.read_bytes()
    install.add(r, USER, LINE)
    sep = b"" if before.endswith(b"\n") or not before else b"\n"
    assert r.ak.read_bytes() == before + sep + OURS + b"\n"


def test_remove_that_cannot_prove_survival_refuses_and_changes_nothing(tmp_path):
    """A `grep` that drops a line (as a text-mode grep does with a binary file) is caught
    before the mv: the file stays byte-identical and the remove refuses."""
    shim = (
        'case " $* " in *" -avxF "*) /usr/bin/grep "$@" | /usr/bin/head -n 1; exit 0;; esac\n'
        'exec /usr/bin/grep "$@"'
    )
    r = ShRunner(tmp_path, {"grep": shim})
    _ssh(r)
    body = _body([b"a", OURS, b"b", b"c"])
    r.ak.write_bytes(body)
    with pytest.raises(ImportRefused) as e:
        install.remove(r, USER, LINE)
    assert e.value.step == "undo" and "not changed" in e.value.why
    assert r.ak.read_bytes() == body
    assert [p.name for p in (r.home / ".ssh").iterdir()] == ["authorized_keys"]


def test_scripts_read_bytes_not_text():
    """Every grep is -a under LC_ALL=C (a text-mode grep drops invalid UTF-8 and NULs)."""
    for s in (install.ADD_SCRIPT, install.REMOVE_SCRIPT):
        assert "export LC_ALL=C" in s.splitlines()[:3]
        flags = re.findall(r"\bgrep (-\S+)", s)
        assert len(flags) >= 2 and all(f.startswith("-a") for f in flags), flags


@pytest.mark.parametrize("existed", [True, False])
def test_failed_append_leaves_no_fragment(tmp_path, existed):
    """An append that writes part of the line and fails is cut back to the old size (a
    file the install created is removed), so no unterminated fragment is left."""
    shim = 'printf \'from="198.51.100.7",restr\' >> "$3"\nexit 1'
    r = ShRunner(tmp_path, {"tee": shim})
    _ssh(r)
    if existed:
        r.ak.write_bytes(LATIN1)  # unterminated: the newline goes too
    with pytest.raises(ImportRefused) as e:
        install.add(r, USER, LINE)
    assert e.value.after_write and "append" in e.value.why
    if existed:
        assert r.ak.read_bytes() == LATIN1
    else:
        assert not r.ak.exists()


def test_backup_is_never_written_through_a_planted_symlink(tmp_path):
    """The backup is taken with noclobber: a symlink at the backup name is not followed."""
    r = ShRunner(tmp_path)
    _ssh(r)
    r.ak.write_text(OTHER + "\n")
    victim = tmp_path / "victim"
    victim.write_text("keep\n")
    day = subprocess.run(["date", "+%Y%m%d"], capture_output=True, check=True).stdout.decode()
    day = day.strip()
    (r.home / ".ssh" / f"authorized_keys.bak.{day}-autohotfix").symlink_to(victim)
    install.add(r, USER, LINE)  # backup exists (as a link): skipped, never followed
    assert victim.read_text() == "keep\n"
    assert "cp -p" not in install.ADD_SCRIPT and "set -C" in install.ADD_SCRIPT


def test_remove_reports_removed_or_absent(tmp_path):
    r = ShRunner(tmp_path)
    _ssh(r)
    r.ak.write_text(f"{OTHER}\n{LINE}\n")
    assert install.remove(r, USER, LINE) == "removed"
    assert install.remove(r, USER, LINE) == "absent"


# ---- fix round 2 ----


def _today() -> str:
    return (
        subprocess.run(["date", "+%Y%m%d"], capture_output=True, check=True).stdout.decode().strip()
    )


@pytest.mark.parametrize("kind", ["file", "symlink"])
def test_existing_backup_path_is_left_untouched(tmp_path, kind):
    r = ShRunner(tmp_path)
    _ssh(r)
    r.ak.write_text(OTHER + "\n")
    b = r.home / ".ssh" / f"authorized_keys.bak.{_today()}-autohotfix"
    target = tmp_path / "target"
    target.write_text("theirs\n")
    if kind == "file":
        b.write_text("theirs\n")
    else:
        b.symlink_to(target)
    install.add(r, USER, LINE)
    assert target.read_text() == "theirs\n"
    assert b.is_symlink() if kind == "symlink" else b.read_text() == "theirs\n"
    assert r.ak.read_text() == f"{OTHER}\n{LINE}\n"


@pytest.mark.parametrize("kind", ["file", "symlink"])
def test_backup_path_that_appears_mid_copy_is_never_overwritten_or_deleted(tmp_path, kind):
    """A backup name placed between the check and the rename: the copy goes to a private
    temp file and is renamed with `mv -n`; theirs is kept, nothing else changed (refused)."""
    b = f'"$(dirname "$2")"/authorized_keys.bak.{_today()}-autohotfix'
    place = f"printf 'theirs\\n' > {b}" if kind == "file" else f"ln -s /dev/null {b}"
    shim = f'case "$1" in -r) {place};; esac\nexec /usr/bin/touch "$@"'
    r = ShRunner(tmp_path, {"touch": shim})
    _ssh(r)
    r.ak.write_text(OTHER + "\n")
    with pytest.raises(ImportRefused) as e:
        install.add(r, USER, LINE)
    assert not e.value.after_write and "backup" in e.value.why
    bp = r.home / ".ssh" / f"authorized_keys.bak.{_today()}-autohotfix"
    if kind == "file":
        assert bp.read_text() == "theirs\n"
    else:
        assert bp.is_symlink() and os.readlink(bp) == "/dev/null"
    assert r.ak.read_text() == OTHER + "\n"
    assert sorted(p.name for p in (r.home / ".ssh").iterdir()) == ["authorized_keys", bp.name]


def test_failed_append_undo_says_a_partial_line_may_remain(tmp_path):
    shims = {
        "tee": 'printf \'from="198.51.100.7",restr\' >> "$3"\nexit 1',
        "truncate": "exit 1",
    }
    r = ShRunner(tmp_path, shims)
    _ssh(r)
    r.ak.write_text(OTHER + "\n")
    with pytest.raises(ImportRefused) as e:
        install.add(r, USER, LINE)
    assert e.value.after_write
    assert e.value.why == (
        "the undo FAILED; a partial autohotfix line may remain in authorized_keys; "
        "remove it by hand"
    )


def test_concurrent_writer_during_remove_is_refused_and_their_line_kept(tmp_path):
    """The file changing between the grep and the mv refuses: no write, theirs kept."""
    shim = (
        'case "$1" in --reference=*) printf "ssh-rsa AAAA theirs@web1.example\\n" >> '
        '"${1#--reference=}";; esac\nexec /usr/bin/chmod "$@"'
    )
    r = ShRunner(tmp_path, {"chmod": shim})
    _ssh(r)
    r.ak.write_text(f"{OTHER}\n{LINE}\n")
    with pytest.raises(ImportRefused) as e:
        install.remove(r, USER, LINE)
    assert e.value.step == "undo" and "changed" in e.value.why
    assert r.ak.read_text() == f"{OTHER}\n{LINE}\nssh-rsa AAAA theirs@web1.example\n"
    assert [p.name for p in (r.home / ".ssh").iterdir()] == ["authorized_keys"]


def test_remove_that_reorders_is_refused(tmp_path):
    """The positional cross-check: a grep that keeps every line but reorders them is caught."""
    shim = (
        'case " $* " in *" -avxF "*) /usr/bin/grep "$@" | /usr/bin/tac; exit 0;; esac\n'
        'exec /usr/bin/grep "$@"'
    )
    r = ShRunner(tmp_path, {"grep": shim})
    _ssh(r)
    body = _body([b"a", OURS, b"b", b"c"])
    r.ak.write_bytes(body)
    with pytest.raises(ImportRefused) as e:
        install.remove(r, USER, LINE)
    assert "not changed" in e.value.why and r.ak.read_bytes() == body
