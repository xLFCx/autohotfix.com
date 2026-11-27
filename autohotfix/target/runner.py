# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The only way the appliance runs commands on a target host.

Commands are argv lists, never shell strings built from config values
(decision 0043). The remote command starts from ``env -i`` so no credentials
leak into it (decision 0013), and the local ssh process also gets a minimal
environment.
"""

from __future__ import annotations

import math
import os
import re
import shlex
import stat
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from autohotfix.config.model import Host
from autohotfix.target._capture import collect

# Same shape as the config loader's ssh_user rule (autohotfix.config._validate._USER_RE).
_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_BAD_PATH_CHARS = re.compile(r'[\s%"\0]')
# coreutils timeout: 124 = timed out, 137 = killed by -k after the grace period.
_REMOTE_TIMEOUT_RCS = (124, 137)
# Client-side ssh lines that only appear when ssh fails BEFORE a session runs the
# command. Host-specific ones are anchored to this runner's own user/addr so a
# nested ssh run by the remote command cannot match. "Connection closed/reset by"
# and "No route to host" are deliberately absent: ssh's packet layer prints them
# at any stage, including when the host drops mid-command.
_SSH_PRESESSION_STATIC = (
    "Connection timed out during banner exchange",
    "kex_exchange_identification:",
    "Host key verification failed.",
)
DEFAULT_MAX_OUTPUT = 32 * 1024 * 1024
REMOTE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


@dataclass(frozen=True)
class Result:
    rc: int
    stdout: bytes
    stderr: bytes
    timed_out: bool = False
    # timed_out=True means the command MAY HAVE PARTLY RUN: never treat it as
    # "did not happen".
    # overflow=True means a stream held more than the runner's max_output bytes and the
    # rest was dropped: a caller that reads output treats it as a check that could not run.
    overflow: bool = False


class TargetUnreachable(Exception):
    """ssh exited 255 (connection or auth failure).

    A remote command that itself exits 255 is indistinguishable from this and
    is reported the same way, and so is a session that drops mid-command before
    the timeout. After any write step has started, callers must treat
    TargetUnreachable as "unknown: may have partly run", never as "nothing ran".
    """

    def __init__(self, host_id: str, stderr: str) -> None:
        super().__init__(f"{host_id}: {stderr}")
        self.host_id = host_id
        self.stderr = stderr


class Runner(Protocol):
    def run(
        self,
        argv: list[str],
        *,
        as_user: str | None = None,
        input: bytes | None = None,
        timeout: float = 120.0,
        home: str | None = None,
    ) -> Result: ...


def _check(argv: object, as_user: str | None, home: str | None) -> list[str]:
    if as_user is not None and not _USER_RE.fullmatch(as_user):
        raise ValueError(f"as_user is not a POSIX username: {as_user!r}")
    if home is not None and not home.startswith("/"):
        raise ValueError(f"home must be an absolute path: {home!r}")
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
        raise ValueError("argv must be a non-empty list of str")
    for s in (*argv, as_user or "", home or ""):
        if "\0" in s:
            raise ValueError("NUL byte in command")
    return argv


class SshCommon:
    """The remote command and the rc-255 classification every ssh runner shares.

    Subclasses (SshRunner; the import's LoginSession) give ``_ident()`` and ``max_output``
    and run the ssh argv their own way.
    """

    max_output: int = DEFAULT_MAX_OUTPUT

    def _ident(self) -> tuple[str, str, str, bool]:
        """(host_id, addr, ssh_user, sudo)."""
        raise NotImplementedError

    def _user_wrap(self, as_user: str | None) -> list[str]:
        host_id, _, ssh_user, sudo = self._ident()
        root = ssh_user == "root"
        if as_user is None:
            return ["sudo", "-n", "--"] if (not root and sudo) else []
        if root:
            return ["runuser", "-u", as_user, "--"]
        if not sudo:
            raise PermissionError(
                f"{host_id}: cannot switch to {as_user!r}: ssh user is not root and sudo is off"
            )
        return ["sudo", "-n", "-H", "-u", as_user, "--"]

    def _pre_session(self, stdout: bytes, err: str) -> bool:
        """True when an rc-255 run provably failed before a session started."""
        if stdout:
            return False
        _, a, u, _ = self._ident()
        markers = (
            f"ssh: connect to host {a} port ",
            f"ssh: Could not resolve hostname {a}:",
            f"{u}@{a}: Permission denied (",
            *_SSH_PRESESSION_STATIC,
        )
        return any(ln.startswith(markers) for ln in err.splitlines())

    def _remote(
        self, argv: list[str], as_user: str | None, timeout: float, home: str | None
    ) -> str:
        """The validated remote string: ``env -i`` + PATH, ``timeout``, the user switch, argv."""
        _check(argv, as_user, home)
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout <= 0
        ):
            raise ValueError(f"timeout must be a finite number > 0: {timeout!r}")
        tmo = ["sh", "-c", 'timeout -k 5 "$@"; exit $?', "sh", str(math.ceil(timeout))]
        home_wrap = ["env", "HOME=" + home] if home is not None else []
        wrapped = [
            "env", "-i", f"PATH={REMOTE_PATH}", "LANG=C.UTF-8",
            *tmo, *self._user_wrap(as_user), *home_wrap, *argv,
        ]  # fmt: skip
        return shlex.join(wrapped)

    def _classify(
        self, rc: int, stdout: bytes, stderr: bytes, overflow: bool, t0: float, timeout: float
    ) -> Result:
        """Map a finished ssh run to a Result, or raise TargetUnreachable (see SshRunner)."""
        if rc in _REMOTE_TIMEOUT_RCS:
            return Result(-1, stdout, stderr or b"timeout", True, overflow)
        err = stderr.decode("utf-8", "replace")
        late = time.monotonic() - t0 >= timeout
        if rc == 255 and late and not self._pre_session(stdout, err):
            return Result(-1, stdout, stderr or b"timeout", True, overflow)
        if rc == 255:
            raise TargetUnreachable(self._ident()[0], err)
        return Result(rc, stdout, stderr, False, overflow)


class SshRunner(SshCommon):
    """Runs argv on a host over OpenSSH.

    The remote string is ``shlex.join`` of ``env -i ... [runuser|sudo ...] argv``.
    ``env -i`` precedes the user switch so the owner's process starts clean too.
    The command runs under coreutils ``timeout`` on the target, so a timeout also
    stops the remote process; ``Result.timed_out`` still means it may have partly run.
    ``home`` is applied AFTER the user switch (runuser and ``sudo -H`` reset HOME).

    The target user's login shell must be POSIX-compatible (sh/bash/dash/zsh):
    OpenSSH hands the remote string to it. A remote command that exits 255 is
    indistinguishable from an ssh failure and raises TargetUnreachable, except
    that a 255 arriving after the requested timeout has elapsed is reported as
    timed_out. A command that itself exits 124 or 137 is also reported as
    timed_out (conservative: "may have partly run"), as is an outside SIGKILL of
    the command (e.g. the OOM killer). A 255 with empty stdout whose stderr starts a
    line with an ssh pre-session failure marker (connect or resolve of this host,
    banner, kex, host key, ``<ssh_user>@<addr>: Permission denied (``) is always
    TargetUnreachable, however slow. After any write step has started, callers
    must treat TargetUnreachable as "unknown: may have partly run", never as
    "nothing ran".

    The command runs as ``sh -c 'timeout -k 5 "$@"; exit $?'`` so a shell outlives
    ``timeout``'s process group: when the -k grace expires and the group is
    SIGKILLed, the shell still reports exit 137 instead of sshd reporting a signal
    (which would surface as ssh 255). The sudo path (non-root ssh user) relies on
    sudo not allocating a pty so that timeout's group signal reaches the command;
    that is not lab-verified (the lab is root-only).
    """

    def __init__(
        self,
        host: Host,
        key_path: Path,
        known_hosts: Path,
        connect_timeout: int = 10,
        max_output: int = DEFAULT_MAX_OUTPUT,
    ) -> None:
        if isinstance(max_output, bool) or not isinstance(max_output, int) or max_output < 0:
            raise ValueError(f"max_output must be an int >= 0: {max_output!r}")
        self.max_output = max_output
        for p in (key_path, known_hosts):
            if str(p).startswith("~") or _BAD_PATH_CHARS.search(str(p)):
                raise ValueError(f"unsafe character in path: {str(p)!r}")
        for p in (key_path, known_hosts):
            if not Path(p).exists():
                raise FileNotFoundError(p)
        st = Path(key_path).stat()
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"key is not a regular file: {key_path}")
        if stat.S_IMODE(st.st_mode) & 0o077:
            raise ValueError(
                f"key must not be accessible by group/other (0600 or 0400), mode is "
                f"{stat.S_IMODE(st.st_mode):o}"
            )
        self.host = host
        self.key_path = Path(key_path)
        self.known_hosts = Path(known_hosts)
        self.connect_timeout = connect_timeout

    def _ident(self) -> tuple[str, str, str, bool]:
        h = self.host
        return h.id, h.addr, h.ssh_user, h.sudo

    def run(
        self,
        argv: list[str],
        *,
        as_user: str | None = None,
        input: bytes | None = None,
        timeout: float = 120.0,
        home: str | None = None,
    ) -> Result:
        remote = self._remote(argv, as_user, timeout, home)
        cmd = [
            "ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={self.known_hosts}", "-o", "GlobalKnownHostsFile=/dev/null",
            "-i", str(self.key_path), "-o", "IdentitiesOnly=yes",
            "-o", f"ConnectTimeout={self.connect_timeout}",
            "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ProxyCommand=none",
            "-o", "ProxyJump=none", "-o", "PermitLocalCommand=no",
            "-o", "ClearAllForwardings=yes", "-o", "RequestTTY=no",
            "-l", self.host.ssh_user, "--", self.host.addr, remote,
        ]  # fmt: skip
        t0 = time.monotonic()
        with subprocess.Popen(
            self._local_argv(cmd),
            stdin=subprocess.DEVNULL if input is None else subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
        ) as proc:
            got = collect(proc, input, self.max_output, timeout + self.connect_timeout + 5 + 10)
        if got.timed_out:
            return Result(-1, got.stdout, b"timeout", True, got.overflow)
        return self._classify(got.rc, got.stdout, got.stderr, got.overflow, t0, timeout)

    def _local_argv(self, cmd: list[str]) -> list[str]:
        """The argv actually executed locally. A test seam: a subclass swaps in a local command."""
        return cmd


@dataclass(frozen=True)
class Call:
    argv: list[str]
    as_user: str | None
    input: bytes | None
    timeout: float
    home: str | None


class FakeRunner:
    """Scripted Runner for tests.

    ``script`` entries are ``(expected_argv, expected_as_user, result_or_exception)``
    with an optional 4th element ``expected_input``. Calls must arrive in order.
    ``timeout`` and ``home`` are recorded in ``calls`` but never matched; ``input``
    is matched only when an entry gives ``expected_input``.
    """

    def __init__(self, script: list[tuple]) -> None:
        self._script = list(script)
        self.calls: list[Call] = []

    def run(
        self,
        argv: list[str],
        *,
        as_user: str | None = None,
        input: bytes | None = None,
        timeout: float = 120.0,
        home: str | None = None,
    ) -> Result:
        _check(argv, as_user, home)
        self.calls.append(Call(list(argv), as_user, input, timeout, home))
        if not self._script:
            raise AssertionError(f"unexpected call: {argv!r} as_user={as_user!r}")
        entry = self._script.pop(0)
        exp_argv, exp_user, outcome = entry[0], entry[1], entry[2]
        if list(argv) != list(exp_argv) or as_user != exp_user:
            raise AssertionError(
                f"expected {exp_argv!r} as_user={exp_user!r}, got {argv!r} as_user={as_user!r}"
            )
        if len(entry) > 3 and input != entry[3]:
            raise AssertionError(f"expected input {entry[3]!r}, got {input!r}")
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    def assert_done(self) -> None:
        if self._script:
            raise AssertionError(f"{len(self._script)} scripted call(s) not made: {self._script!r}")
