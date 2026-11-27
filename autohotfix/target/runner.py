# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The only way the appliance runs commands on a target host.

Commands are argv lists, never shell strings built from config values
(decision 0043). The remote command starts from ``env -i`` so no credentials
leak into it (decision 0013), and the local ssh process also gets a minimal
environment.
"""

from __future__ import annotations

import os
import re
import stat
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from autohotfix.config.model import Host
from autohotfix.target._capture import collect
from autohotfix.target._ssh_common import (  # noqa: F401 - re-exported
    DEFAULT_MAX_OUTPUT,
    REMOTE_PATH,
    Result,
    SshCommon,
    TargetUnreachable,
    _check,
)

_BAD_PATH_CHARS = re.compile(r'[\s%"\0]')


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
