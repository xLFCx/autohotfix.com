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
import shlex
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from autohotfix.config.model import Host

REMOTE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


@dataclass(frozen=True)
class Result:
    rc: int
    stdout: bytes
    stderr: bytes
    timed_out: bool = False


class TargetUnreachable(Exception):
    """ssh exited 255 (connection or auth failure).

    A remote command that itself exits 255 is indistinguishable from this and
    is reported the same way.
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
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
        raise ValueError("argv must be a non-empty list of str")
    for s in (*argv, as_user or "", home or ""):
        if "\0" in s:
            raise ValueError("NUL byte in command")
    return argv


class SshRunner:
    """Runs argv on a host over OpenSSH.

    The remote string is ``shlex.join`` of ``env -i ... [runuser|sudo ...] argv``.
    ``env -i`` precedes the user switch so the owner's process starts clean too.
    """

    def __init__(
        self, host: Host, key_path: Path, known_hosts: Path, connect_timeout: int = 10
    ) -> None:
        for p in (key_path, known_hosts):
            if not Path(p).exists():
                raise FileNotFoundError(p)
        self.host = host
        self.key_path = Path(key_path)
        self.known_hosts = Path(known_hosts)
        self.connect_timeout = connect_timeout

    def _user_wrap(self, as_user: str | None) -> list[str]:
        h = self.host
        root = h.ssh_user == "root"
        if as_user is None:
            return ["sudo", "-n", "--"] if (not root and h.sudo) else []
        if root:
            return ["runuser", "-u", as_user, "--"]
        if not h.sudo:
            raise PermissionError(
                f"{h.id}: cannot switch to {as_user!r}: ssh user is not root and sudo is off"
            )
        return ["sudo", "-n", "-H", "-u", as_user, "--"]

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
        envs = [f"PATH={REMOTE_PATH}", "LANG=C.UTF-8"]
        if home is not None:
            envs.append("HOME=" + home)
        wrapped = ["env", "-i", *envs, *self._user_wrap(as_user), *argv]
        remote = shlex.join(wrapped)
        cmd = [
            "ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={self.known_hosts}", "-i", str(self.key_path),
            "-o", f"ConnectTimeout={self.connect_timeout}",
            "-l", self.host.ssh_user, "--", self.host.addr, remote,
        ]  # fmt: skip
        try:
            cp = subprocess.run(
                cmd,
                check=False,
                capture_output=True,
                timeout=timeout,
                input=input,
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
            )
        except subprocess.TimeoutExpired as e:
            out = e.stdout if isinstance(e.stdout, bytes) else b""
            return Result(-1, out, b"timeout", True)
        if cp.returncode == 255:
            raise TargetUnreachable(self.host.id, cp.stderr.decode("utf-8", "replace"))
        return Result(cp.returncode, cp.stdout, cp.stderr, False)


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
