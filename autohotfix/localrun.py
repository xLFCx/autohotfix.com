# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Runs LOCAL tools (ip, ssh-keyscan, ssh-keygen) as argv lists, never through a shell.

The seam exists so tests never start a real process and can assert what a call
received (env, stdin, pass_fds), e.g. that a secret never appears there
(decisions 0043, 0044).

`SubprocessRunner` keeps at most MAX_OUTPUT bytes of each stream (p27 G5 E): more sets
`Result.overflow` (decision 0021: a caller that reads output treats it as a check that could not
run), and the rest is drained and dropped so the child never blocks on a full pipe.
"""

from __future__ import annotations

import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from autohotfix.target._capture import collect
from autohotfix.target.runner import Result

MAX_OUTPUT = 1024 * 1024  # per stream
CLEAN_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}


class LocalRunner(Protocol):
    def run(
        self,
        argv: list[str],
        stdin: bytes = b"",
        timeout: float = 30.0,
        env: dict | None = None,
        pass_fds: tuple[int, ...] = (),
    ) -> Result: ...


class SubprocessRunner:
    def run(
        self,
        argv: list[str],
        stdin: bytes = b"",
        timeout: float = 30.0,
        env: dict | None = None,
        pass_fds: tuple[int, ...] = (),
    ) -> Result:
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
            raise ValueError("argv must be a non-empty list of str")
        try:
            with subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=dict(CLEAN_ENV) if env is None else env,
                pass_fds=pass_fds,
            ) as proc:
                got = collect(proc, stdin, MAX_OUTPUT, timeout)
        except FileNotFoundError:
            return Result(127, b"", f"{argv[0]}: command not found".encode())
        except PermissionError:
            return Result(126, b"", f"{argv[0]}: permission denied".encode())
        if got.timed_out or got.rc is None:  # killed (SIGKILL) after `timeout`
            return Result(124, got.stdout, got.stderr, timed_out=True, overflow=got.overflow)
        return Result(got.rc, got.stdout, got.stderr, overflow=got.overflow)


@dataclass(frozen=True)
class LocalCall:
    argv: list[str]
    stdin: bytes
    timeout: float
    env: dict | None
    pass_fds: tuple[int, ...]


class FakeLocalRunner:
    """Scripted LocalRunner. Entries: (expected_argv, Result) or callable(LocalCall) -> Result."""

    def __init__(self, script: list) -> None:
        self._script = list(script)
        self.calls: list[LocalCall] = []

    def run(
        self,
        argv: list[str],
        stdin: bytes = b"",
        timeout: float = 30.0,
        env: dict | None = None,
        pass_fds: tuple[int, ...] = (),
    ) -> Result:
        call = LocalCall(list(argv), stdin, timeout, None if env is None else dict(env), pass_fds)
        self.calls.append(call)
        if not self._script:
            raise AssertionError(f"unexpected call: {argv!r}")
        entry = self._script.pop(0)
        if callable(entry):
            return _as_result(entry, call)
        exp_argv, outcome = entry
        if list(argv) != list(exp_argv):
            raise AssertionError(f"expected {exp_argv!r}, got {argv!r}")
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    def assert_done(self) -> None:
        if self._script:
            raise AssertionError(f"{len(self._script)} scripted call(s) not made: {self._script!r}")


def _as_result(fn: Callable[[LocalCall], Result], call: LocalCall) -> Result:
    return fn(call)
