# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""What every ssh runner shares: Result, TargetUnreachable, argv checks, the remote command
and the rc-255 classification (decisions 0013, 0043).

``autohotfix.target.runner`` re-exports these names; import them from there.
"""

from __future__ import annotations

import math
import re
import shlex
import time
from dataclasses import dataclass

# Same shape as the config loader's ssh_user rule (autohotfix.config._validate._USER_RE).
_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
# Characters ssh would expand or split in a path given as an option value.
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
