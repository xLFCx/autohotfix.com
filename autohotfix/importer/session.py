# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The import's one login session over a pinned host key (decision 0053 r1, r2).

``pin_host_key`` checks the person's fingerprint against the discovery record AND a fresh
strict re-scan, and writes a temporary known_hosts holding only that key, before any
credential exists in a call. ``LoginSession`` is a target ``Runner``: the remote command is
SshRunner's (``SshCommon``); the local ssh runs through the injected LocalRunner.

A Password reaches ssh only through an ``AskpassChannel``, by default the session FIFO
(``channel.FifoChannel``; decision 0053 r1 as amended, decision 0044: never argv, an env value
other than the FIFO's path, a file's contents or an exception).
"""

from __future__ import annotations

import ipaddress
import os
import re
import stat
import time
from pathlib import Path
from typing import Protocol, Self

from autohotfix.discover.scan import DidNotRun, host_key_lines
from autohotfix.importer import Credential, ImportRefused, LoginKey, Password
from autohotfix.importer.channel import FifoChannel, check_password
from autohotfix.localrun import CLEAN_ENV, LocalRunner
from autohotfix.state import discovered
from autohotfix.state.store import Store
from autohotfix.target._ssh_common import _BAD_PATH_CHARS, _USER_RE
from autohotfix.target.runner import DEFAULT_MAX_OUTPUT, Result, SshCommon, TargetUnreachable

_FP_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")
# A fixed remote string with no config value in it (decision 0043). It is not wrapped in
# `env -i`, because that would clear the variable it reads.
SSH_CONNECTION_CMD = "printf '%s\\n' \"$SSH_CONNECTION\""


class AskpassChannel(Protocol):
    """Hands a password to ssh's askpass helper for ONE call at a time."""

    def prepare(self, secret: bytearray) -> tuple[dict[str, str], tuple[int, ...]]:
        """Env entries (a handle, never the secret) and fds for the next ssh call."""
        ...

    def finish(self) -> None:
        """After the call, always: drop whatever prepare() opened."""
        ...

    def close(self) -> None:
        """End of the session: remove the helper and anything it left."""
        ...


def _addr(addr: str) -> str:
    if not isinstance(addr, str) or not addr.isascii():
        raise ValueError(f"not an IPv4 address: {addr!r}")
    return str(ipaddress.IPv4Address(addr))


def pin_host_key(lr: LocalRunner, store: Store, addr: str, wanted: str, tmp: Path) -> None:
    """Write ``tmp`` (0600) holding only ``wanted``, or raise ImportRefused("host_key")."""
    addr = _addr(addr)
    if not isinstance(wanted, str) or not _FP_RE.fullmatch(wanted):
        raise ImportRefused("host_key", "the host key must look like SHA256:<43 base64 chars>")
    row = discovered.get(store, addr)
    if row is None:
        raise ImportRefused("host_key", f"{addr} was not discovered: run discover first")
    if wanted not in {k.sha256 for k in row.host_keys}:
        raise ImportRefused("host_key", f"{wanted} is not a key discovery recorded for {addr}")
    try:
        served = host_key_lines(lr, addr)
    except DidNotRun as e:
        raise ImportRefused("host_key", f"the host key re-scan did not run: {e}", True) from None
    lines = [ln for k, ln in served if k.sha256 == wanted]
    if not lines:
        raise ImportRefused(
            "host_key", f"{addr} no longer serves {wanted}: the host key changed since discovery"
        )
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except OSError:
        raise ImportRefused(
            "host_key", "cannot create the temporary known_hosts (the path already exists)", True
        ) from None
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, (lines[0] + "\n").encode("ascii"))
    finally:
        os.close(fd)


class LoginSession(SshCommon):
    """A target Runner over the person's one-time credential. Never wraps in sudo."""

    def __init__(
        self,
        lr: LocalRunner,
        addr: str,
        user: str,
        cred: Credential,
        known_hosts_tmp: Path,
        *,
        channel: AskpassChannel | None = None,
        connect_timeout: int = 10,
        max_output: int = DEFAULT_MAX_OUTPUT,
    ) -> None:
        self.addr = _addr(addr)
        if not isinstance(user, str) or not _USER_RE.fullmatch(user):
            raise ValueError(f"not a POSIX username: {user!r}")
        for p in (known_hosts_tmp, *([cred.path] if isinstance(cred, LoginKey) else [])):
            if str(p).startswith(("~", "-")) or _BAD_PATH_CHARS.search(str(p)):
                raise ValueError(f"unsafe character in path: {str(p)!r}")
        if isinstance(cred, LoginKey):
            try:
                ok = stat.S_ISREG(Path(cred.path).stat().st_mode)
            except OSError:
                ok = False
            if not ok:
                raise ImportRefused("login", "the login key is not a readable regular file")
            auth = ["-o", "BatchMode=yes", "-o", "PreferredAuthentications=publickey",
                    "-o", "IdentitiesOnly=yes", "-i", str(cred.path)]  # fmt: skip
        elif isinstance(cred, Password):
            check_password(cred.value)  # refused before any directory or call
            # No BatchMode: it would disable the askpass helper.
            auth = ["-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no"]
        else:
            raise TypeError("cred must be a Password or a LoginKey")
        self.lr, self.user, self.cred = lr, user, cred
        self.known_hosts = Path(known_hosts_tmp)
        self.connect_timeout = connect_timeout
        self.max_output = max_output
        self._auth = auth
        # Last, so a refusal above never leaves a directory behind.
        if channel is None and isinstance(cred, Password):
            channel = FifoChannel()
        self.channel = channel

    def _ident(self) -> tuple[str, str, str, bool]:
        return self.addr, self.addr, self.user, False

    def run(
        self,
        argv: list[str],
        *,
        as_user: str | None = None,
        input: bytes | None = None,
        timeout: float = 120.0,
        home: str | None = None,
    ) -> Result:
        return self._exec(self._remote(argv, as_user, timeout, home), input, timeout)

    def ssh_connection(self) -> Result:
        """The remote ``$SSH_CONNECTION``, read by a fixed command outside ``env -i``."""
        return self._exec(SSH_CONNECTION_CMD, None, 30.0)

    def close(self) -> None:
        if self.channel is not None:
            self.channel.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _exec(self, remote: str, input: bytes | None, timeout: float) -> Result:
        cmd = [
            "ssh", "-F", "/dev/null", *self._auth,
            "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={self.known_hosts}",
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "NumberOfPasswordPrompts=1",
            "-o", "IdentityAgent=none", "-o", f"ConnectTimeout={self.connect_timeout}",
            "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ProxyCommand=none",
            "-o", "ProxyJump=none", "-o", "PermitLocalCommand=no",
            "-o", "ClearAllForwardings=yes", "-o", "RequestTTY=no",
            "-l", self.user, "--", self.addr, remote,
        ]  # fmt: skip
        env, fds = {}, ()
        t0 = time.monotonic()
        try:
            if isinstance(self.cred, Password) and self.channel is not None:
                env, fds = self.channel.prepare(self.cred.value)
            env = {**env, "PATH": CLEAN_ENV["PATH"]}
            r = self.lr.run(
                cmd,
                stdin=input or b"",
                timeout=timeout + self.connect_timeout + 15,
                env=env,
                pass_fds=tuple(fds),
            )
        finally:
            if isinstance(self.cred, Password) and self.channel is not None:
                self.channel.finish()
        if r.rc == 127:
            raise ImportRefused("login", "ssh is not installed", True)
        cap = self.max_output
        over = r.overflow or len(r.stdout) > cap or len(r.stderr) > cap
        stdout, stderr = r.stdout[:cap], r.stderr[:cap]
        if r.timed_out:
            return Result(-1, stdout, b"timeout", True, over)
        try:
            return self._classify(r.rc, stdout, stderr, over, t0, timeout)
        except TargetUnreachable as e:
            lines = e.stderr.splitlines() if not stdout else []
            if any(ln.startswith(f"{self.user}@{self.addr}: Permission denied (") for ln in lines):
                raise ImportRefused(
                    "login",
                    f"{self.user}@{self.addr}: the login was refused (wrong password, or the key "
                    "is not accepted or needs a passphrase)",
                ) from None
            if "Host key verification failed." in lines:
                raise ImportRefused(
                    "host_key", f"{self.addr}: the host key does not match the pinned key"
                ) from None
            raise
