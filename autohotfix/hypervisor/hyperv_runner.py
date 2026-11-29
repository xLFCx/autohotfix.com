# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Run one constant PowerShell script on a Hyper-V host over OpenSSH (decisions 0043, 0050, 0051).

EXPERIMENTAL: there is no Hyper-V lab. The command is
`ssh ... -l <ssh_user> -- <addr> powershell.exe -NoProfile -NonInteractive -EncodedCommand <b64>`,
where <b64> is the base64 of the UTF-16LE text of SCRIPTS[script_id] and nothing else. Inputs go
as one JSON document on stdin. Host keys are checked strictly against the run's known_hosts file,
never accepted on first use.
"""

import base64
import json
import math
import os
import re
import subprocess
from collections.abc import Callable
from pathlib import Path

from autohotfix.config.model import HypervisorConn
from autohotfix.hypervisor.base import HvFailed
from autohotfix.hypervisor.hyperv_scripts import SCRIPTS

MAX_OUTPUT = 1024 * 1024
_BAD_PATH = re.compile(r'[\s%"\0]')
_BAD_WORD = re.compile(r"[\s\x00-\x1f\x7f]")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")
_HOST_KEY = "Host key verification failed"


def encoded(script_id: str) -> str:
    return base64.b64encode(SCRIPTS[script_id].encode("utf-16-le")).decode("ascii")


def _word(v: object, what: str) -> str:
    if not isinstance(v, str) or not v or v.startswith("-") or _BAD_WORD.search(v):
        raise HvFailed(f"refusing Hyper-V {what} {v!r}")
    return v


def clean(msg: object, limit: int = 300) -> str:
    """A remote message made safe to show: one line, no control characters, bounded."""
    return _CTRL.sub(" ", str(msg))[:limit]


class PsRunner:
    def __init__(
        self,
        conn: HypervisorConn,
        key_path: Path,
        known_hosts: Path,
        connect_timeout: int = 10,
        run: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    ) -> None:
        if conn.kind != "hyperv":
            raise HvFailed(f"connection {conn.id} is not a hyperv connection")
        self.addr = _word(conn.addr, "address")
        if "@" in self.addr:
            raise HvFailed(f"refusing Hyper-V address {self.addr!r}")
        self.user = _word(conn.ssh_user, "ssh user")
        for p in (key_path, known_hosts):
            if str(p).startswith(("~", "-")) or _BAD_PATH.search(str(p)):
                raise HvFailed(f"unsafe character in path: {str(p)!r}")
        if isinstance(connect_timeout, bool) or not isinstance(connect_timeout, int):
            raise HvFailed(f"connect_timeout must be an int: {connect_timeout!r}")
        if connect_timeout <= 0:
            raise HvFailed(f"connect_timeout must be > 0: {connect_timeout!r}")
        self.key_path = Path(key_path)
        self.known_hosts = Path(known_hosts)
        self.connect_timeout = connect_timeout
        self._run = run

    def argv(self, script_id: str) -> list[str]:
        return [
            "ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={self.known_hosts}", "-o", "GlobalKnownHostsFile=/dev/null",
            "-i", str(self.key_path), "-o", "IdentitiesOnly=yes",
            "-o", f"ConnectTimeout={self.connect_timeout}",
            "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ProxyCommand=none",
            "-o", "ProxyJump=none", "-o", "PermitLocalCommand=no",
            "-o", "ClearAllForwardings=yes", "-o", "RequestTTY=no",
            "-l", self.user, "--", self.addr,
            "powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand",
            encoded(script_id),
        ]  # fmt: skip

    def call(self, script_id: str, inputs: dict, timeout_s: float) -> dict:
        """The script's JSON reply with ok=true, else HvFailed. A timeout may have partly run."""
        if script_id not in SCRIPTS:
            raise HvFailed(f"unknown Hyper-V script {script_id!r}")
        if not isinstance(inputs, dict):
            raise HvFailed("Hyper-V script inputs must be a mapping")
        if (
            isinstance(timeout_s, bool)
            or not isinstance(timeout_s, (int, float))
            or not math.isfinite(timeout_s)
            or timeout_s <= 0
        ):
            raise HvFailed(f"timeout must be a finite number > 0: {timeout_s!r}")
        try:
            stdin = json.dumps(inputs).encode("utf-8")
        except (TypeError, ValueError):
            raise HvFailed("Hyper-V script inputs are not JSON-serialisable") from None
        try:
            r = self._run(
                self.argv(script_id),
                input=stdin,
                capture_output=True,
                timeout=timeout_s + self.connect_timeout + 5,
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise HvFailed(
                f"Hyper-V {script_id} on {self.addr} timed out after {timeout_s:g}s "
                "(it may have partly run)"
            ) from None
        except OSError as e:
            raise HvFailed(f"cannot run ssh for Hyper-V host {self.addr}: {e.strerror}") from None
        return self._parse(script_id, r)

    def _parse(self, script_id: str, r: subprocess.CompletedProcess) -> dict:
        out = r.stdout if isinstance(r.stdout, bytes) else b""
        err = r.stderr.decode("utf-8", "replace") if isinstance(r.stderr, bytes) else ""
        if r.returncode == 255:
            if _HOST_KEY in err:
                raise HvFailed(
                    f"Hyper-V host key verification failed for {self.addr}: its key is not in "
                    f"{self.known_hosts} or does not match (strict host-key checking)"
                )
            raise HvFailed(f"cannot reach Hyper-V host {self.addr}")
        if len(out) > MAX_OUTPUT or len(r.stderr or b"") > MAX_OUTPUT:
            raise HvFailed(f"Hyper-V {script_id} wrote more than {MAX_OUTPUT} bytes")
        # Windows PowerShell may start redirected stdout with a UTF-8 BOM (U+FEFF).
        text = out.decode("utf-8-sig", "replace")
        lines = [ln.lstrip("\ufeff") for ln in text.splitlines() if ln.strip("\ufeff \t")]
        try:
            reply = json.loads(lines[-1]) if lines else None
        except ValueError:
            reply = None
        if not isinstance(reply, dict) or not isinstance(reply.get("ok"), bool):
            tail = f": {clean(err.strip().splitlines()[-1])}" if err.strip() else ""
            raise HvFailed(f"Hyper-V {script_id} returned no JSON result (rc {r.returncode}){tail}")
        if not reply["ok"]:
            raise HvFailed(f"Hyper-V {script_id} failed: {clean(reply.get('error'))}")
        if r.returncode != 0:
            raise HvFailed(f"Hyper-V {script_id} reported ok but exited rc {r.returncode}")
        return reply
