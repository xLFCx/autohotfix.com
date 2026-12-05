# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The nightly OS update of the appliance itself (decision 0078 r8, rulings R11, R13, R16).

`apk update`, `apk upgrade --simulate` (what would change), `apk upgrade`, then, when anything
changed, `nginx -t` and a restart of nginx (under the readdress lock), a restart of the board and
an HTTPS check of the front pinned to the certificate's fingerprint. The outcome goes to
`STATUS_DIR/patch.json` (root-owned, 0644; outcome waiting/did_not_run/passed/failed). A failure
stays on the file until a later run passes; `reboot_needed` stays until the VM has booted again.
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import secrets
import socket
import ssl
import stat
import sys
import time
from contextlib import suppress
from pathlib import Path

from autohotfix._time import utc_now_iso
from autohotfix.appliance import readdress
from autohotfix.board import tls

__all__ = ["main", "run"]

ENGINE_WAIT_S = 1800.0
RUN_LOCK_WAIT_S = 300.0
VERIFY_S = 60.0
VERIFY_PAUSE_S = 2.0
APK_TIMEOUT_S = 1800.0
NAME = "patch.json"
_CHANGE = re.compile(r"^\(\d+/\d+\)\s+(Upgrading|Installing)\s+(\S+)")
_NOT_KERNEL = ("linux-pam", "linux-headers")


def _names(v) -> list[str]:
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def _boot_id() -> str:
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        return ""


def _read(path: Path) -> dict:
    """STATUS_DIR is board-owned: never read through a symlink planted there (M1's class)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return {}
    try:
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                return {}
            d = json.loads(f.read(1 << 20))
    except (OSError, ValueError):
        return {}
    return d if isinstance(d, dict) else {}


def _write(L, doc: dict) -> None:
    """Atomic (temp + fsync + rename), 0644 (the board and console read it as other users).

    STATUS_DIR is board-owned (final review M1): the temp name is random and created
    O_CREAT|O_EXCL|O_NOFOLLOW, and the mode is set through the descriptor, so nothing a board
    process planted there can redirect root's write or chmod."""
    d = Path(L.STATUS_DIR)
    final, tmp = d / NAME, d / f".{NAME}.{secrets.token_hex(8)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
    try:
        with os.fdopen(fd, "w") as f:
            os.fchmod(f.fileno(), 0o644)
            f.write(json.dumps(doc, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, final)
    except BaseException:
        with suppress(OSError):
            tmp.unlink()
        raise


class _Out:
    """Writes patch.json for one run. Carries over from the previous file: `reboot_needed` (until
    the boot id changes) and `pending` (an apk upgrade whose restart chain has not verified)."""

    def __init__(self, L) -> None:
        self.L = L
        self.prev = _read(Path(L.STATUS_DIR) / NAME)
        self.boot = _boot_id()
        self.carried = bool(self.prev.get("reboot_needed")) and (
            self.prev.get("boot_id") == self.boot
        )
        self.pending = bool(self.prev.get("pending"))
        self.changed: list[str] = []  # this run's, kept for the catch-all
        self.kernel = False

    def must_check(self) -> bool:
        """R18: pending packages or a previous run that did not pass force the restart chain."""
        return self.pending or (bool(self.prev) and self.prev.get("outcome") != "passed")

    def _put(self, doc: dict) -> bool:
        if not Path(self.L.STATUS_DIR).is_dir():
            print(f"autohotfix patch: {self.L.STATUS_DIR} is missing; nothing recorded",
                  file=sys.stderr)  # fmt: skip
            return False
        _write(self.L, doc)
        return True

    def finish(
        self, outcome: str, reason: str, changed: list[str], kernel: bool, rc: int,
        pending: bool | None = None,
    ) -> int:  # fmt: skip
        now = utc_now_iso()
        pend = self.pending if pending is None else pending
        reboot = kernel or self.carried
        if outcome == "did_not_run" and self.prev.get("outcome") == "failed":
            doc = dict(self.prev)  # the failure stays, with the newer attempt beside it
            doc["last_attempt"] = {"outcome": outcome, "reason": reason, "at": now}
            doc["changed"] = list(dict.fromkeys([*_names(self.prev.get("changed")), *changed]))
            doc["reboot_needed"] = reboot
            doc["pending"] = pend
            doc["boot_id"] = self.boot
        else:
            doc = {
                "outcome": outcome,
                "reason": reason,
                "at": now,
                "changed": changed,
                "reboot_needed": reboot,
                "pending": pend,
                "boot_id": self.boot,
            }
        return rc if self._put(doc) else 2


def _timed(res, limit: float) -> str:
    return f"timed out after {limit:.0f} s: " if getattr(res, "timed_out", False) else ""


def _last_line(res) -> str:
    text = (res.stderr or res.stdout or b"").decode(errors="replace")
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    return (lines[-1] if lines else f"exit {res.rc}")[:300]


def _first_line(res) -> str:
    """nginx -t's first ERROR line (it prints "syntax is ok" first even when the test fails)."""
    out = res.stderr or res.stdout or b""
    if not out.strip():
        return f"exit {res.rc}"
    return readdress.nginx_error_line(out)[:300]


def _changes(sim: bytes) -> list[str]:
    out: list[str] = []
    for line in sim.decode(errors="replace").splitlines():
        m = _CHANGE.match(line.strip())
        if m and m.group(2) not in out:
            out.append(m.group(2))
    return out


def _is_kernel(name: str) -> bool:
    return name.startswith("linux-") and not name.startswith(_NOT_KERNEL)


def _engine_lock(path: Path, clock, wait_s: float):
    """An fd holding LOCK_EX, or None (busy). FileNotFoundError when the file is missing: it is
    firstboot's to create (R11), so it is never created here."""
    fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
    end = clock.monotonic() + wait_s
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            left = end - clock.monotonic()
            if left <= 0:
                os.close(fd)
                return None
            clock.sleep(min(5.0, left))


def https_fetch(host: str, port: int = 443) -> tuple[int, str]:
    """GET /static/board.css on the loopback front: (status, SHA-256 fingerprint of the peer)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # self-signed: the caller pins the fingerprint instead
    with (
        socket.create_connection(("127.0.0.1", port), timeout=10) as raw,
        ctx.wrap_socket(raw, server_hostname=host) as s,
    ):
        der = s.getpeercert(binary_form=True) or b""
        req = f"GET /static/board.css HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        s.sendall(req.encode("ascii"))
        head = b""
        while b"\r\n" not in head and len(head) < 4096:
            chunk = s.recv(1024)
            if not chunk:
                break
            head += chunk
    parts = head.split(b"\r\n", 1)[0].split()
    status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    return status, tls.fingerprint(der)


def _verify(L, clock, fetch) -> str | None:
    """None when the front answers 200 with our certificate within VERIFY_S, else the reason."""
    try:
        info = tls.read_cert(L.SECRETS)
    except tls.CertProblem as e:
        return f"verify: certificate unreadable: {e.reason}"
    host = info.dns[0] if info.dns else (info.ips[0] if info.ips else "localhost")
    end = clock.monotonic() + VERIFY_S
    why = "no answer"
    while True:
        try:
            status, fp = fetch(host)
            if status == 200 and fp == info.fingerprint:
                return None
            why = f"status {status}" if status != 200 else "certificate does not match"
        except (OSError, ssl.SSLError, ValueError) as e:
            why = f"{type(e).__name__}: {e}"[:200]
        if clock.monotonic() >= end:
            return f"verify: {why}"
        clock.sleep(VERIFY_PAUSE_S)


def run(L, lr, clock, fetch=https_fetch) -> int:
    out = _Out(L)
    try:
        fd = _engine_lock(Path(L.ENGINE_LOCK), clock, ENGINE_WAIT_S)
    except FileNotFoundError:
        return out.finish("did_not_run", "not set up yet", [], False, 2)
    except OSError as e:
        return out.finish("did_not_run", f"engine lock: {e.strerror or e}", [], False, 2)
    if fd is None:
        return out.finish("did_not_run", "engine pass running", [], False, 2)
    try:
        return _patch(L, lr, clock, fetch, out)
    except Exception as e:  # noqa: BLE001 - never leave a stale "passed" behind
        return out.finish(
            "failed", f"internal error: {type(e).__name__}", out.changed, out.kernel, 1
        )
    finally:
        os.close(fd)


def _patch(L, lr, clock, fetch, out: _Out) -> int:
    changed: list[str] = []
    kernel = False

    def fail(reason):
        return out.finish("failed", reason, changed, kernel, 1)

    def step(argv, limit):
        res = lr.run(argv, timeout=limit)
        return res, _timed(res, limit)

    res, t = step(["apk", "update"], 300.0)
    if res.rc != 0:
        return fail(f"apk update: {t}{_last_line(res)}")
    sim, t = step(["apk", "upgrade", "--simulate"], 300.0)
    if sim.rc != 0:
        return fail(f"apk upgrade --simulate: {t}{_last_line(sim)}")
    changed = _changes(sim.stdout or b"")
    upgraded = bool(changed)
    kernel = any(_is_kernel(n) for n in changed)
    out.changed, out.kernel = changed, kernel
    if changed:
        res, t = step(["apk", "upgrade"], APK_TIMEOUT_S)
        if res.rc != 0:
            return fail(f"apk upgrade: {t}{_last_line(res)}")
        # packages are on disk now; until the restart chain verifies, say so (a crash keeps it)
        out.pending = True
        out.finish("failed", "restart and verify not finished", changed, kernel, 1, True)
    elif not out.must_check():  # nothing to restart, but "passed" still needs a verify (R18)
        why = _verify(L, clock, fetch)
        if why is not None:
            return fail(why)
        return out.finish("passed", "nothing to upgrade", [], False, 0, False)
    elif out.prev.get("pending"):
        changed = _names(out.prev.get("changed"))
    try:
        with readdress._locked(Path(L.RUN_LOCK), RUN_LOCK_WAIT_S):
            t, tt = step(["nginx", "-t"], 60.0)
            if t.rc != 0:
                return fail(f"nginx -t: {tt}{_first_line(t)}")
            r, tt = step(["rc-service", "nginx", "restart"], 120.0)
            if r.rc != 0:
                s2, _ = step(["rc-service", "nginx", "start"], 120.0)
                if s2.rc != 0:
                    return fail(f"nginx restart: {tt}{_last_line(r)}; nginx is stopped")
    except readdress.ReaddressProblem:
        return out.finish("did_not_run", "address change running", changed, kernel, 2)
    b, tt = step(["rc-service", "autohotfix-board", "restart"], 300.0)
    if b.rc != 0:
        return fail(f"board restart: {tt}{_last_line(b)}")
    why = _verify(L, clock, fetch)
    if why is not None:
        return fail(why)
    reason = f"upgraded {len(changed)} package(s)" if upgraded else (
        "nothing to upgrade; services restarted and verified"
    )  # fmt: skip
    return out.finish("passed", reason, changed, kernel, 0, False)


def main(L, lr) -> int:
    return run(L, lr, time)
