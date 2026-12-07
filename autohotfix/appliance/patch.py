# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The nightly OS update of the appliance itself (decision 0078 r8, rulings R11, R13, R16).

`apk update`, `apk upgrade --simulate` (what would change), `apk upgrade`, then, when anything
changed, `nginx -t` and a restart of nginx (under the readdress lock), a restart of the board and
an HTTPS check of the front pinned to the certificate's fingerprint. The outcome goes to
`ROOT_STATUS/patch.json` (`root:autohotfix` 0640 in a root-owned directory the board can read but
not write, so the board cannot fake a "passed": decision 0078 r4 amended 2026-12-05, launch review
r9 I1). A failure stays on the file until a later run passes; `reboot_needed` stays until the VM
has booted again.

The engine lock stays in the board's STATUS_DIR (board jobs and this job both lock it); root
opens it only through STATUS_DIR's descriptor (O_DIRECTORY|O_NOFOLLOW, on the data disk), itself
O_NOFOLLOW|O_NONBLOCK, checks S_ISREG, and never creates it. Root never steals it (ruling R6): it
waits up to ENGINE_WAIT_S, then the night is did_not_run `engine pass running`, and
`lock_blocked_nights` counts such nights in a row (any other result sets it to 0); the console
warns from the second.

`main` also writes `running-patch.json` while the job runs and appends each night's commands
and output to `patch.log` (decision 0081 r1), both beside patch.json, root:autohotfix 0640,
through ROOT_STATUS's descriptor; the board only reads them.
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import socket
import ssl
import stat
import sys
import time
from pathlib import Path

from autohotfix._time import utc_now_iso
from autohotfix.appliance import joblog, layout, readdress, rootio
from autohotfix.board import tls

__all__ = ["main", "run"]

LOCK_REASON = "engine pass running"  # did_not_run because a board engine pass held the lock
LOCK_BLOCKED_CAP = 999  # `lock_blocked_nights` never counts past this
ENGINE_WAIT_S = 1800.0
RUN_LOCK_WAIT_S = 300.0
VERIFY_S = 60.0
VERIFY_PAUSE_S = 2.0
APK_TIMEOUT_S = 1800.0
NAME = "patch.json"
LOG = "patch.log"  # decision 0081 r1, beside patch.json and as root's
MARKER = "running-patch.json"
# apk right-aligns the index to the width of the total: "( 1/12)", "(  7/100)" (launch review r5).
# The verbs are apk-tools 3.0.11's change lines (read from libapk.so.3.0.0); `Updating pinning`
# changes no installed file and a "[APK unavailable, skipped]" line did not run, so neither counts.
_VERBS = ("Installing", "Upgrading", "Downgrading", "Replacing", "Reinstalling", "Purging")
_CHANGE = re.compile(r"^\(\s*\d+/\d+\)\s+(" + "|".join(_VERBS) + r")\s+(\S+)")
_NOT_KERNEL = ("linux-pam", "linux-headers")


def _names(v) -> list[str]:
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def _boot_id() -> str:
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        return ""


def _status_dir(L) -> int | None:
    """ROOT_STATUS's descriptor: a real directory owned by root (this process) on the data
    disk's device; None when missing or anything else."""
    try:
        data = rootio.open_dir(Path(L.DATA))
    except (FileNotFoundError, rootio.Unsafe):
        return None
    try:
        dev = os.fstat(data).st_dev
        return rootio.open_dir_or_none(
            Path(L.ROOT_STATUS).name, dir_fd=data, dev=dev, owners=(os.geteuid(),)
        )
    except rootio.Unsafe:
        return None
    finally:
        os.close(data)


def _read(L) -> dict:
    """The previous patch.json (no-follow, non-blocking, bounded); {} when missing or bad."""
    fd = _status_dir(L)
    if fd is None:
        return {}
    try:
        b = rootio.read_file(NAME, dir_fd=fd)
        d = json.loads(b) if b is not None else {}
    except (rootio.Unreadable, ValueError):
        return {}
    finally:
        os.close(fd)
    return d if isinstance(d, dict) else {}


def _write(fd: int, doc: dict) -> None:
    """Atomic (random O_EXCL|O_NOFOLLOW temp + fsync + rename through ROOT_STATUS's descriptor),
    `root:autohotfix` 0640: the board and the console read it, only root writes it."""
    rootio.write_at(fd, NAME, (json.dumps(doc, sort_keys=True) + "\n").encode(),
                    layout.ROOT_FILE_MODE, gid=rootio.gid_of(readdress.BOARD_USER))  # fmt: skip


class _Out:
    """Writes patch.json for one run. Carries over from the previous file: `reboot_needed` (until
    the boot id changes) and `pending` (an apk upgrade whose restart chain has not verified)."""

    def __init__(self, L, report: dict | None = None) -> None:
        self.L = L
        self.report = report  # this run's outcome and reason, for patch.log (0081 r1)
        self.prev = _read(L)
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
        fd = _status_dir(self.L)
        if fd is None:
            print(f"autohotfix patch: {self.L.ROOT_STATUS} is missing or not root's; nothing "
                  "recorded", file=sys.stderr)  # fmt: skip
            return False
        try:
            _write(fd, doc)
        except LookupError as e:
            print(f"autohotfix patch: cannot record the outcome: {e}", file=sys.stderr)
            return False
        finally:
            os.close(fd)
        return True

    def finish(
        self, outcome: str, reason: str, changed: list[str], kernel: bool, rc: int,
        pending: bool | None = None,
    ) -> int:  # fmt: skip
        now = utc_now_iso()
        if self.report is not None:
            self.report.update(outcome=outcome, reason=reason)
        pend = self.pending if pending is None else pending
        blocked = 0
        if outcome == "did_not_run" and reason == LOCK_REASON:
            prev = self.prev.get("lock_blocked_nights")
            ok = isinstance(prev, int) and not isinstance(prev, bool) and prev >= 0
            blocked = min((prev if ok else 0) + 1, LOCK_BLOCKED_CAP)
        reboot = kernel or self.carried
        if outcome == "did_not_run" and self.prev.get("outcome") == "failed":
            doc = dict(self.prev)  # the failure stays, with the newer attempt beside it
            doc["last_attempt"] = {"outcome": outcome, "reason": reason, "at": now}
            doc["changed"] = list(dict.fromkeys([*_names(self.prev.get("changed")), *changed]))
            doc["reboot_needed"] = reboot
            doc["pending"] = pend
            doc["boot_id"] = self.boot
            doc["lock_blocked_nights"] = blocked
        else:
            doc = {
                "outcome": outcome,
                "reason": reason,
                "at": now,
                "changed": changed,
                "reboot_needed": reboot,
                "pending": pend,
                "boot_id": self.boot,
                "lock_blocked_nights": blocked,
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


class _NotALock(Exception):
    """The engine lock (or its directory) is not what layout says: never locked, never made."""


def _open_engine_lock(L) -> int:
    """The engine lock, opened read-only through STATUS_DIR's descriptor (O_DIRECTORY|
    O_NOFOLLOW, on the data disk's device), itself O_NOFOLLOW|O_NONBLOCK and S_ISREG.
    FileNotFoundError when missing (it is firstboot's to create, R11)."""
    try:
        owners = (os.geteuid(), rootio.uid_of(readdress.BOARD_USER))
        data = rootio.open_dir(Path(L.DATA), owners=(os.geteuid(),))
    except LookupError as e:
        raise _NotALock(f"no user {readdress.BOARD_USER}: {e}") from None
    except rootio.Unsafe as e:
        raise _NotALock(e.reason) from None
    try:
        dev = os.fstat(data).st_dev
        try:
            sd = rootio.open_dir(Path(L.STATUS_DIR).name, dir_fd=data, dev=dev, owners=owners)
        except rootio.Unsafe as e:
            raise _NotALock(e.reason) from None
    finally:
        os.close(data)
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY
        try:
            fd = os.open(Path(L.ENGINE_LOCK).name, flags, dir_fd=sd)
        except FileNotFoundError:
            raise
        except OSError as e:
            raise _NotALock(f"{Path(L.ENGINE_LOCK).name}: {e.strerror}") from None
    finally:
        os.close(sd)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise _NotALock(f"{Path(L.ENGINE_LOCK).name} is not a regular file")
    return fd


def _engine_lock(L, clock, wait_s: float):
    """An fd holding LOCK_EX, or None (busy). FileNotFoundError when the file is missing: it is
    firstboot's to create (R11), so it is never created here."""
    fd = _open_engine_lock(L)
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


_HOST_RE = re.compile(r"[A-Za-z0-9.:-]{1,253}")


def _host(info: tls.CertInfo) -> str:
    """r9 M3: the Host of the loopback verify is a name that passed tls._check_names, else an
    address parsed by ipaddress, else `localhost`: never raw text from the certificate."""
    for n in info.dns:
        try:
            return tls._check_names([n])[0]
        except tls.CertProblem:
            continue
    for a in info.ips:
        try:
            return tls._check_ips([a])[0]
        except tls.CertProblem:
            continue
    return "localhost"


def https_fetch(host: str, port: int = 443) -> tuple[int, str]:
    """GET /static/board.css on the loopback front: (status, SHA-256 fingerprint of the peer)."""
    if not _HOST_RE.fullmatch(host):
        raise ValueError("unsafe Host")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2  # stated, not left to the build's defaults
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
        info = tls.read_cert(L.TLS_DIR, strict=True)
    except tls.CertProblem as e:
        return f"verify: certificate unreadable: {e.reason}"
    host = _host(info)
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


def run(L, lr, clock, fetch=https_fetch, report: dict | None = None) -> int:
    out = _Out(L, report)
    sd = _status_dir(L)
    if sd is None:  # nowhere to say what happened: change nothing (an unset data disk)
        print(f"autohotfix patch: {L.ROOT_STATUS} is missing or not root's; did not run",
              file=sys.stderr)  # fmt: skip
        return 2
    os.close(sd)
    try:
        fd = _engine_lock(L, clock, ENGINE_WAIT_S)
    except FileNotFoundError:
        return out.finish("did_not_run", "not set up yet", [], False, 2)
    except _NotALock as e:
        return out.finish("did_not_run", f"engine lock: {e}", [], False, 2)
    except OSError as e:
        return out.finish("did_not_run", f"engine lock: {e.strerror or e}", [], False, 2)
    if fd is None:
        return out.finish("did_not_run", LOCK_REASON, [], False, 2)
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
    if sim.overflow:  # a cut-off list could hide a kernel (the runner caps output, p27 G5 E)
        return fail("apk upgrade --simulate: output too large")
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


class _Recorder:
    """The runner `run` sees: every command's output kept, in order, for patch.log."""

    def __init__(self, lr) -> None:
        self.lr = lr
        self.out = bytearray()

    def run(self, argv, *a, **k):
        self.out += ("$ " + " ".join(argv) + "\n").encode()
        res = self.lr.run(argv, *a, **k)
        for b in (res.stdout, res.stderr):
            if b:
                self.out += b if b.endswith(b"\n") else b + b"\n"
        return res


def _group() -> int:
    return rootio.gid_of(readdress.BOARD_USER)


def _mark(L, started: str) -> bool:
    """running-patch.json in ROOT_STATUS (decision 0081 r1); False when it cannot be."""
    fd = _status_dir(L)
    if fd is None:
        return False
    try:
        joblog.mark_running_at(fd, MARKER, "patch", os.getpid(), started, gid=_group())
    except (OSError, LookupError) as e:
        print(f"autohotfix patch: running marker not written: {type(e).__name__}",
              file=sys.stderr)  # fmt: skip
        return False
    finally:
        os.close(fd)
    return True


def _unmark(L) -> None:
    fd = _status_dir(L)
    if fd is None:
        return
    try:
        joblog.clear_running_at(fd, MARKER)
    except OSError as e:
        print(f"autohotfix patch: {MARKER} not removed: {type(e).__name__}", file=sys.stderr)
    finally:
        os.close(fd)


def _log(L, started: str, rc: int, rec: _Recorder, report: dict) -> None:
    """patch.log in ROOT_STATUS, root:autohotfix 0640 (decision 0081 r1): the header, every
    command and its output, then this run's outcome line, from `report` in memory, never from an
    older patch.json (task 6 review ruling 4). A failure never changes the rc: patch.json gets
    `log: not written: <type>`, only when this run wrote it."""
    fd = _status_dir(L)
    if fd is None:
        return
    try:
        outcome = report.get("outcome") or {0: "passed", 1: "failed"}.get(rc, "did_not_run")
        tail = f"{outcome}: {report['reason']}" if "reason" in report else "outcome unknown"
        try:
            gid = _group()
        except LookupError as e:
            note: str | None = f"not written: {type(e).__name__}"
            print(f"autohotfix patch: {LOG} not written: {type(e).__name__}", file=sys.stderr)
        else:
            note = joblog.append_at(fd, LOG, "patch", started, utc_now_iso(), rc, outcome,
                                    bytes(rec.out) + (tail + "\n").encode(), b"",
                                    gid=gid)  # fmt: skip
        doc = _read(L) if note is not None and "reason" in report else {}
        if _this_run(doc, started):
            try:
                _write(fd, doc | {"log": note})
            except (OSError, LookupError) as e:
                print(f"autohotfix patch: cannot record the log failure: {e}", file=sys.stderr)
    finally:
        os.close(fd)


def _this_run(doc: dict, started: str) -> bool:
    """patch.json was written by the run that began at `started` (its `at`, or the newer
    attempt a standing failure carries)."""
    last = doc.get("last_attempt")
    at = last.get("at") if isinstance(last, dict) else doc.get("at")
    return isinstance(at, str) and at >= started


def main(L, lr, clock=time, fetch=https_fetch) -> int:
    """`run` with its running marker, and its log afterwards (decision 0081 r1)."""
    started = utc_now_iso()
    marked = _mark(L, started)
    rec = _Recorder(lr)
    report: dict = {}
    try:
        rc = run(L, rec, clock, fetch=fetch, report=report)
    finally:
        if marked:
            _unmark(L)
    if marked:
        _log(L, started, rc, rec, report)
    return rc
