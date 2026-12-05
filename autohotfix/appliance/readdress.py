# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Re-issue the board certificate when the appliance's address changes (decision 0078 r6).

Runs as root (udhcpc hook, console). When the certificate's names or addresses differ from what
this machine has now: new key+cert (`tls.init`), the pair chowned to the board user, the nginx
config rewritten, `nginx -t`, and only a passing check reloads nginx.

`nginx -t` must test the NEW config, so the new file is swapped in, tested, and on failure the old
bytes are written back (same atomic write, so nginx's own include never sees a half file). The
board picks the new certificate up by itself (CertWatch); it is not restarted.
"""

from __future__ import annotations

import fcntl
import grp
import json
import os
import pwd
import secrets
import stat
import sys
import tempfile
import time
from collections.abc import Callable
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from autohotfix._time import utc_now_iso
from autohotfix.board import nginx_conf, tls
from autohotfix.localrun import LocalRunner

__all__ = ["BOARD_USER", "NGINX_CONF", "ReaddressProblem", "main", "run", "wanted"]

BOARD_USER = "autohotfix"
NGINX_CONF = Path("/etc/nginx/http.d/autohotfix.conf")
DAYS = 3650
_NGINX_TIMEOUT_S = 60.0
LOCK_TIMEOUT_S = 120.0
STAMP_NAME = "readdress.json"
PENDING = "pending: nginx is not running; its service starts it"
NOT_READY = "not ready: the data disk is not mounted and set up yet"


class ReaddressProblem(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def wanted(hostname: str, lr: LocalRunner) -> tuple[list[str], list[str]]:
    return tls.default_names(hostname), tls.default_ips(lr, v6=True)


def _board_file(path: Path) -> None:
    """Final review I1: secrets/ belongs to the board user, so whatever sits there may have been
    put there by a compromised board process. Root hands over only a plain file with one name:
    never a symlink (it would chown its target, e.g. /usr/bin/autohotfix) and never a hard link."""
    try:
        st = os.lstat(path)
    except OSError as e:
        raise ReaddressProblem(f"did not run: cannot check {path.name}: {e.strerror}") from None
    _check_board_stat(path, st)


def _check_board_stat(path: Path, st: os.stat_result) -> None:
    if not stat.S_ISREG(st.st_mode):
        raise ReaddressProblem(f"did not run: {path.name} is not a regular file; nothing changed")
    if st.st_nlink != 1:
        raise ReaddressProblem(f"did not run: {path.name} has more than one name; nothing changed")


def _chown_board(path: Path, user: str = BOARD_USER, group: str | None = None) -> None:
    """chown through a descriptor opened O_NOFOLLOW, after checking that descriptor is a plain
    file with one name: nothing swapped in between the check and the chown can redirect it."""
    uid = pwd.getpwnam(user).pw_uid
    gid = grp.getgrnam(group or user).gr_gid
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        if os.path.islink(path):
            raise ReaddressProblem(
                f"did not run: {path.name} is not a regular file; nothing changed"
            ) from None
        raise
    try:
        _check_board_stat(path, os.fstat(fd))
        os.fchown(fd, uid, gid)
    finally:
        os.close(fd)


def _first_line(b: bytes) -> str:
    for line in b.decode(errors="replace").splitlines():
        if line.strip():
            return line.strip()
    return "no output"


_NGINX_LEVELS = ("[emerg]", "[alert]", "[crit]", "[error]")


def nginx_error_line(b: bytes) -> str:
    """The first error line of nginx's output. `nginx -t` prints "syntax is ok" FIRST even when
    the test then fails (T15 boot: a missing pid dir), so the first line alone says nothing."""
    for line in b.decode(errors="replace").splitlines():
        if any(lv in line for lv in _NGINX_LEVELS):
            return line.strip()
    return _first_line(b)


def _nginx_run_dir(path: Path) -> None:
    """nginx -t opens the pid file's directory, which only nginx's service creates (checkpath).
    First boot and a lease run BEFORE that service on boot, so the directory is made here (root,
    0755; the service corrects the owner when it starts)."""
    try:
        path.mkdir(mode=0o755, parents=True, exist_ok=True)
    except OSError as e:
        raise ReaddressProblem(f"cannot create {path}: {e.strerror}") from None


def _nginx(lr: LocalRunner, argv: list[str]):
    try:
        return lr.run(argv, timeout=_NGINX_TIMEOUT_S)
    except FileNotFoundError:
        raise ReaddressProblem(f"{argv[0]} not found") from None


def _restore(conf: Path, old: bytes | None) -> None:
    if old is None:
        conf.unlink(missing_ok=True)
        return
    try:
        nginx_conf.write_atomic(conf, old.decode("utf-8"))
    except (nginx_conf.CertProblem, UnicodeError):
        # not text we could have written: put the bytes back by hand, same directory + rename
        fd, tmp = tempfile.mkstemp(dir=conf.parent, prefix=f".{conf.name}.restore-")
        with os.fdopen(fd, "wb") as f:
            f.write(old)
            f.flush()
            os.fsync(f.fileno())
        os.rename(tmp, conf)


def _present(p: Path) -> bool:
    return p.exists() or p.is_symlink()


@contextmanager
def _locked(path: Path, timeout_s: float):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        deadline = time.monotonic() + timeout_s
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise ReaddressProblem("another address change is running") from None
                time.sleep(min(0.2, max(0.0, deadline - time.monotonic())))
        yield
    finally:
        os.close(fd)  # drops the lock


def _stamp_fingerprint(path: Path) -> str | None:
    """STATUS_DIR is board-owned: a symlinked stamp is no stamp (root never reads through it)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        with os.fdopen(fd, "rb", closefd=False) as f:
            return json.loads(f.read(65536)).get("fingerprint")
    except (OSError, ValueError, AttributeError):
        return None
    finally:
        os.close(fd)


def _write_stamp(path: Path, fingerprint: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # STATUS_DIR is board-owned: a random name, created O_EXCL|O_NOFOLLOW, so nothing planted
    # there can redirect root's write (final review M1's class)
    tmp = path.with_name(f".{path.name}.new-{secrets.token_hex(8)}")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        try:
            os.fchmod(fd, 0o644)
            os.write(fd, json.dumps({"fingerprint": fingerprint, "at": utc_now_iso()}).encode())
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(tmp, path)
    except OSError as e:
        raise ReaddressProblem(f"cannot write {path.name}: {e.strerror}") from None
    finally:
        tmp.unlink(missing_ok=True)


def run(
    L,
    lr: LocalRunner,
    hostname: str,
    conf_path: Path = NGINX_CONF,
    chown: Callable[[Path], None] = _chown_board,
    now: datetime | None = None,
    lock_timeout_s: float = LOCK_TIMEOUT_S,
    require_marker: bool = True,
    ismount: Callable[[str], bool] = os.path.ismount,
    start_nginx: bool = True,
) -> str:
    """ "unchanged", "issued" (new certificate) or "repaired" (certificate fine, nginx side redone);
    ReaddressProblem otherwise. The whole run holds an exclusive lock (R13).

    R22: unless `require_marker` is False (first boot, which writes the marker last), nothing
    happens, and nothing is written, until DATA is a mount point and holds the marker: a lease
    that arrives before the data disk is mounted must not make a certificate on the system disk.

    R21b: with `start_nginx=False` (first boot, which runs BEFORE nginx's own service) a stopped
    nginx is left stopped: the new config is still `nginx -t` checked, and the run returns PENDING
    WITHOUT writing the stamp (the stamp means "nginx accepted and reloaded", R13), so the next run
    (a lease, the console) reloads and stamps. A running nginx is reloaded and stamped as usual."""
    if require_marker and not (ismount(str(L.DATA)) and Path(L.MARKER).is_file()):
        return NOT_READY
    with _locked(Path(L.RUN_LOCK), lock_timeout_s):
        return _run(L, lr, hostname, Path(conf_path), chown, now, start_nginx)


def _run(L, lr, hostname, conf: Path, chown, now, start_nginx: bool = True) -> str:
    secrets_dir = Path(L.SECRETS)
    stamp = Path(L.STATUS_DIR) / STAMP_NAME
    try:
        names, ips = wanted(hostname, lr)
        names = tls._check_names(names)
        ips = tls._check_ips(ips)
    except tls.CertProblem as e:
        raise ReaddressProblem(e.reason) from None
    exists = any(_present(secrets_dir / n) for n in (tls.KEY_NAME, tls.CRT_NAME))
    cert_ok = False
    if exists:
        try:
            cur = tls.read_cert(secrets_dir)
            cert_ok = set(cur.dns) == set(names) and set(cur.ips) == set(ips)
        except tls.CertProblem:
            pass  # unreadable: replace it
    if not cert_ok:
        try:
            tls.init(secrets_dir, names, ips, DAYS, exists, lr, now or datetime.now(UTC))
        except tls.CertProblem as e:
            raise ReaddressProblem(e.reason) from None
    try:
        fp = tls.read_cert(secrets_dir).fingerprint
        text = nginx_conf.render(secrets_dir, Path(L.FRONT_SOCKET))
    except tls.CertProblem as e:
        raise ReaddressProblem(e.reason) from None
    try:
        old = conf.read_bytes() if conf.exists() else None
    except OSError as e:
        raise ReaddressProblem(f"cannot read {conf.name}: {e.strerror}") from None
    if cert_ok and old == text.encode() and _stamp_fingerprint(stamp) == fp:
        return "unchanged"
    for n in (tls.KEY_NAME, tls.CRT_NAME):
        _board_file(secrets_dir / n)  # I1: refuse before ANY chown, whatever `chown` is
    try:
        for n in (tls.KEY_NAME, tls.CRT_NAME):
            chown(secrets_dir / n)
    except (OSError, LookupError) as e:
        raise ReaddressProblem(f"cannot give the certificate to {BOARD_USER}: {e}") from None
    if old != text.encode():
        try:
            nginx_conf.write_atomic(conf, text)
        except tls.CertProblem as e:
            raise ReaddressProblem(e.reason) from None
    _nginx_run_dir(Path(L.NGINX_RUN))
    r = _nginx(lr, ["nginx", "-t"])
    if r.rc != 0 or r.timed_out:
        _restore(conf, old)
        raise ReaddressProblem(f"nginx -t failed: {nginx_error_line(r.stderr or r.stdout)}")
    if _nginx(lr, ["rc-service", "nginx", "status"]).rc == 0:
        r = _nginx(lr, ["nginx", "-s", "reload"])
    elif not start_nginx:
        return PENDING
    else:
        r = _nginx(lr, ["rc-service", "nginx", "start"])
    if r.rc != 0 or r.timed_out:
        raise ReaddressProblem(f"nginx did not reload: {nginx_error_line(r.stderr or r.stdout)}")
    _write_stamp(stamp, fp)
    return "issued" if not cert_ok else "repaired"


def main(L, lr: LocalRunner, hostname: str, **kw) -> int:
    try:
        print(run(L, lr, hostname, **kw))
    except ReaddressProblem as e:
        print(f"readdress: {e.reason}", file=sys.stderr)
        return 2
    return 0
