# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Re-issue the board certificate when the appliance's address changes (decision 0078 r6).

Runs as root (udhcpc hook, console). When the certificate's names or addresses differ from what
this machine has now: new key+cert (`tls.init`) in root's TLS_DIR, the nginx config rewritten,
`nginx -t`, and only a passing check reloads nginx.

The pair is ROOT's (0078 r4 amended 2026-12-05, launch review B4 / r9 C1): TLS_DIR is
`root:autohotfix` 0750, the key root 0600 (nginx's master reads it as root), the certificate
`root:autohotfix` 0640 (the board reads its names). Nothing here is ever given to the board user,
and the stamp lives in root's ROOT_STATUS. Both directories are opened O_DIRECTORY|O_NOFOLLOW and
checked (root-owned, on the data disk) before anything is read or written; anything else is a
"did not run".

`nginx -t` must test the NEW config, so the new file is swapped in, tested, and on failure the old
bytes are written back (same atomic write, so nginx's own include never sees a half file). The
board picks the new certificate up by itself (CertWatch); it is not restarted.
"""

from __future__ import annotations

import fcntl
import ipaddress
import json
import os
import re
import stat
import sys
import tempfile
import time
from collections.abc import Callable
from contextlib import contextmanager, suppress
from datetime import UTC, datetime
from pathlib import Path

from autohotfix._time import utc_now_iso
from autohotfix.appliance import datadisk, layout, rootio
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


def _v4(ips) -> set[str]:
    """The IPv4 addresses among `ips`: they alone decide a re-issue (0078 r3, amended 2026-12-05).
    SLAAC can finish before or after the boot's lease, so comparing IPv6 too re-issued the
    certificate, and changed the fingerprint people check, on an ordinary reboot. A new
    certificate still carries the IPv6 addresses of the moment it is made."""
    return {a for a in ips if ipaddress.ip_address(a).version == 4}


def _did_not_run(what: str) -> ReaddressProblem:
    return ReaddressProblem(f"did not run: {what}; nothing changed")


def _root_dirs(L) -> tuple[int, int]:
    """(TLS_DIR, ROOT_STATUS) descriptors: real directories, owned by root (this process), on the
    data disk's device. A link, a non-directory, another owner or device: did not run."""
    try:
        data = rootio.open_dir(Path(L.DATA))
    except (FileNotFoundError, rootio.Unsafe):
        raise _did_not_run(f"{Path(L.DATA).name} is not a directory") from None
    fds: list[int] = []
    try:
        dev = os.fstat(data).st_dev
        for p in (Path(L.TLS_DIR), Path(L.ROOT_STATUS)):
            try:
                fds.append(rootio.open_dir(p.name, dir_fd=data, dev=dev, owners=(os.geteuid(),)))
            except FileNotFoundError:
                raise _did_not_run(f"{p.name}/ is missing") from None
            except rootio.Unsafe as e:
                raise _did_not_run(e.reason) from None
    except BaseException:
        for fd in fds:
            os.close(fd)
        raise
    finally:
        os.close(data)
    return fds[0], fds[1]


def _check_plain(name: str, st: os.stat_result) -> None:
    if not stat.S_ISREG(st.st_mode):
        raise _did_not_run(f"{name} is not a regular file")
    if st.st_nlink != 1:
        raise _did_not_run(f"{name} has more than one name")


def _multi_linked(tls_fd: int) -> bool:
    """A file of the pair has another name somewhere (a hard link): it is re-issued, so the pair
    gets new inodes no other name shares, and the old ones are never chowned or chmodded."""
    for name in (tls.KEY_NAME, tls.CRT_NAME):
        try:
            st = os.stat(name, dir_fd=tls_fd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        if stat.S_ISREG(st.st_mode) and st.st_nlink != 1:
            return True
    return False


BAK_KEEP = 2  # p27 G5 D: old pairs kept in TLS_DIR after a successful re-issue
_BAK_STAMP = re.compile(r"\d{8}T\d{6}Z")


def _prune_baks(tls_fd: int, keep: int = BAK_KEEP) -> None:
    """Only the newest `keep` `<key|crt>.bak.<stamp>` of each file stay. Through TLS_DIR's
    descriptor: each entry is lstat'ed and only a regular file is unlinked (unlink never follows
    a link; a link or a directory with a backup's name is left alone). Best effort: the re-issue
    already succeeded, so an error leaves a backup behind and nothing else."""
    try:
        entries = os.listdir(tls_fd)
    except OSError:
        return
    for base in (tls.KEY_NAME, tls.CRT_NAME):
        pre = base + ".bak."
        olds: list[str] = []
        for n in entries:
            if not (n.startswith(pre) and _BAK_STAMP.fullmatch(n[len(pre) :])):
                continue
            try:
                st = os.stat(n, dir_fd=tls_fd, follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode):
                olds.append(n)
        for n in sorted(olds, reverse=True)[keep:]:
            with suppress(OSError):
                os.unlink(n, dir_fd=tls_fd)


def _settle_pair(tls_fd: int) -> None:
    """The key root 0600, the certificate `root:<board group>` 0640: through descriptors opened
    O_NOFOLLOW in TLS_DIR, after checking each is a plain file with one name (final review I1)."""
    try:
        gid = rootio.gid_of(BOARD_USER)
    except LookupError as e:
        raise ReaddressProblem(f"cannot find the group {BOARD_USER}: {e}") from None
    for name, owner_gid, mode in (
        (tls.KEY_NAME, os.getegid(), 0o600),
        (tls.CRT_NAME, gid, layout.ROOT_FILE_MODE),
    ):
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                         dir_fd=tls_fd)  # fmt: skip
        except OSError as e:
            raise _did_not_run(f"cannot open {name}: {e.strerror}") from None
        try:
            _check_plain(name, os.fstat(fd))
            os.fchown(fd, os.geteuid(), owner_gid)
            os.fchmod(fd, mode)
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


def _stamp_fingerprint(dir_fd: int) -> str | None:
    """The fingerprint the last stamp recorded (read no-follow, non-blocking, bounded)."""
    try:
        b = rootio.read_file(STAMP_NAME, dir_fd=dir_fd)
        return json.loads(b).get("fingerprint") if b is not None else None
    except (rootio.Unreadable, ValueError, AttributeError):
        return None


def _write_stamp(dir_fd: int, fingerprint: str) -> None:
    """ROOT_STATUS/readdress.json, `root:<board group>` 0640, atomic through the descriptor."""
    doc = json.dumps({"fingerprint": fingerprint, "at": utc_now_iso()}).encode()
    try:
        rootio.write_at(dir_fd, STAMP_NAME, doc, layout.ROOT_FILE_MODE,
                        gid=rootio.gid_of(BOARD_USER))  # fmt: skip
    except (OSError, LookupError) as e:
        raise ReaddressProblem(f"cannot write {STAMP_NAME}: {getattr(e, 'strerror', e)}") from None


def run(
    L,
    lr: LocalRunner,
    hostname: str,
    conf_path: Path = NGINX_CONF,
    now: datetime | None = None,
    lock_timeout_s: float = LOCK_TIMEOUT_S,
    require_marker: bool = True,
    ismount: Callable[[str], bool] = os.path.ismount,
    start_nginx: bool = True,
) -> str:
    """ "unchanged", "issued" (new certificate) or "repaired" (certificate fine, nginx side redone);
    ReaddressProblem otherwise. The whole run holds an exclusive lock (R13).

    R22: unless `require_marker` is False (first boot, which writes the marker last), nothing
    happens, and nothing is written, until DATA is a mount point and holds this layout's marker
    (a 0.1.0 disk never gets a certificate, ruling P1): a lease
    that arrives before the data disk is mounted must not make a certificate on the system disk.

    R21b: with `start_nginx=False` (first boot, which runs BEFORE nginx's own service) a stopped
    nginx is left stopped: the new config is still `nginx -t` checked, and the run returns PENDING
    WITHOUT writing the stamp (the stamp means "nginx accepted and reloaded", R13), so the next run
    (a lease, the console) reloads and stamps. A running nginx is reloaded and stamped as usual."""
    if require_marker and not (ismount(str(L.DATA)) and datadisk.marker_ok(Path(L.MARKER))):
        return NOT_READY
    with _locked(Path(L.RUN_LOCK), lock_timeout_s):
        tls_fd, status_fd = _root_dirs(L)
        try:
            return _run(L, lr, hostname, Path(conf_path), now, start_nginx, tls_fd, status_fd)
        finally:
            os.close(tls_fd)
            os.close(status_fd)


def _run(L, lr, hostname, conf: Path, now, start_nginx, tls_fd: int, status_fd: int) -> str:
    tls_dir = Path(L.TLS_DIR)  # root's all the way down (checked by _root_dirs)
    try:
        names, ips = wanted(hostname, lr)
        names = tls._check_names(names)
        ips = tls._check_ips(ips)
    except tls.CertProblem as e:
        raise ReaddressProblem(e.reason) from None
    exists = any(_present(tls_dir / n) for n in (tls.KEY_NAME, tls.CRT_NAME))
    cert_ok = False
    if exists and not _multi_linked(tls_fd):
        try:
            cur = tls.read_cert(tls_dir, strict=True)
            cert_ok = set(cur.dns) == set(names) and _v4(cur.ips) == _v4(ips)
        except tls.CertProblem:
            pass  # unreadable: replace it
    if not cert_ok:
        try:
            tls.init(tls_dir, names, ips, DAYS, exists, lr, now or datetime.now(UTC),
                     private_decode=True)  # fmt: skip
        except tls.CertProblem as e:
            raise ReaddressProblem(e.reason) from None
    try:
        fp = tls.read_cert(tls_dir, strict=True).fingerprint
        text = nginx_conf.render(tls_dir, Path(L.FRONT_SOCKET), strict=True)
    except tls.CertProblem as e:
        raise ReaddressProblem(e.reason) from None
    try:
        old = conf.read_bytes() if conf.exists() else None
    except OSError as e:
        raise ReaddressProblem(f"cannot read {conf.name}: {e.strerror}") from None
    _settle_pair(tls_fd)  # every run: owners and modes as layout says, never the board's
    if cert_ok and old == text.encode() and _stamp_fingerprint(status_fd) == fp:
        return "unchanged"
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
    _write_stamp(status_fd, fp)
    if not cert_ok:
        _prune_baks(tls_fd)  # a successful re-issue: nginx serves the new pair
    return "issued" if not cert_ok else "repaired"


def main(L, lr: LocalRunner, hostname: str, **kw) -> int:
    try:
        print(run(L, lr, hostname, **kw))
    except ReaddressProblem as e:
        print(f"readdress: {e.reason}", file=sys.stderr)
        return 2
    return 0
