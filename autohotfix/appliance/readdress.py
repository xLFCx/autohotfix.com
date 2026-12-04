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

import os
import shutil
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from autohotfix.board import nginx_conf, tls
from autohotfix.localrun import LocalRunner

__all__ = ["BOARD_USER", "NGINX_CONF", "ReaddressProblem", "main", "run", "wanted"]

BOARD_USER = "autohotfix"
NGINX_CONF = Path("/etc/nginx/http.d/autohotfix.conf")
DAYS = 3650
_NGINX_TIMEOUT_S = 60.0


class ReaddressProblem(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def wanted(hostname: str, lr: LocalRunner) -> tuple[list[str], list[str]]:
    return tls.default_names(hostname), tls.default_ips(lr, v6=True)


def _chown_board(path: Path, user: str = BOARD_USER) -> None:
    shutil.chown(path, user, user)


def _first_line(b: bytes) -> str:
    for line in b.decode(errors="replace").splitlines():
        if line.strip():
            return line.strip()
    return "no output"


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


def run(
    L,
    lr: LocalRunner,
    hostname: str,
    conf_path: Path = NGINX_CONF,
    chown: Callable[[Path], None] = _chown_board,
    now: datetime | None = None,
) -> str:
    """ "unchanged" or "issued"; ReaddressProblem otherwise."""
    secrets_dir, conf = Path(L.SECRETS), Path(conf_path)
    try:
        names, ips = wanted(hostname, lr)
        names = tls._check_names(names)
        ips = tls._check_ips(ips)
    except tls.CertProblem as e:
        raise ReaddressProblem(e.reason) from None
    exists = any((secrets_dir / n).exists() or (secrets_dir / n).is_symlink()
                 for n in (tls.KEY_NAME, tls.CRT_NAME))  # fmt: skip
    if exists:
        try:
            cur = tls.read_cert(secrets_dir)
            if set(cur.dns) == set(names) and set(cur.ips) == set(ips):
                return "unchanged"
        except tls.CertProblem:
            pass  # unreadable: replace it
    try:
        tls.init(secrets_dir, names, ips, DAYS, exists, lr, now or datetime.now(UTC))
    except tls.CertProblem as e:
        raise ReaddressProblem(e.reason) from None
    try:
        for n in (tls.KEY_NAME, tls.CRT_NAME):
            chown(secrets_dir / n)
    except (OSError, LookupError) as e:
        raise ReaddressProblem(f"cannot give the certificate to {BOARD_USER}: {e}") from None
    try:
        text = nginx_conf.render(secrets_dir, Path(L.FRONT_SOCKET))
    except tls.CertProblem as e:
        raise ReaddressProblem(e.reason) from None
    try:
        old = conf.read_bytes() if conf.exists() else None
    except OSError as e:
        raise ReaddressProblem(f"cannot read {conf.name}: {e.strerror}") from None
    try:
        nginx_conf.write_atomic(conf, text)
    except tls.CertProblem as e:
        raise ReaddressProblem(e.reason) from None
    r = _nginx(lr, ["nginx", "-t"])
    if r.rc != 0 or r.timed_out:
        _restore(conf, old)
        raise ReaddressProblem(f"nginx -t failed: {_first_line(r.stderr or r.stdout)}")
    if _nginx(lr, ["rc-service", "nginx", "status"]).rc == 0:
        r = _nginx(lr, ["nginx", "-s", "reload"])
    else:
        r = _nginx(lr, ["rc-service", "nginx", "start"])
    if r.rc != 0 or r.timed_out:
        raise ReaddressProblem(f"nginx did not reload: {_first_line(r.stderr or r.stdout)}")
    return "issued"


def main(L, lr: LocalRunner, hostname: str) -> int:
    import sys

    try:
        print(run(L, lr, hostname))
    except ReaddressProblem as e:
        print(f"readdress: {e.reason}", file=sys.stderr)
        return 2
    return 0
