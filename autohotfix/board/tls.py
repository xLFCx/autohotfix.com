# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The board's self-signed TLS certificate for the nginx front (decision 0077 r1).

`init` makes `<secrets-dir>/board-tls.key` (0600) and `board-tls.crt` (0644) with `openssl req`
run through `autohotfix.localrun` (the stdlib cannot create certificates). openssl writes into
0600 temp files in the secrets dir that exist before it runs; they are fsynced and renamed into
place. The key never passes through this process: not in argv, stdin, stdout or stderr.

`read_cert` reads the fingerprint, the SANs and the expiry back with the standard library only,
from ONE bounded, non-blocking read of the file (a FIFO or a huge file is "not readable", never a
hang); the SANs are decoded from those bytes, never by reopening the file by name. With
`strict=True` (root on the appliance, decision 0078 r4 amended 2026-12-05) a link is refused too.
Every refusal is a `CertProblem` with a fixed reason; openssl's own output is never shown.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import secrets
import ssl
import stat
import tempfile
import threading
from contextlib import suppress
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from autohotfix.discover.cidr import own_addresses
from autohotfix.discover.scan import DidNotRun
from autohotfix.localrun import LocalRunner

__all__ = [
    "CRT_NAME",
    "KEY_NAME",
    "CertInfo",
    "CertProblem",
    "CertWatch",
    "default_ips",
    "default_names",
    "fingerprint",
    "init",
    "read_cert",
]

KEY_NAME = "board-tls.key"
CRT_NAME = "board-tls.crt"
TMP_PREFIX = ".board-tls-new-"
CN_MAX = 64  # X.509 ub-common-name
FIXED_CN = "autohotfix"  # the CN when the first name is longer; the SAN carries every name
DEFAULT_DAYS = 3650
MAX_DAYS = 36500
OPENSSL_TIMEOUT_S = 60.0
CRT_MAX_BYTES = 64 * 1024

_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_DNS_RE = re.compile(rf"{_LABEL}(?:\.{_LABEL})*")


class CertProblem(Exception):
    """The certificate cannot be made or read. `reason` is a fixed text, never openssl output
    and never key material."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class CertInfo:
    fingerprint: str
    dns: tuple[str, ...]
    ips: tuple[str, ...]  # canonical text (ipaddress)
    not_after: str


def fingerprint(der: bytes) -> str:
    """`SHA256:` + the 32 upper-case hex pairs of SHA-256(der), joined by `:` (0077 r1)."""
    h = hashlib.sha256(der).hexdigest().upper()
    return "SHA256:" + ":".join(h[i : i + 2] for i in range(0, len(h), 2))


def default_names(hostname: str) -> list[str]:
    """The hostname, plus `<hostname>.local` when it has no dot (0077 r1)."""
    return [hostname] if "." in hostname else [hostname, f"{hostname}.local"]


def global_v6(lr: LocalRunner) -> list[str]:
    """Global IPv6 addresses from `ip -j -6 addr`: scope global, not deprecated or tentative."""
    try:
        r = lr.run(["ip", "-j", "-6", "addr"], timeout=10.0)
        if r.rc != 0 or r.timed_out or r.overflow:
            raise ValueError
        out: list[str] = []
        for itf in json.loads(r.stdout):
            if itf.get("ifname") == "lo":
                continue
            for a in itf.get("addr_info", []):
                if a.get("family") != "inet6" or a.get("scope") != "global":
                    continue
                if a.get("deprecated") or a.get("tentative"):
                    continue
                ip = ipaddress.ip_address(a["local"])
                if ip.version == 6 and str(ip) not in out:
                    out.append(str(ip))
        return out
    except (ValueError, KeyError, TypeError, AttributeError):
        raise CertProblem("cannot read this machine's addresses (ip -j -6 addr)") from None


def default_ips(lr: LocalRunner, v6: bool = False) -> list[str]:
    """This machine's IPv4 addresses, read as discover's `own_subnets` reads `ip -j -4 addr`;
    with `v6`, its global IPv6 addresses too (0078 r3)."""
    try:
        addrs = own_addresses(lr)
    except DidNotRun:
        raise CertProblem("cannot read this machine's addresses (ip -j -4 addr)") from None
    out: list[str] = []
    for ip, _prefixlen in addrs:
        if str(ip) not in out:
            out.append(str(ip))
    if v6:
        out += [a for a in global_v6(lr) if a not in out]
    return out


def _check_names(names: list[str]) -> list[str]:
    out: list[str] = []
    for n in names:
        if not isinstance(n, str) or len(n) > 253 or not _DNS_RE.fullmatch(n):
            raise CertProblem("a name must be a DNS name (letters, digits, '-' and '.')")
        if n not in out:
            out.append(n)
    if not out:
        raise CertProblem("at least one name is needed")
    return out


def _check_ips(ips: list[str]) -> list[str]:
    out: list[str] = []
    for a in ips:
        try:
            ip = ipaddress.ip_address(a)
        except ValueError:
            raise CertProblem("an address must be an IPv4 or IPv6 address") from None
        if getattr(ip, "scope_id", None):
            raise CertProblem("an address must be an IPv4 or IPv6 address")
        if str(ip) not in out:
            out.append(str(ip))
    return out


def _decoder():
    decode = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if decode is None:
        raise CertProblem("cannot read the certificate on this Python")
    return decode


def _read_bounded(path: Path, strict: bool) -> bytes:
    """The bytes of the regular file `path`: opened O_NONBLOCK (and O_NOFOLLOW when `strict`),
    checked S_ISREG on the descriptor, read at most CRT_MAX_BYTES from it."""
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY
    if strict:
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        raise CertProblem(f"no {CRT_NAME}: run `autohotfix board tls-init`") from None
    except OSError:
        raise CertProblem(f"cannot read {CRT_NAME}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > CRT_MAX_BYTES:
            raise CertProblem(f"cannot read {CRT_NAME}")
        out = b""
        while len(out) <= CRT_MAX_BYTES:
            b = os.read(fd, CRT_MAX_BYTES + 1 - len(out))
            if not b:
                break
            out += b
        if len(out) > CRT_MAX_BYTES:
            raise CertProblem(f"cannot read {CRT_NAME}")
        return out
    except OSError:
        raise CertProblem(f"cannot read {CRT_NAME}") from None
    finally:
        os.close(fd)


PRIVATE_DECODE_DIR = Path("/run/autohotfix-tls-decode")  # root's strict reads decode here


def _private_dir(d: Path) -> Path:
    """`d`, a 0700 directory owned by this process's user that no one else can write: made when
    missing, opened O_DIRECTORY|O_NOFOLLOW, owner and mode checked (p26 review M4: a shared /tmp
    another user fills or races would break root's certificate read)."""
    try:
        os.mkdir(d, 0o700)
    except FileExistsError:
        pass
    except OSError:
        raise CertProblem(f"cannot read {CRT_NAME}") from None
    try:
        fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        raise CertProblem(f"cannot read {CRT_NAME}") from None
    try:
        st = os.fstat(fd)
        if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o077:
            raise CertProblem(f"cannot read {CRT_NAME}")
    finally:
        os.close(fd)
    return d


def _decode_pem(pem: str, strict: bool = False) -> dict:
    """`ssl._ssl._test_decode_cert` reads a FILE: the PEM already read goes into a private temp
    file (mkstemp, 0600), never the original reopened by name. `strict` (root): in the private
    PRIVATE_DECODE_DIR, never the shared temp dir."""
    decode = _decoder()
    where = _private_dir(PRIVATE_DECODE_DIR) if strict else None
    fd, tmp = tempfile.mkstemp(prefix="ahf-crt-", suffix=".pem", dir=where)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(pem)
        return decode(tmp)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _read_crt(path: Path, strict: bool = False, *, decode_private: bool | None = None) -> CertInfo:
    """`strict`: never through a link. `decode_private` (default: `strict`): decode in
    PRIVATE_DECODE_DIR."""
    _decoder()
    raw = _read_bounded(path, strict)
    try:
        pem = raw.decode("ascii")
    except UnicodeError:
        raise CertProblem(f"cannot read {CRT_NAME}") from None
    pem = pem.strip()
    if pem.count(ssl.PEM_HEADER) != 1 or pem.count(ssl.PEM_FOOTER) != 1:
        raise CertProblem(f"{CRT_NAME} is not one readable certificate")
    try:
        der = ssl.PEM_cert_to_DER_cert(pem + "\n")
        decoded = _decode_pem(pem + "\n", strict if decode_private is None else decode_private)
        san = decoded.get("subjectAltName", ())
        dns = tuple(v for k, v in san if k == "DNS")
        ips = tuple(str(ipaddress.ip_address(v.strip())) for k, v in san if k == "IP Address")
        not_after = str(decoded["notAfter"])
    except (ssl.SSLError, OSError, ValueError, KeyError, TypeError, AttributeError):
        raise CertProblem(f"{CRT_NAME} is not one readable certificate") from None
    if not dns and not ips:
        raise CertProblem(f"{CRT_NAME} has no subjectAltName")
    return CertInfo(fingerprint(der), dns, ips, not_after)


def read_cert(secrets_dir: Path, *, strict: bool = False) -> CertInfo:
    """The certificate in `secrets_dir` (the appliance's root TLS dir, or the board's secrets
    dir off the appliance). `strict`: never through a link (root on the appliance)."""
    return _read_crt(Path(secrets_dir) / CRT_NAME, strict)


class CertWatch:
    """The certificate's names, re-read only when `board-tls.crt` changes (inode, mtime, size),
    so a replaced certificate is seen on the next call with no restart (0078 r3)."""

    def __init__(self, secrets_dir: Path) -> None:
        self._dir = Path(secrets_dir)
        self._lock = threading.Lock()
        self._sig: tuple[int, int, int] | None = None
        self._names: tuple[str, ...] = ()

    def names(self) -> tuple[str, ...]:
        """The certificate's DNS names then addresses; CertProblem when it cannot be read."""
        with self._lock:
            try:
                st = os.stat(self._dir / CRT_NAME)
                sig: tuple[int, int, int] | None = (st.st_ino, st.st_mtime_ns, st.st_size)
            except OSError:
                sig = None  # read_cert gives the reason (0077 r1 wording)
            if sig is None or sig != self._sig:
                self._sig = None
                info = read_cert(self._dir)
                self._names, self._sig = tuple(info.dns) + tuple(info.ips), sig
            return self._names


def _exists(p: Path) -> os.stat_result | None:
    try:
        return os.lstat(p)
    except FileNotFoundError:
        return None


def _touch_0600(p: Path) -> None:
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)  # whatever the umask
    finally:
        os.close(fd)


def _fsync(p: Path, mode: int) -> None:
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)


def _openssl(lr: LocalRunner, argv: list[str]) -> None:
    try:
        r = lr.run(argv, timeout=OPENSSL_TIMEOUT_S)
    except FileNotFoundError:
        raise CertProblem("openssl not found") from None
    if r.rc == 127:
        raise CertProblem("openssl not found")
    if r.rc != 0 or r.timed_out or r.overflow:
        raise CertProblem(f"openssl failed (exit {r.rc})")


def init(
    secrets_dir: Path,
    names: list[str],
    ips: list[str],
    days: int,
    replace: bool,
    lr: LocalRunner,
    now: datetime,
    *,
    private_decode: bool = False,
) -> CertInfo:
    """Make the key and certificate (0077 r1). Refuses an existing pair unless `replace`. With
    `replace`, the old pair is renamed to `*.bak.<YYYYMMDDTHHMMSSZ>` (0600) only after the new pair
    was made and verified, just before the new pair moves into place, so a failed openssl leaves
    the old pair where it was. `private_decode` (root on the appliance, 0078 r4 amended
    2026-12-05): the new certificate is verified in PRIVATE_DECODE_DIR, never the shared temp
    dir; `board tls-init` off the appliance (the board user) leaves it off."""
    d = Path(secrets_dir)
    names = _check_names(list(names))
    ips = _check_ips(list(ips))
    if not isinstance(days, int) or not 1 <= days <= MAX_DAYS:
        raise CertProblem(f"--days must be 1-{MAX_DAYS}")
    key, crt = d / KEY_NAME, d / CRT_NAME
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    old = [p for p in (key, crt) if _exists(p) is not None]
    if old and not replace:
        raise CertProblem("already exists: use --replace")
    baks: list[tuple[Path, Path]] = []
    for p in old:
        if not stat.S_ISREG(os.lstat(p).st_mode):
            raise CertProblem(f"{p.name} is not a regular file")
        bak = p.with_name(f"{p.name}.bak.{stamp}")
        if _exists(bak) is not None:
            raise CertProblem(f"{bak.name} already exists: try again in a second")
        baks.append((p, bak))
    tag = secrets.token_hex(8)
    tkey, tcrt = d / f"{TMP_PREFIX}{tag}.key", d / f"{TMP_PREFIX}{tag}.crt"
    made: list[Path] = []
    try:
        try:
            for t in (tkey, tcrt):
                _touch_0600(t)
                made.append(t)
        except OSError as e:
            raise CertProblem(
                f"cannot write in the secrets dir: {e.strerror or type(e).__name__}"
            ) from None
        san = ",".join([*(f"DNS:{n}" for n in names), *(f"IP:{a}" for a in ips)])
        argv = ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"]
        cn = names[0] if len(names[0]) <= CN_MAX else FIXED_CN  # r1 minor (p27 G5 G)
        argv += ["-nodes", "-days", str(days), "-subj", f"/CN={cn}"]
        argv += ["-addext", f"subjectAltName={san}", "-keyout", str(tkey), "-out", str(tcrt)]
        _openssl(lr, argv)
        try:
            key_written = os.lstat(tkey).st_size > 0
        except OSError:
            key_written = False
        if not key_written or _exists(tcrt) is None or os.lstat(tcrt).st_size == 0:
            raise CertProblem("openssl failed (exit 0)")
        try:
            info = _read_crt(tcrt, decode_private=private_decode)
        except CertProblem as e:
            raise CertProblem(f"cannot verify the new certificate: {e.reason}") from None
        if (info.dns, info.ips) != (tuple(names), tuple(ips)):
            raise CertProblem(
                "cannot verify the new certificate: its names are not the ones asked for"
            )
        moved: list[tuple[Path, Path, int]] = []
        try:
            _fsync(tkey, 0o600)
            _fsync(tcrt, 0o644)
            for p, bak in baks:
                mode = stat.S_IMODE(os.lstat(p).st_mode)
                os.rename(p, bak)
                moved.append((p, bak, mode))
                _fsync(bak, 0o600)
            os.rename(tkey, key)
            made.remove(tkey)
            made.append(key)  # the new key, live: it goes if the certificate cannot follow
            os.rename(tcrt, crt)
            made.remove(tcrt)
            made.remove(key)
        except OSError as e:
            # r1 minor (p27 G5 G): the old pair goes back before the error, so a failed rename
            # never leaves a new key with no certificate, or no pair at all
            for p, bak, mode in reversed(moved):
                with suppress(OSError):
                    os.rename(bak, p)
                    if p in made:
                        made.remove(p)  # the old one is back in its place: keep it
                    os.chmod(p, mode)  # fix round 1: its own mode, not the backup's 0600
            raise CertProblem(
                f"cannot write the certificate files: {e.strerror or type(e).__name__}"
            ) from None
    finally:
        for t in made:
            try:
                os.unlink(t)
            except OSError:
                pass
    try:  # the pair is live: a failed directory sync is ignored
        dfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass
    return info
