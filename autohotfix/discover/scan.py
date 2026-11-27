# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Bounded SSH probe, host keys and neighbour MACs (decision 0052 rules 2, 3, 5).

Nothing here authenticates or writes. The socket connector is always injected:
only production code passes socket.create_connection.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import json
import re
import socket
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from autohotfix.discover import banner as _banner
from autohotfix.localrun import LocalRunner

KEY_TYPES = "ed25519,ecdsa,rsa"


class DidNotRun(Exception):
    """A local tool is missing or failed: the scan did not run (never "no hosts")."""


@dataclass(frozen=True)
class Probe:
    open: bool
    ssh: bool
    banner: _banner.Banner | None
    why: str = ""


@dataclass(frozen=True)
class HostKey:
    type: str
    sha256: str


def _read_line(sock: socket.socket, read_timeout: float) -> bytes:
    """Read up to one line, at most MAX_LINE+1 bytes, within read_timeout overall."""
    deadline = time.monotonic() + read_timeout
    buf = b""
    while b"\n" not in buf and len(buf) <= _banner.MAX_LINE:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        sock.settimeout(left)
        chunk = sock.recv(_banner.MAX_LINE + 1 - len(buf))
        if not chunk:
            break
        buf += chunk
    nl = buf.find(b"\n")
    return buf if nl < 0 else buf[: nl + 1]  # anything after the line is not ours


def probe_one(
    addr: str,
    connect: Callable[[str, int, float], socket.socket],
    timeout: float,
    read_timeout: float,
) -> Probe:
    try:
        sock = connect(addr, 22, timeout)
    except OSError as e:
        return Probe(False, False, None, f"connect failed: {type(e).__name__}")
    except Exception as e:  # noqa: BLE001 - one address never fails the scan
        return Probe(False, False, None, f"probe error: {type(e).__name__}")
    try:
        try:
            line = _read_line(sock, read_timeout)
        except (TimeoutError, OSError) as e:
            why = f"no identification line within {read_timeout:g}s ({type(e).__name__})"
            return Probe(True, False, None, why)
        if not line:
            return Probe(True, False, None, "connection closed without an identification line")
        b = _banner.parse(line)
        return Probe(True, b.ok, b, "" if b.ok else b.why)
    finally:
        try:
            sock.close()
        except OSError:
            pass


def probe_all(
    addrs: list[str],
    connect: Callable[[str, int, float], socket.socket],
    workers: int = 64,
    timeout: float = 1.5,
    read_timeout: float = 3.0,
) -> dict[str, Probe]:
    with ThreadPoolExecutor(max_workers=workers) as ex:
        results = list(ex.map(lambda a: probe_one(a, connect, timeout, read_timeout), addrs))
    return dict(zip(addrs, results, strict=True))


def fingerprint(blob: bytes) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$")
_TYPE_RE = re.compile(r"^[a-z0-9@._-]{1,64}$")


def _blob_type(blob: bytes) -> str | None:
    """The key type string a wire-format blob starts with, or None if malformed."""
    if len(blob) < 4:
        return None
    n = int.from_bytes(blob[:4], "big")
    if n > 64 or len(blob) < 4 + n:
        return None
    try:
        return blob[4 : 4 + n].decode("ascii")
    except UnicodeDecodeError:
        return None


def host_keys(lr: LocalRunner, addr: str, strict: bool = False) -> tuple[HostKey, ...]:
    """Host keys of addr, sorted by (type, sha256) and de-duplicated.

    Lenient (discovery): a failed or empty scan is ``()``. Strict (re-scan before an
    import): anything but a clean run with at least one valid key raises DidNotRun,
    so an empty result can never read as "the keys match".
    """
    return host_keys_why(lr, addr, strict)[0]


def host_keys_why(
    lr: LocalRunner, addr: str, strict: bool = False
) -> tuple[tuple[HostKey, ...], str]:
    """``host_keys`` plus why a lenient scan has no keys ('' after a clean run with keys), so
    a failed scan is stored as one, never as a complete "no keys" result (Minor 8)."""
    pairs, why = _scan(lr, addr, strict)
    return tuple(k for k, _ in pairs), why


def host_key_lines(lr: LocalRunner, addr: str) -> tuple[tuple[HostKey, str], ...]:
    """Strict re-scan: each key with its known_hosts line ``<addr> <type> <base64>``, sorted."""
    return _scan(lr, addr, True)[0]


def _scan(lr: LocalRunner, addr: str, strict: bool) -> tuple[tuple[tuple[HostKey, str], ...], str]:
    ipaddress.IPv4Address(addr)  # validates the shape before it goes into argv
    r = lr.run(["ssh-keyscan", "-T", "5", "-t", KEY_TYPES, "-p", "22", "--", addr], timeout=20.0)
    if r.rc == 127:
        raise DidNotRun("ssh-keyscan is not installed")
    if r.rc != 0 or r.timed_out or r.overflow:
        why = "timed out" if r.timed_out else "output overflow" if r.overflow else f"rc {r.rc}"
        if strict:
            raise DidNotRun(f"ssh-keyscan did not complete: {why}")
        return (), f"ssh-keyscan did not complete: {why}"  # a host-level fact, not a scan failure
    keys: dict[HostKey, str] = {}
    for raw in r.stdout.decode("ascii", "replace").splitlines():
        parts = raw.split()
        if len(parts) < 3 or parts[0].startswith("#"):
            continue
        try:
            blob = base64.b64decode(parts[2], validate=True)
        except (binascii.Error, ValueError):
            blob = b""
        if not _TYPE_RE.fullmatch(parts[1]) or _blob_type(blob) != parts[1]:
            if strict:
                raise DidNotRun("ssh-keyscan returned a malformed key line")
            continue
        # The line is rebuilt from the validated parts, never copied from the host's output.
        line = f"{addr} {parts[1]} {base64.b64encode(blob).decode()}"
        keys.setdefault(HostKey(parts[1], fingerprint(blob)), line)
    if strict and not keys:
        raise DidNotRun("ssh-keyscan returned no host keys")
    why = "" if keys else "ssh-keyscan returned no valid host keys"
    return tuple(sorted(keys.items(), key=lambda kv: (kv[0].type, kv[0].sha256))), why


def neighbour_macs(lr: LocalRunner) -> dict[str, str]:
    r = lr.run(["ip", "-j", "neigh"], timeout=10.0)
    if r.rc != 0 or r.timed_out or r.overflow:
        raise DidNotRun(f"ip -j neigh failed (rc {r.rc})")
    try:
        entries = json.loads(r.stdout)
        out: dict[str, str] = {}
        for e in entries:
            try:
                mac, dst = e.get("lladdr"), e.get("dst")
                if not mac or not dst or {"FAILED", "INCOMPLETE"} & set(e.get("state", [])):
                    continue
                if not (isinstance(dst, str) and isinstance(mac, str) and _MAC_RE.fullmatch(mac)):
                    continue
                out[str(ipaddress.IPv4Address(dst))] = mac.lower()
            except (ValueError, TypeError, AttributeError):
                continue  # one malformed entry never hides the rest of the table
        return out
    except (ValueError, TypeError) as e:
        raise DidNotRun(f"ip -j neigh output unreadable: {type(e).__name__}") from None
