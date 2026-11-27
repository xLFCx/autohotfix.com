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
    return buf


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


def host_keys(lr: LocalRunner, addr: str) -> tuple[HostKey, ...]:
    ipaddress.IPv4Address(addr)  # validates the shape before it goes into argv
    r = lr.run(["ssh-keyscan", "-T", "5", "-t", KEY_TYPES, "-p", "22", "--", addr], timeout=20.0)
    if r.rc == 127:
        raise DidNotRun("ssh-keyscan is not installed")
    if r.rc != 0 or r.timed_out:
        return ()  # one host's failure is a host-level fact, not a scan failure
    keys: list[HostKey] = []
    for raw in r.stdout.decode("ascii", "replace").splitlines():
        parts = raw.split()
        if len(parts) < 3 or parts[0].startswith("#"):
            continue
        try:
            blob = base64.b64decode(parts[2], validate=True)
        except (binascii.Error, ValueError):
            continue
        k = HostKey(parts[1], fingerprint(blob))
        if k not in keys:
            keys.append(k)
    return tuple(keys)


def neighbour_macs(lr: LocalRunner) -> dict[str, str]:
    r = lr.run(["ip", "-j", "neigh"], timeout=10.0)
    if r.rc != 0 or r.timed_out or r.overflow:
        raise DidNotRun(f"ip -j neigh failed (rc {r.rc})")
    try:
        entries = json.loads(r.stdout)
        out: dict[str, str] = {}
        for e in entries:
            mac, dst = e.get("lladdr"), e.get("dst")
            if not mac or not dst or {"FAILED", "INCOMPLETE"} & set(e.get("state", [])):
                continue
            if ipaddress.ip_address(dst).version == 4:
                out[dst] = mac.lower()
        return out
    except (ValueError, TypeError, AttributeError) as e:
        raise DidNotRun(f"ip -j neigh output unreadable: {type(e).__name__}") from None
