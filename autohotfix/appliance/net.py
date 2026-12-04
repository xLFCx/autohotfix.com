# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""DHCP / static IPv4 for the appliance console (decision 0078 r6).

ifupdown-ng on Alpine: `/etc/network/interfaces`, `ifup`/`ifdown`; static DNS goes to
`/etc/resolv.conf`. A bad static setting is refused with a one-line reason before anything is
written; a failed `ifup` puts the previous files back.
"""

from __future__ import annotations

import ipaddress
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol

from autohotfix.board.tls import CertProblem, _global_v6
from autohotfix.discover.cidr import own_addresses
from autohotfix.discover.scan import DidNotRun
from autohotfix.localrun import LocalRunner

IFACE = "eth0"


class NetProblem(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Static:
    address: str
    prefix: int
    gateway: str
    dns: tuple[str, ...]


def _v4(text: str, field: str) -> ipaddress.IPv4Address:
    try:
        return ipaddress.IPv4Address(str(text).strip())
    except ValueError:
        raise NetProblem(f"not an IPv4 address: {field}") from None


def check_static(
    address: str, prefix: int, gateway: str, dns: tuple[str, ...] | list[str]
) -> Static:
    addr = _v4(address, "address")
    gw = _v4(gateway, "gateway")
    servers = [_v4(d, "dns") for d in dns]
    if isinstance(prefix, bool) or not isinstance(prefix, int) or not 8 <= prefix <= 30:
        raise NetProblem("prefix must be 8..30")
    network = ipaddress.IPv4Network(f"{addr}/{prefix}", strict=False)
    if addr in (network.network_address, network.broadcast_address):
        raise NetProblem("address is the network or broadcast address")
    if gw not in network or gw in (network.network_address, network.broadcast_address):
        raise NetProblem(f"gateway is not inside {network.network_address}/{prefix}")
    if not 1 <= len(servers) <= 2:
        raise NetProblem("one or two DNS servers")
    return Static(str(addr), prefix, str(gw), tuple(str(s) for s in servers))


def render_interfaces(mode: Literal["dhcp"] | Static, iface: str = IFACE) -> str:
    head = f"auto lo\niface lo inet loopback\n\nauto {iface}\n"
    if mode == "dhcp":
        return head + f"iface {iface} inet dhcp\n"
    return head + (
        f"iface {iface} inet static\n\taddress {mode.address}/{mode.prefix}\n\tgateway {mode.gateway}\n"
    )


def render_resolv(static: Static) -> str:
    return "".join(f"nameserver {d}\n" for d in static.dns)


def _write_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    dfd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def _read_prev(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


def _restore(path: Path, prev: bytes | None) -> None:
    if prev is None:
        path.unlink(missing_ok=True)
    else:
        _write_atomic(path, prev)


def _bounce(lr: LocalRunner):
    lr.run(["ifdown", IFACE], timeout=30.0)
    return lr.run(["ifup", IFACE], timeout=60.0)


def apply(mode: Literal["dhcp"] | Static, lr: LocalRunner, etc: Path = Path("/etc")) -> None:
    ifaces = etc / "network" / "interfaces"
    resolv = etc / "resolv.conf"
    prev_if, prev_res = _read_prev(ifaces), _read_prev(resolv)
    try:
        _write_atomic(ifaces, render_interfaces(mode).encode())
        if mode != "dhcp":
            _write_atomic(resolv, render_resolv(mode).encode())
    except OSError:
        _restore(ifaces, prev_if)
        _restore(resolv, prev_res)
        raise NetProblem(
            "could not write the network settings; previous settings restored"
        ) from None
    r = _bounce(lr)
    if r.rc != 0 or r.timed_out:
        _restore(ifaces, prev_if)
        _restore(resolv, prev_res)
        _bounce(lr)
        raise NetProblem(f"could not bring {IFACE} up; previous settings restored")


def _mode(ifaces: Path) -> str:
    try:
        text = ifaces.read_text()
    except (OSError, UnicodeDecodeError):
        return "dhcp"
    for line in text.splitlines():
        if re.match(rf"\s*iface\s+{IFACE}\s+inet\s+static\b", line):
            return "static"
    return "dhcp"


def current(lr: LocalRunner, etc: Path = Path("/etc")) -> dict:
    try:
        v4 = [str(ip) for ip, _ in own_addresses(lr)]
    except DidNotRun:
        v4 = []
    try:
        v6 = _global_v6(lr)
    except CertProblem:
        v6 = []
    return {"mode": _mode(etc / "network" / "interfaces"), "v4": v4, "v6": v6, "iface": IFACE}


class Clock(Protocol):
    def monotonic(self) -> float: ...
    def sleep(self, s: float) -> None: ...


def wait_for_address(lr: LocalRunner, timeout_s: float = 60, clock: Clock = time) -> bool:
    """True once an IPv4 address shows up, False after `timeout_s` without one."""
    deadline = clock.monotonic() + timeout_s
    while True:
        if current(lr, etc=Path("/nonexistent"))["v4"]:
            return True
        if clock.monotonic() >= deadline:
            return False
        clock.sleep(1.0)
