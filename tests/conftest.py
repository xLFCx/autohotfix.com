# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
import ipaddress
import socket
import urllib.request

import pytest


@pytest.fixture(autouse=True)
def _no_network(request, monkeypatch):
    """Every test except the `urllib`-marked UrllibFetcher unit tests must never open a URL."""
    if request.node.get_closest_marker("urllib"):
        return

    def boom(*a, **k):
        raise AssertionError("urllib.request.urlopen touched in a non-Urllib test")

    monkeypatch.setattr(urllib.request, "urlopen", boom)
    monkeypatch.setattr(urllib.request.OpenerDirector, "open", boom)


@pytest.fixture(autouse=True)
def _no_reread_wait(monkeypatch):
    """A read-only command sent again after a dropped connection: no real wait in tests."""
    monkeypatch.setattr("autohotfix.target.reread.RETRY_S", 0)


_LOOPBACK = {"127.0.0.1", "::1"}


@pytest.fixture(autouse=True)
def _no_sockets(monkeypatch):
    """decision 0041: no test connects off the machine or resolves a name (AF_UNIX is allowed)."""
    real_connect = socket.socket.connect
    real_connect_ex = socket.socket.connect_ex
    real_getaddrinfo = socket.getaddrinfo

    def _check(sock, address):
        if sock.family in (socket.AF_INET, socket.AF_INET6):
            host = address[0] if isinstance(address, tuple) else address
            if host not in _LOOPBACK:
                raise AssertionError(f"network: {host}")

    def connect(self, address):
        _check(self, address)
        return real_connect(self, address)

    def connect_ex(self, address):
        _check(self, address)
        return real_connect_ex(self, address)

    def getaddrinfo(host, *a, **k):
        if isinstance(host, bytes):
            host = host.decode("ascii", "replace")
        if host not in (None, "localhost") and not _is_ip_literal(host):
            raise AssertionError(f"network: {host}")
        return real_getaddrinfo(host, *a, **k)

    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "connect_ex", connect_ex)
    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return False
    return True


@pytest.fixture(autouse=True)
def _private_decode_dir(tmp_path_factory, monkeypatch):
    """root's strict certificate read decodes in /run/autohotfix-tls-decode on the appliance; a
    test never makes that directory on the machine running it."""
    from autohotfix.board import tls

    monkeypatch.setattr(tls, "PRIVATE_DECODE_DIR", tmp_path_factory.mktemp("run") / "tls-decode")
