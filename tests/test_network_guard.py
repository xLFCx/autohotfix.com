# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The suite's socket guard (decision 0041)."""

from __future__ import annotations

import socket

import pytest


def test_guard_refuses_public_connect():
    """decision 0041: a connect to a non-loopback address is refused and names the address."""
    with pytest.raises(AssertionError, match=r"network: .*192\.0\.2\.1"):
        socket.create_connection(("192.0.2.1", 80), timeout=1)


def test_guard_refuses_dns_name():
    """decision 0041: a DNS lookup of a name is refused."""
    with pytest.raises(AssertionError, match=r"network: .*ntfy\.example"):
        socket.getaddrinfo("ntfy.example", 443)


def test_guard_allows_loopback_server():
    """decision 0041: a loopback listener still accepts a connect."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        with socket.create_connection(srv.getsockname(), timeout=2) as c:
            conn, _ = srv.accept()
            conn.close()
            assert c.getpeername()[0] == "127.0.0.1"


def test_guard_allows_unix_socket(tmp_path):
    """decision 0041: AF_UNIX is not network."""
    path = str(tmp_path / "s")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv:
        srv.bind(path)
        srv.listen(1)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
            c.connect(path)


def test_guard_allows_ip_literal_and_localhost_lookup():
    """decision 0041: resolving an IP literal or `localhost` is not a DNS lookup of a name."""
    assert socket.getaddrinfo("127.0.0.1", 0)
    assert socket.getaddrinfo("localhost", 0)
