# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Certificate reader (decision 0074 r2, r4)."""

import hashlib
import ssl

import pytest

from autohotfix.hypervisor.cert import (
    CertUnreadable,
    colon_hex,
    read_fingerprint,
    split_url,
)

DER = b"\x30\x82fake-der"


class FakeConn:
    def __init__(self, der=DER):
        self.der, self.closed, self.requests = der, 0, []

    def peer_der(self):
        return self.der

    def request(self, *a):
        self.requests.append(a)
        raise AssertionError("request must not be called")

    def close(self):
        self.closed += 1


def test_read_fingerprint_is_sha256_of_der_and_sends_nothing():
    c = FakeConn()
    got = read_fingerprint("https://192.0.2.10:8006", lambda h, p, t: c)
    assert got == hashlib.sha256(DER).digest()
    assert c.requests == [] and c.closed == 1


def _raiser(exc):
    def connect(h, p, t):
        raise exc

    return connect


@pytest.mark.parametrize(
    "connect",
    [
        _raiser(ConnectionRefusedError("192.0.2.10")),
        _raiser(TimeoutError()),
        _raiser(ssl.SSLError("bad")),
        lambda h, p, t: FakeConn(b""),
    ],
)
def test_read_fingerprint_failures_share_one_text(connect):
    with pytest.raises(CertUnreadable) as ei:
        read_fingerprint("https://192.0.2.10", connect)
    e = ei.value
    assert str(e) == "could not read a certificate from that URL"
    assert e.__cause__ is None and e.__suppress_context__


def test_empty_der_conn_is_closed():
    c = FakeConn(b"")
    with pytest.raises(CertUnreadable):
        read_fingerprint("https://192.0.2.10", lambda h, p, t: c)
    assert c.closed == 1


def test_split_url_default_port_and_ipv6():
    assert split_url("https://192.0.2.10") == ("192.0.2.10", 443)
    assert split_url("https://192.0.2.10:8006") == ("192.0.2.10", 8006)
    assert split_url("https://[2001:db8::1]:8006") == ("2001:db8::1", 8006)


def test_colon_hex_uppercase_pairs():
    assert colon_hex(b"\xab\x01\xff") == "AB:01:FF"
