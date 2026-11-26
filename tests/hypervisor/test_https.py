# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Pinned HTTPS with a scripted connection: no socket is opened (decision 0050)."""

import hashlib

import pytest

from autohotfix.hypervisor.base import HvFailed
from autohotfix.hypervisor.https import CertMismatch, PinnedHttps

DER = b"fake-der-certificate"
PIN = hashlib.sha256(DER).digest()


class FakeConn:
    def __init__(self, der=DER, resp=(200, {}, b"{}"), exc=None):
        self.der, self.resp, self.exc = der, resp, exc
        self.requests, self.closed = [], False

    def peer_der(self):
        return self.der

    def request(self, method, path, headers, body):
        self.requests.append((method, path, headers, body))
        if self.exc:
            raise self.exc
        return self.resp

    def close(self):
        self.closed = True


def make(conn, kind="proxmox"):
    return PinnedHttps("pve1.example", 8006, PIN, connect=lambda h, p, t: conn, kind=kind)


def test_fingerprint_mismatch_sends_no_request():
    c = FakeConn(der=b"other")
    with pytest.raises(CertMismatch) as e:
        make(c).request("GET", "/x", {}, None)
    assert str(e.value) == "proxmox certificate does not match the pinned fingerprint"
    assert c.requests == [] and c.closed


def test_match_sends_request_and_closes():
    c = FakeConn()
    assert make(c).request("GET", "/x", {"A": "b"}, None) == (200, {}, b"{}")
    assert c.requests == [("GET", "/x", {"A": "b"}, None)] and c.closed


def test_vmware_kind_in_message():
    with pytest.raises(CertMismatch, match="^vmware certificate"):
        make(FakeConn(der=b"x"), kind="vmware").request("GET", "/", {}, None)


def test_timeout_is_hvfailed():
    c = FakeConn(exc=TimeoutError("secret-ish"))
    with pytest.raises(HvFailed, match="timed out") as e:
        make(c).request("GET", "/", {}, None)
    assert "secret-ish" not in str(e.value) and c.closed


def test_connect_failure_is_hvfailed():
    def boom(h, p, t):
        raise ConnectionRefusedError("no")

    with pytest.raises(HvFailed, match="ConnectionRefusedError"):
        PinnedHttps("pve1.example", 8006, PIN, connect=boom, kind="proxmox").request(
            "GET", "/", {}, None
        )


def test_kind_is_required_and_validated():
    with pytest.raises(TypeError):
        PinnedHttps("h", 1, PIN)  # type: ignore[call-arg]
    with pytest.raises(ValueError):
        PinnedHttps("h", 1, PIN, kind="hyperv")


def test_non_latin1_header_is_wrapped_without_the_secret():
    import http.client

    secret = "sec\u20acret-value"

    class Real:
        def peer_der(self):
            return DER

        def request(self, method, path, headers, body):
            c = http.client.HTTPConnection("127.0.0.1")
            c.putrequest(method, path)
            for k, v in headers.items():
                c.putheader(k, v)  # raises UnicodeEncodeError holding the value
            raise AssertionError("unreachable")

        def close(self):
            pass

    with pytest.raises(HvFailed) as e:
        make(Real()).request("GET", "/", {"Authorization": f"PVEAPIToken=t={secret}"}, None)
    ex = e.value
    assert type(ex) is HvFailed and "UnicodeEncodeError" in str(ex)
    assert ex.__cause__ is None and ex.__context__ is None
    for blob in (str(ex), repr(ex), repr(ex.args)):
        assert secret not in blob and "\u20ac" not in blob
