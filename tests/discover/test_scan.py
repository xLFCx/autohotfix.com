# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Probe, host keys, neighbour MACs (decision 0052 rules 2, 3, 5, 7)."""

import base64
import hashlib
import json
import struct
import threading

import pytest

from autohotfix.discover import scan
from autohotfix.localrun import FakeLocalRunner
from autohotfix.target.runner import Result


class FakeSock:
    def __init__(self, data=b"", exc=None):
        self.data, self.exc, self.closed, self.timeouts = data, exc, False, []

    def settimeout(self, t):
        self.timeouts.append(t)

    def recv(self, n):
        if self.exc:
            raise self.exc
        out, self.data = self.data[:n], self.data[n:]
        return out

    def close(self):
        self.closed = True


def test_probe_reads_banner_and_closes_socket():
    s = FakeSock(b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n")
    got = scan.probe_all(["192.0.2.5"], lambda a, p, t: s)["192.0.2.5"]
    assert (got.open, got.ssh, got.banner.os_guess) == (True, True, "debian-12")
    assert s.closed


def test_read_timeout_is_open_not_ssh():
    s = FakeSock(exc=TimeoutError("t"))
    got = scan.probe_all(["192.0.2.5"], lambda a, p, t: s)["192.0.2.5"]
    assert (got.open, got.ssh, got.banner) == (True, False, None)
    assert "no identification line" in got.why
    assert s.closed


def test_open_with_garbage_and_closed_port():
    def connect(a, p, t):
        if a.endswith(".6"):
            raise ConnectionRefusedError()
        return FakeSock(b"HTTP/1.1 400\r\n")

    r = scan.probe_all(["192.0.2.5", "192.0.2.6"], connect)
    assert (r["192.0.2.5"].open, r["192.0.2.5"].ssh) == (True, False)
    assert r["192.0.2.5"].why
    assert (r["192.0.2.6"].open, r["192.0.2.6"].ssh) == (False, False)
    assert "ConnectionRefusedError" in r["192.0.2.6"].why


def test_one_address_error_never_fails_the_scan():
    def connect(a, p, t):
        if a.endswith(".6"):
            raise RuntimeError("boom")
        return FakeSock(b"SSH-2.0-x\r\n")

    r = scan.probe_all(["192.0.2.5", "192.0.2.6"], connect)
    assert r["192.0.2.5"].ssh and not r["192.0.2.6"].open


def test_probe_uses_port_22_and_connect_timeout_and_bounded_workers():
    seen, live, peak, lock = [], [0], [0], threading.Lock()

    def connect(a, p, t):
        with lock:
            seen.append((p, t))
            live[0] += 1
            peak[0] = max(peak[0], live[0])
        try:
            return FakeSock(b"SSH-2.0-x\r\n")
        finally:
            with lock:
                live[0] -= 1

    addrs = [f"192.0.2.{i}" for i in range(1, 41)]
    scan.probe_all(addrs, connect, workers=4)
    assert set(seen) == {(22, 1.5)} and peak[0] <= 4


def test_overlong_line_without_newline_is_refused():
    s = FakeSock(b"SSH-2.0-" + b"A" * 400)
    got = scan.probe_all(["192.0.2.5"], lambda a, p, t: s)["192.0.2.5"]
    assert got.open and not got.ssh and "255" in got.why


# a fixed, made-up ed25519 key: wire format = string "ssh-ed25519" + string(32 bytes)
_BLOB = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes(range(1, 33))
_B64 = base64.b64encode(_BLOB).decode()
_ARGV = ["ssh-keyscan", "-T", "5", "-t", "ed25519,ecdsa,rsa", "-p", "22", "--", "192.0.2.5"]


def test_key_fingerprint_matches_openssh_form():
    """decision 0052 r3: SHA256:<base64 no padding> of the key blob."""
    want = "SHA256:" + base64.b64encode(hashlib.sha256(_BLOB).digest()).decode().rstrip("=")
    out = f"# 192.0.2.5:22 SSH-2.0-x\n192.0.2.5 ssh-ed25519 {_B64}\n".encode()
    lr = FakeLocalRunner([(_ARGV, Result(0, out, b""))])
    keys = scan.host_keys(lr, "192.0.2.5")
    lr.assert_done()
    assert keys == (scan.HostKey("ssh-ed25519", want),)
    assert not want.endswith("=") and want.startswith("SHA256:")


def test_keyscan_ignores_junk_lines():
    out = f"# c\nbad line\n192.0.2.5 ssh-rsa !!!notb64\n192.0.2.5 ssh-ed25519 {_B64}\n".encode()
    lr = FakeLocalRunner([(_ARGV, Result(0, out, b""))])
    assert len(scan.host_keys(lr, "192.0.2.5")) == 1


def test_keyscan_missing_is_did_not_run():
    lr = FakeLocalRunner([(_ARGV, Result(127, b"", b"ssh-keyscan: command not found"))])
    with pytest.raises(scan.DidNotRun):
        scan.host_keys(lr, "192.0.2.5")


def test_keyscan_host_failure_is_empty_and_bad_addr_refused():
    lr = FakeLocalRunner([(_ARGV, Result(124, b"", b"", timed_out=True))])
    assert scan.host_keys(lr, "192.0.2.5") == ()
    with pytest.raises(ValueError):
        scan.host_keys(FakeLocalRunner([]), "-oProxyCommand=x")


def test_neighbour_macs():
    doc = [
        {"dst": "192.0.2.5", "lladdr": "02:00:00:AA:BB:CC", "state": ["REACHABLE"]},
        {"dst": "192.0.2.6", "state": ["FAILED"]},
        {"dst": "192.0.2.7", "lladdr": "02:00:00:00:00:07", "state": ["FAILED"]},
        {"dst": "2001:db8::1", "lladdr": "02:00:00:00:00:09", "state": ["STALE"]},
    ]
    lr = FakeLocalRunner([(["ip", "-j", "neigh"], Result(0, json.dumps(doc).encode(), b""))])
    assert scan.neighbour_macs(lr) == {"192.0.2.5": "02:00:00:aa:bb:cc"}


def test_neighbour_missing_ip_is_did_not_run():
    lr = FakeLocalRunner([(["ip", "-j", "neigh"], Result(127, b"", b""))])
    with pytest.raises(scan.DidNotRun):
        scan.neighbour_macs(lr)


_DEB = b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"


def test_banner_with_coalesced_binary_tail_is_still_ssh():
    s = FakeSock(_DEB + b"\r\n" + b"\x00\x00\x01\xcc\x06\x14" + b"\xff" * 100)
    got = scan.probe_all(["192.0.2.5"], lambda a, p, t: s)["192.0.2.5"]
    assert got.ssh and got.banner.os_guess == "debian-12"


def test_banner_with_a_second_line_keeps_only_the_first():
    s = FakeSock(_DEB + b"\r\nSSH-2.0-x\r\n")
    got = scan.probe_all(["192.0.2.5"], lambda a, p, t: s)["192.0.2.5"]
    assert got.ssh and got.banner.comment == "Debian-2+deb12u3"


def test_newline_past_255_bytes_is_refused():
    s = FakeSock(b"SSH-2.0-" + b"A" * 300 + b"\r\n")
    got = scan.probe_all(["192.0.2.5"], lambda a, p, t: s)["192.0.2.5"]
    assert got.open and not got.ssh


def test_read_uses_an_overall_deadline():
    s = FakeSock(_DEB + b"\r\n")
    scan.probe_all(["192.0.2.5"], lambda a, p, t: s, read_timeout=3.0)
    assert s.timeouts and 0 < s.timeouts[0] <= 3.0


def test_slow_drip_is_cut_off_by_the_deadline(monkeypatch):
    now = [0.0]
    monkeypatch.setattr(scan.time, "monotonic", lambda: now[0])

    class Drip(FakeSock):
        def recv(self, n):
            now[0] += 1.0
            return b"S"

    got = scan.probe_all(["192.0.2.5"], lambda a, p, t: Drip(), read_timeout=3.0)["192.0.2.5"]
    assert got.open and not got.ssh and "no identification line" in got.why


def _blob(kind: bytes) -> bytes:
    return struct.pack(">I", len(kind)) + kind + b"\x00\x00\x00\x04abcd"


def _keyscan(lines: str, rc=0, **kw):
    return FakeLocalRunner([(_ARGV, Result(rc, lines.encode(), b"", **kw))])


def _line(typ: str, blob: bytes) -> str:
    return f"192.0.2.5 {typ} {base64.b64encode(blob).decode()}\n"


def test_host_keys_sorted_and_deduplicated():
    a, b = _line("ssh-rsa", _blob(b"ssh-rsa")), _line("ssh-ed25519", _blob(b"ssh-ed25519"))
    keys = scan.host_keys(_keyscan(a + b + a), "192.0.2.5")
    assert [k.type for k in keys] == ["ssh-ed25519", "ssh-rsa"]
    assert keys == tuple(sorted(keys, key=lambda k: (k.type, k.sha256)))


def test_host_keys_lenient_returns_empty_on_overflow_and_failures():
    good = _line("ssh-ed25519", _blob(b"ssh-ed25519"))
    assert scan.host_keys(_keyscan(good, overflow=True), "192.0.2.5") == ()
    assert scan.host_keys(_keyscan(good, rc=1), "192.0.2.5") == ()
    assert scan.host_keys(_keyscan("# only comments\n"), "192.0.2.5") == ()


@pytest.mark.parametrize(
    "kw",
    [
        {"lines": "", "rc": 124, "timed_out": True},
        {"lines": "", "rc": 1},
        {"lines": _line("ssh-ed25519", _blob(b"ssh-ed25519")), "overflow": True},
        {"lines": "# only comments\n"},
        {"lines": _line("ssh-rsa", _blob(b"ssh-ed25519"))},
        {"lines": _line("bad type!", _blob(b"bad type!"))},
    ],
)
def test_host_keys_strict_raises_did_not_run(kw):
    with pytest.raises(scan.DidNotRun):
        scan.host_keys(_keyscan(**kw), "192.0.2.5", strict=True)


def test_host_keys_strict_ok_when_keys_parse():
    good = _line("ssh-ed25519", _blob(b"ssh-ed25519"))
    assert len(scan.host_keys(_keyscan(good), "192.0.2.5", strict=True)) == 1


def test_host_keys_skips_type_mismatch_and_bad_type_when_lenient():
    mism = _line("ssh-rsa", _blob(b"ssh-ed25519"))
    bad = _line("bad type!", _blob(b"bad type!"))
    good = _line("ssh-ed25519", _blob(b"ssh-ed25519"))
    keys = scan.host_keys(_keyscan(mism + bad + good), "192.0.2.5")
    assert [k.type for k in keys] == ["ssh-ed25519"]


def test_neighbour_malformed_entry_is_skipped_not_fatal():
    doc = [
        {"dst": "not-an-ip", "lladdr": "02:00:00:00:00:01", "state": ["REACHABLE"]},
        {"dst": "192.0.2.8", "lladdr": "zz", "state": ["REACHABLE"]},
        {"dst": 5, "lladdr": "02:00:00:00:00:03"},
        "junk",
        {"dst": "192.0.2.5", "lladdr": "02:00:00:AA:BB:CC", "state": ["REACHABLE"]},
    ]
    lr = FakeLocalRunner([(["ip", "-j", "neigh"], Result(0, json.dumps(doc).encode(), b""))])
    assert scan.neighbour_macs(lr) == {"192.0.2.5": "02:00:00:aa:bb:cc"}


def test_host_key_lines_strict_returns_known_hosts_lines():
    """decision 0053 r2: the import pins a key from the re-scan's own line."""
    a, b = _line("ssh-rsa", _blob(b"ssh-rsa")), _line("ssh-ed25519", _blob(b"ssh-ed25519"))
    got = scan.host_key_lines(_keyscan("# c\n" + a + b + a), "192.0.2.5")
    assert [k.type for k, _ in got] == ["ssh-ed25519", "ssh-rsa"]
    assert [ln + "\n" for _, ln in got] == [b, a]
    assert got[0][0].sha256 == scan.fingerprint(_blob(b"ssh-ed25519"))


@pytest.mark.parametrize(
    "kw",
    [
        {"lines": "", "rc": 124, "timed_out": True},
        {"lines": "# only comments\n"},
        {"lines": _line("ssh-rsa", _blob(b"ssh-ed25519"))},
    ],
)
def test_host_key_lines_is_always_strict(kw):
    with pytest.raises(scan.DidNotRun):
        scan.host_key_lines(_keyscan(**kw), "192.0.2.5")
