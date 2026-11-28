# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Observe probes (decision 0056 r3)."""

from autohotfix.observe import probes
from autohotfix.target.runner import FakeRunner, Result, TargetUnreachable

LISTEN = ["ss", "-Htln"]
EST = ["ss", "-Htn", "state", "established"]


def _ok(text):
    return Result(0, text.encode(), b"", False, False)


def _ss(listen, est):
    return FakeRunner([(LISTEN, None, _ok(listen)), (EST, None, _ok(est))])


def test_load_per_core():
    """decision 0056: load1 divided by online cores."""
    r = FakeRunner(
        [
            (["cat", "/proc/loadavg"], None, _ok("1.50 0.80 0.60 1/123 4567\n")),
            (["getconf", "_NPROCESSORS_ONLN"], None, _ok("4\n")),
        ]
    )
    s = probes.load(r)
    r.assert_done()
    assert s.ok and s.data == 0.375
    assert all(c.timeout == 20.0 for c in r.calls)


def test_load_zero_cores_fails():
    """decision 0056: zero cores is did-not-run."""
    r = FakeRunner(
        [
            (["cat", "/proc/loadavg"], None, _ok("1.0 1 1 1/1 1\n")),
            (["getconf", "_NPROCESSORS_ONLN"], None, _ok("0\n")),
        ]
    )
    assert not probes.load(r).ok


def test_connections_counts_only_listening_ports():
    """decision 0056 r3: established counted per listening port only."""
    listen = (
        "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"
        "LISTEN 0 128 [::]:443 [::]:*\n"
        "LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*\n"
    )
    est = (
        "0 0 192.0.2.10:443 198.51.100.1:5000\n"
        "0 0 192.0.2.10:443 198.51.100.2:5001\n"
        "0 0 192.0.2.10:22 203.0.113.9:5002\n"
        "0 0 192.0.2.10:51234 203.0.113.9:443\n"
    )
    s = probes.connections(_ss(listen, est))
    assert s.ok and s.data == {"22": 1, "443": 2, "53": 0}


def test_connections_ipv6_brackets():
    """decision 0056 r3: bracketed and mapped addresses parse."""
    listen = "LISTEN 0 1 [::ffff:192.0.2.5]:443 [::]:*\nLISTEN 0 1 *:80 *:*\n"
    est = "0 0 [::ffff:192.0.2.5]:443 [::ffff:198.51.100.3]:4000\n"
    s = probes.connections(_ss(listen, est))
    assert s.ok and s.data == {"443": 1, "80": 0}


def test_connections_error_never_quotes_line():
    """decision 0056 r3: a malformed line fails without quoting it."""
    s = probes.connections(_ss("LISTEN 0 1 0.0.0.0:22 0.0.0.0:*\n", "garbage 198.51.100.77\n"))
    assert not s.ok and "unparseable ss line" in s.why
    assert "198.51.100.77" not in s.why and "garbage" not in s.why


def test_sessions_counts_lines():
    """decision 0056 r3: sessions are a count; names are dropped."""
    r = FakeRunner(
        [(["who"], None, _ok("alice pts/0 2026-11-27 10:00 (198.51.100.4)\nbob tty1 x\n"))]
    )
    s = probes.sessions(r)
    assert s.ok and s.data == 2


def test_ss_missing_fails_section():
    """decision 0056: ss absent (rc 127) is did-not-run."""
    r = FakeRunner([(LISTEN, None, Result(127, b"", b"", False, False))])
    s = probes.connections(r)
    assert not s.ok and "rc 127" in s.why
    r2 = FakeRunner([(["who"], None, TargetUnreachable("web1.example", "refused"))])
    assert not probes.sessions(r2).ok


def test_no_listening_ports_fails_the_section():
    """plan 9 final review: `ss -Htln` rc 0 with no listening port is not "zero connections"
    (sshd alone listens): the section fails with a fixed why, and nothing is folded."""
    r = FakeRunner([(LISTEN, None, _ok(""))])
    s = probes.connections(r)
    r.assert_done()
    assert not s.ok and s.why == probes.NO_LISTEN and s.data is None
