# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`discover.run.run_scan`: the CLI's scan-and-store with a stop check (decision 0076 r6)."""

from __future__ import annotations

import base64
from dataclasses import replace

import pytest

from autohotfix.discover import run as drun
from autohotfix.localrun import FakeLocalRunner
from autohotfix.state import discovered
from autohotfix.state.init import init_state
from autohotfix.state.store import Store
from autohotfix.target.runner import Result
from tests.test_cli_discover import FakeSock

_BLOB = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes(range(1, 33))
_BANNER = b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n"
_SSH = ("192.0.2.5", "192.0.2.6")


def _connect(addr, port, timeout):
    if addr in _SSH:
        return FakeSock(_BANNER)
    raise ConnectionRefusedError()


def _scan_argv(addr):
    return ["ssh-keyscan", "-T", "5", "-t", "ed25519,ecdsa,rsa", "-p", "22", "--", addr]


def _scan_out(addr):
    return (addr + " ssh-ed25519 " + base64.b64encode(_BLOB).decode() + "\n").encode()


@pytest.fixture
def store(tmp_path):
    p = tmp_path / "state.db"
    init_state(p, "test", tmp_path / "cfg")
    s = Store(p)
    yield s
    s.close()


def _runs(store):
    return [r for r in store.ledger() if r.kind == "discover_run"]


def _answers(*values):
    it = iter(values)
    calls: list[bool] = []

    def keep_going():
        v = next(it)
        calls.append(v)
        return v

    return keep_going, calls


def test_stop_before_scan_is_did_not_run(store):
    lr = FakeLocalRunner([])  # nothing may run
    keep_going, calls = _answers(False)
    code, ctx, rows = drun.run_scan(store, ["192.0.2.4/30"], False, lr, _connect, keep_going)
    assert (code, rows, calls) == (2, [], [False])
    assert discovered.all(store) == [] and lr.calls == []
    (run,) = _runs(store)
    assert run.payload["outcome"] == "did_not_run"
    assert run.payload["reason"] == "stopped before the scan"
    assert "skipped" not in run.payload and "skipped" not in ctx


def test_stop_after_probes_keeps_rows(store):
    lr = FakeLocalRunner(
        [
            (_scan_argv("192.0.2.5"), Result(0, _scan_out("192.0.2.5"), b"")),
            (["ip", "-j", "neigh"], Result(0, b"[]", b"")),
        ]
    )
    keep_going, calls = _answers(True, True, False)
    code, ctx, rows = drun.run_scan(store, ["192.0.2.4/30"], False, lr, _connect, keep_going)
    lr.assert_done()
    assert code == 0 and calls == [True, True, False]
    assert ctx["skipped"] == 1 and ctx["ssh_hosts"] == 2 and ctx["addresses"] == 2
    assert [r.addr for r in rows] == ["192.0.2.5", "192.0.2.6"]
    first, second = (discovered.get(store, a) for a in _SSH)
    assert len(first.host_keys) == 1 and first.why == ""
    assert second.host_keys == () and second.why.endswith(drun.SKIPPED_WHY)
    (run,) = _runs(store)
    assert run.payload["outcome"] == "ok" and run.payload["skipped"] == 1


def test_skipped_why_joins_an_existing_probe_why(store, monkeypatch):
    lr = FakeLocalRunner([(["ip", "-j", "neigh"], Result(0, b"[]", b""))])
    real = drun._scan.probe_all

    def probe_all(addrs, connect):
        out = real(addrs, connect)
        return {a: replace(p, why="banner odd") if p.ssh else p for a, p in out.items()}

    monkeypatch.setattr(drun._scan, "probe_all", probe_all)
    keep_going, _ = _answers(True, False, False)
    code, ctx, _ = drun.run_scan(store, ["192.0.2.4/30"], False, lr, _connect, keep_going)
    assert code == 0 and ctx["skipped"] == 2
    assert discovered.get(store, "192.0.2.5").why == "banner odd; " + drun.SKIPPED_WHY


def test_default_keep_going_has_no_skipped_key(store):
    lr = FakeLocalRunner(
        [
            (_scan_argv("192.0.2.5"), Result(0, _scan_out("192.0.2.5"), b"")),
            (_scan_argv("192.0.2.6"), Result(0, _scan_out("192.0.2.6"), b"")),
            (["ip", "-j", "neigh"], Result(0, b"[]", b"")),
        ]
    )
    code, ctx, rows = drun.run_scan(store, ["192.0.2.4/30"], False, lr, _connect)
    assert code == 0 and "skipped" not in ctx and len(rows) == 2
    assert list(ctx) == ["cidrs", "own", "addresses", "ssh_hosts"]
    (run,) = _runs(store)
    assert run.payload == {
        "cidrs": ["192.0.2.4/30"],
        "own": [],
        "addresses": 2,
        "ssh_hosts": 2,
        "outcome": "ok",
    }
