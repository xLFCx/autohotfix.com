# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix discover` / `discovered list` (decision 0052 rules 5, 6, 7)."""

from __future__ import annotations

import base64
import json

import pytest

from autohotfix import _cli_discover, cli
from autohotfix.localrun import FakeLocalRunner
from autohotfix.state import discovered
from autohotfix.state.init import init_state
from autohotfix.state.store import Store
from autohotfix.target.runner import Result

_BLOB = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes(range(1, 33))
_SCAN = "192.0.2.5 ssh-ed25519 " + base64.b64encode(_BLOB).decode() + "\n"
_NEIGH = json.dumps(
    [{"dst": "192.0.2.5", "lladdr": "02:00:00:00:00:05", "state": ["REACHABLE"]}]
).encode()


class FakeSock:
    def __init__(self, data):
        self.data = data

    def settimeout(self, t):
        pass

    def recv(self, n):
        out, self.data = self.data[:n], self.data[n:]
        return out

    def close(self):
        pass


def _connect(addr, port, timeout):
    if addr == "192.0.2.5":
        return FakeSock(b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n")
    raise ConnectionRefusedError()


@pytest.fixture
def state(tmp_path):
    p = tmp_path / "state.db"
    init_state(p, "test", tmp_path / "cfg")  # `autohotfix init` (C1): no hand-seeded row
    s = Store(p)
    s.close()
    return p


def _wire(monkeypatch, lr, connect=_connect):
    monkeypatch.setattr(_cli_discover, "_make_localrunner", lambda: lr)
    monkeypatch.setattr(_cli_discover, "_make_connect", lambda: connect_adapter(connect))


def connect_adapter(fn):
    return lambda target, timeout: fn(target[0], target[1], timeout)


def _runs(state):
    s = Store(state)
    try:
        return [r for r in s.ledger() if r.kind == "discover_run"]
    finally:
        s.close()


def _ok_lr():
    scan_argv = ["ssh-keyscan", "-T", "5", "-t", "ed25519,ecdsa,rsa", "-p", "22", "--", "192.0.2.5"]
    return FakeLocalRunner(
        [
            (scan_argv, Result(0, _SCAN.encode(), b"")),
            (["ip", "-j", "neigh"], Result(0, _NEIGH, b"")),
        ]
    )


def test_discover_cli_prints_and_records(state, monkeypatch, capsys):
    lr = _ok_lr()
    _wire(monkeypatch, lr)
    code = cli.main(["discover", "--state", str(state), "--cidr", "192.0.2.4/30"])
    out, _ = capsys.readouterr()
    assert code == 0
    lines = out.strip().splitlines()
    assert len(lines) == 1 and lines[0].startswith("192.0.2.5 debian-12 supported=yes keys=SHA256:")
    assert "mac=02:00:00:00:00:05" in lines[0]
    lr.assert_done()
    s = Store(state)
    rows = discovered.all(s)
    s.close()
    assert [r.addr for r in rows] == ["192.0.2.5", "192.0.2.6"]
    assert rows[0].ssh and len(rows[0].host_keys) == 1
    assert not rows[1].ssh and "ConnectionRefusedError" in rows[1].why
    (run,) = _runs(state)
    assert run.payload["outcome"] == "ok"
    assert (run.payload["addresses"], run.payload["ssh_hosts"]) == (2, 1)
    assert run.payload["cidrs"] == ["192.0.2.4/30"]


def test_discover_json_and_list(state, monkeypatch, capsys):
    _wire(monkeypatch, _ok_lr())
    assert cli.main(["discover", "--state", str(state), "--cidr", "192.0.2.4/30", "--json"]) == 0
    got = json.loads(capsys.readouterr().out)
    assert got[0]["addr"] == "192.0.2.5" and got[0]["supported"] is True
    assert cli.main(["discovered", "list", "--state", str(state), "--json"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert [r["addr"] for r in listed] == ["192.0.2.5", "192.0.2.6"]
    assert cli.main(["discovered", "list", "--state", str(state)]) == 0
    assert "192.0.2.6" in capsys.readouterr().out


def test_discover_without_cidr_or_own_is_usage_error(state, capsys):
    assert cli.main(["discover", "--state", str(state)]) == 2
    err = capsys.readouterr().err
    assert "--cidr" in err and "--own-subnets" in err
    assert _runs(state) == []


def test_discover_over_limit_exit_2_and_no_rows(state, monkeypatch, capsys):
    lr = FakeLocalRunner([])
    _wire(monkeypatch, lr, lambda *a: pytest.fail("connected"))
    assert cli.main(["discover", "--state", str(state), "--cidr", "198.0.0.0/8"]) == 2
    s = Store(state)
    assert discovered.all(s) == []
    s.close()
    (run,) = _runs(state)
    assert run.payload["outcome"] == "did_not_run" and run.payload["reason"]
    assert "too large" in run.payload["reason"]


def test_discover_positive_control_zero_hosts_exit_0(state, monkeypatch, capsys):
    lr = FakeLocalRunner([(["ip", "-j", "neigh"], Result(0, b"[]", b""))])
    _wire(monkeypatch, lr, lambda a, p, t: (_ for _ in ()).throw(TimeoutError()))
    assert cli.main(["discover", "--state", str(state), "--cidr", "192.0.2.0/29"]) == 0
    assert capsys.readouterr().out == ""
    (run,) = _runs(state)
    assert (run.payload["addresses"], run.payload["ssh_hosts"]) == (6, 0)
    assert run.payload["outcome"] == "ok"


def test_discover_local_tool_failure_is_did_not_run(state, monkeypatch, capsys):
    scan_argv = ["ssh-keyscan", "-T", "5", "-t", "ed25519,ecdsa,rsa", "-p", "22", "--", "192.0.2.5"]
    lr = FakeLocalRunner([(scan_argv, Result(127, b"", b"not found"))])
    _wire(monkeypatch, lr)
    assert cli.main(["discover", "--state", str(state), "--cidr", "192.0.2.4/30"]) == 2
    s = Store(state)
    assert discovered.all(s) == []
    s.close()
    (run,) = _runs(state)
    assert run.payload["outcome"] == "did_not_run" and "ssh-keyscan" in run.payload["reason"]
    assert run.payload["addresses"] == 2


def test_discover_own_subnets_uses_ip_addr(state, monkeypatch, capsys):
    addr = json.dumps(
        [
            {
                "ifname": "eth0",
                "addr_info": [{"family": "inet", "local": "192.0.2.5", "prefixlen": 30}],
            }
        ]
    ).encode()
    scan_argv = ["ssh-keyscan", "-T", "5", "-t", "ed25519,ecdsa,rsa", "-p", "22", "--", "192.0.2.5"]
    lr = FakeLocalRunner(
        [
            (["ip", "-j", "-4", "addr"], Result(0, addr, b"")),
            (scan_argv, Result(0, _SCAN.encode(), b"")),
            (["ip", "-j", "neigh"], Result(0, _NEIGH, b"")),
        ]
    )
    _wire(monkeypatch, lr)
    assert cli.main(["discover", "--state", str(state), "--own-subnets"]) == 0
    lr.assert_done()
    assert _runs(state)[0].payload["own"] == ["192.0.2.4/30"]


def test_discover_refuses_a_state_that_is_not_ours(tmp_path, capsys):
    assert (
        cli.main(["discover", "--state", str(tmp_path / "nope.db"), "--cidr", "192.0.2.4/30"]) == 2
    )
    assert not (tmp_path / "nope.db").exists()


def _assert_did_not_run(state, capsys, why=""):
    s = Store(state)
    assert discovered.all(s) == []
    s.close()
    (run,) = _runs(state)
    assert run.payload["outcome"] == "did_not_run" and run.payload["reason"]
    assert why in run.payload["reason"]
    assert {"cidrs", "own", "addresses"} <= run.payload.keys()


_ADDR_ARGV = ["ip", "-j", "-4", "addr"]
_NEIGH_ARGV = ["ip", "-j", "neigh"]


@pytest.mark.parametrize(
    "args,script,why",
    [
        (["--cidr", "not-a-cidr"], [], "bad CIDR"),
        (["--cidr", "2001:db8::/64"], [], "IPv6"),
        (["--own-subnets"], [(_ADDR_ARGV, Result(1, b"", b"boom"))], "ip -j -4 addr failed"),
        (
            ["--cidr", "192.0.2.8/30"],
            [(_NEIGH_ARGV, Result(1, b"", b"boom"))],
            "ip -j neigh failed",
        ),
    ],
)
def test_discover_did_not_run_paths_exit_2(state, monkeypatch, capsys, args, script, why):
    """decision 0052 rule 7: every local failure is did_not_run with a ledger row."""
    _wire(monkeypatch, FakeLocalRunner(script))
    assert cli.main(["discover", "--state", str(state), *args]) == 2
    _assert_did_not_run(state, capsys, why)


def test_unexpected_error_in_probe_still_writes_did_not_run(state, monkeypatch, capsys):
    _wire(monkeypatch, FakeLocalRunner([]))

    def boom(*a, **k):
        raise OSError("disk on fire")

    monkeypatch.setattr(_cli_discover._scan, "probe_all", boom)
    assert cli.main(["discover", "--state", str(state), "--cidr", "192.0.2.4/30"]) == 2
    _assert_did_not_run(state, capsys, "OSError: disk on fire")
    p = _runs(state)[0].payload
    assert (p["cidrs"], p["own"], p["addresses"]) == (["192.0.2.4/30"], [], 2)


def test_failure_inside_upsert_many_writes_did_not_run_and_no_rows(state, monkeypatch, capsys):
    _wire(monkeypatch, _ok_lr())

    def boom(*a, **k):
        raise RuntimeError("x" * 1000)

    monkeypatch.setattr(_cli_discover._disc, "upsert_many", boom)
    assert cli.main(["discover", "--state", str(state), "--cidr", "192.0.2.4/30"]) == 2
    _assert_did_not_run(state, capsys, "RuntimeError")
    assert len(_runs(state)[0].payload["reason"]) <= 300


def test_discovered_list_text_includes_seen_at(state, monkeypatch, capsys):
    _wire(monkeypatch, _ok_lr())
    cli.main(["discover", "--state", str(state), "--cidr", "192.0.2.4/30"])
    capsys.readouterr()
    cli.main(["discovered", "list", "--state", str(state)])
    line = capsys.readouterr().out.splitlines()[0]
    s = Store(state)
    stored = discovered.get(s, "192.0.2.5").seen_at
    s.close()
    assert line.endswith(f" seen_at={stored}")


def test_output_failure_after_commit_adds_no_did_not_run_row(state, monkeypatch, capsys):
    """A closed pipe after the commit is not a failed scan: one ok row, exit 0."""
    _wire(monkeypatch, _ok_lr())

    def pipe(*a, **k):
        raise BrokenPipeError()

    monkeypatch.setattr(_cli_discover, "_emit", pipe)
    assert cli.main(["discover", "--state", str(state), "--cidr", "192.0.2.4/30"]) == 0
    (run,) = _runs(state)
    assert run.payload["outcome"] == "ok"
    s = Store(state)
    assert len(discovered.all(s)) == 2
    s.close()


def test_read_back_failure_cannot_follow_the_ok_row(state, monkeypatch, capsys):
    """The ok row is the last statement of the guarded block; nothing re-reads after it."""
    _wire(monkeypatch, _ok_lr())

    def boom(*a, **k):
        raise RuntimeError("read back failed")

    monkeypatch.setattr(_cli_discover._disc, "get", boom)
    assert cli.main(["discover", "--state", str(state), "--cidr", "192.0.2.4/30"]) == 0
    (run,) = _runs(state)
    assert run.payload["outcome"] == "ok"
    assert capsys.readouterr().out.startswith("192.0.2.5 debian-12")


_CHILD = """
import sys
from autohotfix import _cli_discover, cli
from autohotfix.localrun import FakeLocalRunner
from autohotfix.target.runner import Result
import base64, json
blob = b"\\x00\\x00\\x00\\x0bssh-ed25519\\x00\\x00\\x00\\x20" + bytes(range(1, 33))
scan = ("192.0.2.5 ssh-ed25519 " + base64.b64encode(blob).decode() + "\\n").encode()
argv = ["ssh-keyscan", "-T", "5", "-t", "ed25519,ecdsa,rsa", "-p", "22", "--", "192.0.2.5"]
lr = FakeLocalRunner([(argv, Result(0, scan, b"")), (["ip", "-j", "neigh"], Result(0, b"[]", b""))])
class S:
    def __init__(s, d): s.d = d
    def settimeout(s, t): pass
    def recv(s, n):
        o, s.d = s.d[:n], s.d[n:]
        return o
    def close(s): pass
def conn(t, timeout):
    if t[0] == "192.0.2.5":
        return S(b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\\r\\n")
    raise ConnectionRefusedError()
_cli_discover._make_localrunner = lambda: lr
_cli_discover._make_connect = lambda: conn
sys.stdin.readline()  # the parent has closed the read end of our stdout by now
sys.exit(cli.main(["discover", "--state", sys.argv[1], "--cidr", "192.0.2.4/30"]))
"""


def test_closed_stdout_pipe_exits_0_without_exception_ignored(state):
    """A real broken pipe with short output: CPython would fail at interpreter-exit flush."""
    import pathlib
    import subprocess
    import sys

    root = pathlib.Path(__file__).resolve().parents[1]
    p = subprocess.Popen(
        [sys.executable, "-c", _CHILD, str(state)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=root,
    )
    p.stdout.close()  # the reader goes away (`| head -0`)
    p.stdin.write(b"go\n")
    p.stdin.close()
    err = p.stderr.read().decode()
    assert p.wait(timeout=30) == 0, err
    assert "Exception ignored" not in err and "Traceback" not in err
    assert len(_runs(state)) == 1


@pytest.mark.parametrize(
    ("res", "why"),
    [(Result(1, b"", b""), "ssh-keyscan did not complete: rc 1"),
     (Result(0, b"", b"", True, False), "ssh-keyscan did not complete: timed out"),
     (Result(0, b"# 192.0.2.5:22 SSH-2.0-x\n", b""), "ssh-keyscan returned no valid host keys")],
)  # fmt: skip
def test_failed_keyscan_is_stored_with_its_reason(state, monkeypatch, capsys, res, why):
    """Minor 8: a host whose lenient key scan failed has no keys AND says why, so it never
    reads as a complete "no keys" result (decision 0052)."""
    scan_argv = ["ssh-keyscan", "-T", "5", "-t", "ed25519,ecdsa,rsa", "-p", "22", "--", "192.0.2.5"]
    lr = FakeLocalRunner([(scan_argv, res), (["ip", "-j", "neigh"], Result(0, _NEIGH, b""))])
    _wire(monkeypatch, lr)
    assert cli.main(["discover", "--state", str(state), "--cidr", "192.0.2.5/32", "--json"]) == 0
    (row,) = json.loads(capsys.readouterr().out)
    assert row["keys"] == [] and row["why"] == why
    s = Store(state)
    try:
        assert discovered.get(s, "192.0.2.5").why == why
    finally:
        s.close()
