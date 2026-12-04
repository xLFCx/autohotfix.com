# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Appliance network config (decision 0078 r6): validation, golden files, rollback, reading."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from autohotfix.appliance import net
from autohotfix.target._ssh_common import Result

FIX = Path(__file__).parent / "fixtures"
GOOD = ("192.0.2.50", 24, "192.0.2.1", ("192.0.2.1",))


def _static() -> net.Static:
    return net.check_static(*GOOD)


class Runner:
    """Records calls; `fail_ifup` makes that many `ifup` calls fail."""

    def __init__(self, fail_ifup=0, ip_json=b"[]", etc=None):
        self.etc = etc
        self.seen: list[tuple[str, str | None]] = []  # (verb, interfaces content at that call)
        self.calls: list[list[str]] = []
        self.fail_ifup = fail_ifup
        self.ip_json = ip_json

    def run(self, argv, stdin=b"", timeout=30.0, env=None, pass_fds=()):
        self.calls.append(list(argv))
        if self.etc is not None and argv[0] in ("ifup", "ifdown"):
            f = self.etc / "network/interfaces"
            self.seen.append((argv[0], f.read_text() if f.exists() else None))
        if argv[0] == "ifup" and self.fail_ifup:
            self.fail_ifup -= 1
            return Result(1, b"", b"boom")
        if argv[0] == "ip":
            return Result(0, self.ip_json, b"")
        return Result(0, b"", b"")


def test_render_dhcp_golden():
    assert net.render_interfaces("dhcp") == (FIX / "interfaces.dhcp").read_text()


def test_render_static_golden():
    s = _static()
    assert net.render_interfaces(s) == (FIX / "interfaces.static").read_text()
    assert net.render_resolv(s) == (FIX / "resolv.static").read_text()


@pytest.mark.parametrize(
    "args,reason",
    [
        (("198.51.100.50", 24, "198.51.100.1x", ("192.0.2.1",)), "not an IPv4 address: gateway"),
        (("nope", 24, "192.0.2.1", ("192.0.2.1",)), "not an IPv4 address: address"),
        (("192.0.2.50", 24, "192.0.2.1", ("2001:db8::1",)), "not an IPv4 address: dns"),
        (("192.0.2.50", 24, "198.51.100.1", ("192.0.2.1",)), "gateway is not inside 192.0.2.0/24"),
        (
            ("192.0.2.0", 24, "192.0.2.1", ("192.0.2.1",)),
            "address is the network or broadcast address",
        ),
        (
            ("192.0.2.255", 24, "192.0.2.1", ("192.0.2.1",)),
            "address is the network or broadcast address",
        ),
        (("192.0.2.50", 0, "192.0.2.1", ("192.0.2.1",)), "prefix must be 8..30"),
        (("192.0.2.50", 31, "192.0.2.1", ("192.0.2.1",)), "prefix must be 8..30"),
        (("192.0.2.50", 32, "192.0.2.1", ("192.0.2.1",)), "prefix must be 8..30"),
        (("192.0.2.50", 24, "192.0.2.1", ("192.0.2.1",) * 3), "one or two DNS servers"),
        (("192.0.2.50", 24, "192.0.2.1", ()), "one or two DNS servers"),
    ],
)
def test_static_rejects_unworkable(args, reason, tmp_path):
    with pytest.raises(net.NetProblem) as e:
        net.check_static(*args)
    assert e.value.reason == reason
    assert str(e.value) == reason


def test_apply_static_writes_files(tmp_path):
    lr = Runner()
    net.apply(_static(), lr, etc=tmp_path)
    assert (tmp_path / "network/interfaces").read_text() == (FIX / "interfaces.static").read_text()
    assert (tmp_path / "resolv.conf").read_text() == (FIX / "resolv.static").read_text()
    assert lr.calls == [["ifdown", "eth0"], ["ifup", "eth0"]]


def test_apply_rolls_back_on_ifup_failure(tmp_path):
    (tmp_path / "network").mkdir()
    (tmp_path / "network/interfaces").write_text("OLD-IF\n")
    (tmp_path / "resolv.conf").write_text("OLD-RESOLV\n")
    lr = Runner(fail_ifup=1)
    with pytest.raises(net.NetProblem) as e:
        net.apply(_static(), lr, etc=tmp_path)
    assert e.value.reason == "could not bring eth0 up; previous settings restored"
    assert (tmp_path / "network/interfaces").read_text() == "OLD-IF\n"
    assert (tmp_path / "resolv.conf").read_text() == "OLD-RESOLV\n"
    assert lr.calls == [["ifdown", "eth0"], ["ifup", "eth0"], ["ifdown", "eth0"], ["ifup", "eth0"]]
    assert not [p for p in tmp_path.rglob("*") if ".tmp" in p.name]


def test_rollback_removes_resolv_that_did_not_exist(tmp_path):
    lr = Runner(fail_ifup=1)
    with pytest.raises(net.NetProblem):
        net.apply(_static(), lr, etc=tmp_path)
    assert not (tmp_path / "resolv.conf").exists()


def test_dhcp_apply_leaves_resolv_alone(tmp_path):
    (tmp_path / "resolv.conf").write_text("KEEP\n")
    net.apply("dhcp", Runner(), etc=tmp_path)
    assert (tmp_path / "resolv.conf").read_text() == "KEEP\n"
    assert (tmp_path / "network/interfaces").read_text() == (FIX / "interfaces.dhcp").read_text()


IP = json.dumps(
    [
        {
            "ifname": "lo",
            "addr_info": [
                {"family": "inet", "local": "127.0.0.1", "prefixlen": 8, "scope": "host"}
            ],
        },
        {
            "ifname": "eth0",
            "addr_info": [
                {"family": "inet", "local": "192.0.2.50", "prefixlen": 24, "scope": "global"},
                {"family": "inet6", "local": "2001:db8::5", "prefixlen": 64, "scope": "global"},
                {"family": "inet6", "local": "2001:db8::1", "prefixlen": 64, "scope": "link"},
            ],
        },
    ]
).encode()


def test_current_reads_mode_and_addresses(tmp_path):
    (tmp_path / "network").mkdir()
    (tmp_path / "network/interfaces").write_text((FIX / "interfaces.static").read_text())
    got = net.current(Runner(ip_json=IP), etc=tmp_path)
    assert got == {"mode": "static", "v4": ["192.0.2.50"], "v6": ["2001:db8::5"], "iface": "eth0"}
    (tmp_path / "network/interfaces").write_text((FIX / "interfaces.dhcp").read_text())
    assert net.current(Runner(ip_json=IP), etc=tmp_path)["mode"] == "dhcp"


def test_current_unreadable_ip_is_empty(tmp_path):
    got = net.current(Runner(ip_json=b"garbage"), etc=tmp_path)
    assert got["v4"] == [] and got["v6"] == [] and got["mode"] == "dhcp"


class Clock:
    def __init__(self):
        self.t = 0.0

    def monotonic(self):
        return self.t

    def sleep(self, s):
        self.t += s


def test_wait_for_address_times_out():
    clk = Clock()
    assert net.wait_for_address(Runner(), timeout_s=10, clock=clk) is False
    assert clk.t >= 10


def test_wait_for_address_sees_lease():
    clk = Clock()
    assert net.wait_for_address(Runner(ip_json=IP), timeout_s=10, clock=clk) is True
    assert clk.t == 0


def test_apply_ifdown_sees_old_config_then_ifup_sees_new(tmp_path):
    (tmp_path / "network").mkdir()
    (tmp_path / "network/interfaces").write_text(net.render_interfaces("dhcp"))
    lr = Runner(etc=tmp_path)
    net.apply(_static(), lr, etc=tmp_path)
    assert lr.seen == [
        ("ifdown", net.render_interfaces("dhcp")),
        ("ifup", net.render_interfaces(_static())),
    ]


def test_rollback_order_and_mode(tmp_path):
    (tmp_path / "network").mkdir()
    old = tmp_path / "network/interfaces"
    old.write_text("OLD-IF\n")
    old.chmod(0o600)
    lr = Runner(fail_ifup=1, etc=tmp_path)
    with pytest.raises(net.NetProblem):
        net.apply(_static(), lr, etc=tmp_path)
    new = net.render_interfaces(_static())
    assert lr.seen == [("ifdown", "OLD-IF\n"), ("ifup", new), ("ifdown", new), ("ifup", "OLD-IF\n")]
    assert old.stat().st_mode & 0o777 == 0o600


def test_rollback_ifup_fails_too_says_so(tmp_path):
    (tmp_path / "network").mkdir()
    (tmp_path / "network/interfaces").write_text("OLD-IF\n")
    lr = Runner(fail_ifup=2)
    with pytest.raises(net.NetProblem) as e:
        net.apply(_static(), lr, etc=tmp_path)
    assert e.value.reason == (
        "could not bring eth0 up; previous settings restored but eth0 did not come back up"
    )
    assert (tmp_path / "network/interfaces").read_text() == "OLD-IF\n"


def test_write_failure_is_a_netproblem_and_restores_both(tmp_path, monkeypatch):
    (tmp_path / "network").mkdir()
    (tmp_path / "network/interfaces").write_text("OLD-IF\n")
    (tmp_path / "resolv.conf").write_text("OLD-RESOLV\n")
    real = net._write_atomic

    def flaky(path, data, mode=0o644):
        if path.name == "resolv.conf" and data != b"OLD-RESOLV\n":
            raise OSError("disk full")
        return real(path, data, mode)

    monkeypatch.setattr(net, "_write_atomic", flaky)
    lr = Runner(etc=tmp_path)
    with pytest.raises(net.NetProblem) as e:
        net.apply(_static(), lr, etc=tmp_path)
    assert e.value.reason == "could not write the network settings; previous settings restored"
    assert (tmp_path / "network/interfaces").read_text() == "OLD-IF\n"
    assert (tmp_path / "resolv.conf").read_text() == "OLD-RESOLV\n"


def test_restore_failure_still_tries_second_file_and_is_a_netproblem(tmp_path, monkeypatch):
    (tmp_path / "network").mkdir()
    (tmp_path / "network/interfaces").write_text("OLD-IF\n")
    (tmp_path / "resolv.conf").write_text("OLD-RESOLV\n")
    real = net._write_atomic

    def flaky(path, data, mode=0o644):
        if path.name == "interfaces" and data == b"OLD-IF\n":
            raise OSError("ro")
        return real(path, data, mode)

    monkeypatch.setattr(net, "_write_atomic", flaky)
    with pytest.raises(net.NetProblem) as e:
        net.apply(_static(), Runner(fail_ifup=1), etc=tmp_path)
    assert (
        e.value.reason == "could not bring eth0 up; previous settings could not be fully restored"
    )
    assert (tmp_path / "resolv.conf").read_text() == "OLD-RESOLV\n"


def test_unwritable_etc_is_a_netproblem(tmp_path):
    (tmp_path / "network").write_text("a file, not a dir")
    with pytest.raises(net.NetProblem) as e:
        net.apply(_static(), Runner(), etc=tmp_path)
    assert e.value.reason == "could not write the network settings; previous settings restored"
