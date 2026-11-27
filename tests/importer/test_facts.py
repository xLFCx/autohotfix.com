# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Import facts and the privilege check (decision 0053 rules 3, 4)."""

from __future__ import annotations

import pytest

from autohotfix.importer import ImportRefused, facts
from autohotfix.target.runner import FakeRunner, Result

ETH0 = (
    "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP\\"
    "    link/ether 02:00:00:00:00:01 brd ff:ff:ff:ff:ff:ff\n"
)
DEB12 = 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"\n'
CONN = "203.0.113.7 51234 192.0.2.10 22\n"


def ok(out: str) -> Result:
    return Result(0, out.encode(), b"")


class FactsRunner(FakeRunner):
    """A FakeRunner that also answers the login session's fixed $SSH_CONNECTION read."""

    def __init__(self, script, conn=CONN):
        super().__init__(script)
        self.conn = conn

    def ssh_connection(self) -> Result:
        return self.conn if isinstance(self.conn, Result) else ok(self.conn)


def runner(uid="1000\n", osr=DEB12, conn=CONN, link=ETH0):
    return FactsRunner(
        [
            (["id", "-u"], None, uid if isinstance(uid, Result) else ok(uid)),
            (["cat", "/etc/os-release"], None, ok(osr)),
            (["ip", "-o", "link"], None, link if isinstance(link, Result) else ok(link)),
        ],
        conn,
    )


def test_from_addr_from_ssh_connection():
    """decision 0053 r3: the first SSH_CONNECTION field is the appliance as the host sees it."""
    r = runner()
    got = facts.read(r)
    r.assert_done()
    assert got == facts.ImportFacts(
        1000, "debian-12", "203.0.113.7", frozenset({"02:00:00:00:00:01"})
    )


@pytest.mark.parametrize(
    "osr,want",
    [
        ("ID=debian\nVERSION_ID=13\n", "debian-13"),
        ("ID='ubuntu'\nVERSION_ID=\"22.04\"\n", "ubuntu-22.04"),
        ('NAME="Ubuntu"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID="24.04"\n', "ubuntu-24.04"),
    ],
)
def test_supported_os_forms(osr, want):
    assert facts.read(runner(osr=osr)).os == want


@pytest.mark.parametrize(
    "osr",
    [
        'ID=centos\nVERSION_ID="9"\n',
        "ID=debian\nVERSION_ID=11\n",
        "ID=ubuntu\nVERSION_ID=20.04\n",
        "VERSION_ID=12\n",
        "",
    ],
)
def test_unsupported_os_refused(osr):
    """decision 0053 r3: anything but debian 12/13 and ubuntu 22.04/24.04 refuses."""
    with pytest.raises(ImportRefused) as e:
        facts.read(runner(osr=osr))
    assert e.value.step == "facts" and "unsupported OS" in e.value.why


def test_unsupported_os_text_is_sanitised():
    with pytest.raises(ImportRefused) as e:
        facts.read(runner(osr="ID=\x1b[31mevil" + "x" * 200 + "\nVERSION_ID=1\n"))
    assert "\x1b" not in str(e.value) and len(str(e.value)) < 200


@pytest.mark.parametrize(
    "conn",
    [
        "",
        "garbage",
        "999.1.1.1 1 192.0.2.10 22\n",
        "203.0.113.7 51234 192.0.2.10\n",
        Result(1, b"", b"x"),
        Result(0, b"203.0.113.7 1 192.0.2.10 22\n", b"", overflow=True),
    ],
)
def test_unparseable_ssh_connection_refused(conn):
    with pytest.raises(ImportRefused) as e:
        facts.read(runner(conn=conn))
    assert e.value.step == "facts" and "SSH_CONNECTION" in e.value.why


def test_ipv4_mapped_from_addr_is_canonical():
    assert facts.read(runner(conn="::ffff:203.0.113.7 1 192.0.2.10 22")).from_addr == "203.0.113.7"


@pytest.mark.parametrize(
    "uid", ["", "abc\n", "-1\n", Result(1, b"", b""), Result(-1, b"", b"", timed_out=True)]
)
def test_unreadable_uid_refused(uid):
    with pytest.raises(ImportRefused) as e:
        facts.read(FactsRunner([(["id", "-u"], None, uid if isinstance(uid, Result) else ok(uid))]))
    assert e.value.step == "facts" and "id -u" in e.value.why


def test_unreadable_macs_refused():
    with pytest.raises(ImportRefused) as e:
        facts.read(runner(link=Result(1, b"", b"")))
    assert e.value.step == "facts" and "MAC" in e.value.why


def test_privilege_root_ok():
    """decision 0053 r4: uid 0 needs no sudo check."""
    r = FakeRunner([])
    facts.privilege(r, "root", 0)
    assert r.calls == []


SUDO_L = "User deploy may run the following commands on web1:\n    {line}\n"


@pytest.mark.parametrize("line", ["(ALL : ALL) NOPASSWD: ALL", "(ALL) NOPASSWD: ALL"])
def test_privilege_sudo_nopasswd_all_ok(line):
    r = FakeRunner(
        [
            (["sudo", "-n", "true"], None, ok("")),
            (["sudo", "-n", "-l"], None, ok(SUDO_L.format(line=line))),
        ]
    )
    facts.privilege(r, "deploy", 1000)
    r.assert_done()


def test_privilege_sudo_needs_password_message():
    r = FakeRunner(
        [(["sudo", "-n", "true"], None, Result(1, b"", b"sudo: a password is required"))]
    )
    with pytest.raises(ImportRefused) as e:
        facts.privilege(r, "deploy", 1000)
    assert (e.value.step, e.value.why) == (
        "privilege",
        "user deploy cannot run sudo without a password",
    )
    r.assert_done()


@pytest.mark.parametrize(
    "line",
    [
        "(ALL) NOPASSWD: /usr/bin/apt-get",
        "(ALL : ALL) ALL",
        "(ALL) NOPASSWD: ALL, !/usr/bin/su",
        "(root) NOPASSWD: ALL",
    ],
)
def test_privilege_sudo_limited_message(line):
    r = FakeRunner(
        [
            (["sudo", "-n", "true"], None, ok("")),
            (["sudo", "-n", "-l"], None, ok(SUDO_L.format(line=line))),
        ]
    )
    with pytest.raises(ImportRefused) as e:
        facts.privilege(r, "deploy", 1000)
    assert (e.value.step, e.value.why) == (
        "privilege",
        "user deploy's sudo rights are not NOPASSWD: ALL",
    )


@pytest.mark.parametrize(
    "res",
    [Result(-1, b"", b"", timed_out=True), Result(0, b"(ALL) NOPASSWD: ALL\n", b"", overflow=True)],
)
def test_privilege_check_that_did_not_complete_is_not_a_pass(res):
    r = FakeRunner([(["sudo", "-n", "true"], None, ok("")), (["sudo", "-n", "-l"], None, res)])
    with pytest.raises(ImportRefused) as e:
        facts.privilege(r, "deploy", 1000)
    assert e.value.step == "privilege" and "did not complete" in e.value.why


def _refusal(fn) -> ImportRefused:
    with pytest.raises(ImportRefused) as e:
        fn()
    return e.value


def test_did_not_run_versus_policy_refusals():
    """decision 0053: a probe that could not run is did_not_run; an unacceptable fact is not."""
    sudo_true = (["sudo", "-n", "true"], None, ok(""))
    cases = {
        "uid_failed": lambda: facts.read(FactsRunner([(["id", "-u"], None, Result(1, b"", b""))])),
        "os_read_failed": lambda: facts.read(
            FactsRunner(
                [
                    (["id", "-u"], None, ok("0\n")),
                    (["cat", "/etc/os-release"], None, Result(1, b"", b"")),
                ]
            )
        ),
        "conn_failed": lambda: facts.read(runner(conn=Result(1, b"", b""))),
        "macs_failed": lambda: facts.read(runner(link=Result(1, b"", b""))),
        "sudo_timed_out": lambda: facts.privilege(
            FakeRunner([sudo_true, (["sudo", "-n", "-l"], None, Result(-1, b"", b"", True))]),
            "deploy",
            1000,
        ),
        "os_unsupported": lambda: facts.read(runner(osr="ID=centos\nVERSION_ID=9\n")),
        "conn_unparseable": lambda: facts.read(runner(conn="garbage")),
        "needs_password": lambda: facts.privilege(
            FakeRunner([(["sudo", "-n", "true"], None, Result(1, b"", b""))]), "deploy", 1000
        ),
        "limited": lambda: facts.privilege(
            FakeRunner([sudo_true, (["sudo", "-n", "-l"], None, ok("(ALL) ALL\n"))]), "deploy", 1000
        ),
    }
    got = {k: _refusal(fn).did_not_run for k, fn in cases.items()}
    assert got == {
        "uid_failed": True,
        "os_read_failed": True,
        "conn_failed": True,
        "macs_failed": True,
        "sudo_timed_out": True,
        "os_unsupported": False,
        "conn_unparseable": False,
        "needs_password": False,
        "limited": False,
    }
