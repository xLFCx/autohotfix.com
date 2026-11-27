# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""OS probe (decision 0054 r1, r9)."""

from autohotfix.inventory.probes import OsFacts, os_facts
from autohotfix.target.runner import FakeRunner, Result, TargetUnreachable

OSR = b'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nID=debian\nVERSION_ID="13"\n'


def _ok(out=b""):
    return Result(0, out, b"", False, False)


def _script(reboot_rc):
    return [
        (["cat", "/etc/os-release"], None, _ok(OSR)),
        (["uname", "-r"], None, _ok(b"6.12.57+deb13-amd64\n")),
        (
            ["test", "-e", "/var/run/reboot-required"],
            None,
            Result(reboot_rc, b"", b"", False, False),
        ),
    ]


def test_os_facts_debian13():
    r = FakeRunner(_script(1))
    s = os_facts(r)
    assert s.ok and s.data == OsFacts("debian-13", "6.12.57+deb13-amd64", False)
    r.assert_done()


def test_os_facts_reboot_required():
    assert os_facts(FakeRunner(_script(0))).data.reboot_required is True


def test_os_facts_failure_is_section_not_crash():
    s = os_facts(FakeRunner([(["cat", "/etc/os-release"], None, TargetUnreachable("x", ""))]))
    assert (s.ok, s.data) == (False, None) and "unreachable" in s.why
    bad = FakeRunner(_script(2))
    s = os_facts(bad)
    assert not s.ok and s.data is None


def test_reboot_probe_timeout_and_overflow_have_own_messages():
    for res, word in (
        (Result(-1, b"", b"", True, False), "timed out"),
        (Result(0, b"", b"", False, True), "larger than the cap"),
    ):
        sc = _script(1)[:2] + [(["test", "-e", "/var/run/reboot-required"], None, res)]
        s = os_facts(FakeRunner(sc))
        assert not s.ok and word in s.why
