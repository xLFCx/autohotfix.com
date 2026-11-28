# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Boot facts (autohotfix/reboot/facts.py, decisions 0031, 0035, 0049): the argv lists are
fixed, and every probe that could not run is `BootProbeFailed`, never a state."""

from __future__ import annotations

import pytest

from autohotfix.reboot.facts import (
    BOOT_ID,
    CONTAINER,
    NEWEST_KERNEL,
    REBOOT_REQUIRED,
    UNAME,
    BootFacts,
    BootProbeFailed,
    boot_facts,
)
from autohotfix.target.runner import FakeRunner, Result, TargetUnreachable


def _ok(text=""):
    return Result(0, text.encode(), b"")


def _script(required=1, versions="6.1.0-2-amd64\n6.1.0-1-amd64\n", over=None):
    s = [
        (UNAME, None, _ok("6.1.0-1-amd64\n")),
        (BOOT_ID, None, _ok("11111111-2222-3333-4444-555555555555\n")),
        (REBOOT_REQUIRED, None, Result(required, b"", b"")),
        (CONTAINER, None, Result(1, b"none\n", b"")),
        (NEWEST_KERNEL, None, _ok(versions)),
    ]
    if over:
        i, outcome = over
        s[i] = (s[i][0], None, outcome)
    return s


def test_facts_read_five_fixed_probes():
    """decision 0049: running, boot id, reboot-required, not a container, and the newest
    installed kernel."""
    r = FakeRunner(_script())
    f = boot_facts(r)
    r.assert_done()
    assert f == BootFacts("6.1.0-1-amd64", "11111111-2222-3333-4444-555555555555", False,
                          "6.1.0-2-amd64")  # fmt: skip
    assert NEWEST_KERNEL[:2] == ["sh", "-c"]
    # a failing `linux-version list` must fail the pipeline, not be hidden by `sort`
    assert "$(linux-version list) &&" in NEWEST_KERNEL[2]


def test_reboot_required_file_present():
    """decision 0049: `test -e /var/run/reboot-required` rc 0 is a reason."""
    assert boot_facts(FakeRunner(_script(required=0))).reboot_required is True


def test_no_kernel_listed_is_newest_none():
    """decision 0049: an empty list is None (no kernel reason), not a failure."""
    assert boot_facts(FakeRunner(_script(versions=""))).newest is None


def test_linux_version_missing_is_did_not_run():
    """decision 0021/0049: `linux-version` missing (rc 127) is `BootProbeFailed`."""
    r = FakeRunner(_script(over=(4, Result(127, b"", b"sh: linux-version: not found"))))
    with pytest.raises(BootProbeFailed):
        boot_facts(r)


@pytest.mark.parametrize(
    "bad",
    [
        Result(1, b"", b""),
        Result(0, b"\n", b""),
        Result(0, b"x", b"", timed_out=True),
        Result(0, b"x", b"", overflow=True),
        TargetUnreachable("web1", "no route"),
    ],
)
@pytest.mark.parametrize("i", [0, 1])
def test_a_probe_that_did_not_run_raises(i, bad):
    """decision 0021: failure, empty answer, timeout, overflow, unreachable: all raise."""
    with pytest.raises(BootProbeFailed):
        boot_facts(FakeRunner(_script(over=(i, bad))))


def test_reboot_required_other_rc_raises():
    """decision 0021: `test` rc 2 is not 'absent'."""
    with pytest.raises(BootProbeFailed):
        boot_facts(FakeRunner(_script(required=2)))


def test_kernel_probe_can_be_skipped():
    """decision 0049: a container has no kernel of its own: no linux-version call, newest None."""
    r = FakeRunner(_script()[:3])
    f = boot_facts(r, kernel=False)
    r.assert_done()
    assert f.newest is None


def test_target_that_says_container_skips_the_kernel_probe():
    """plan 9 final review (0049): `systemd-detect-virt --container` rc 0 naming the type is a
    container: no linux-version call, newest None, container True."""
    r = FakeRunner(_script(over=(3, _ok("lxc\n")))[:4])
    f = boot_facts(r)
    r.assert_done()
    assert f.container is True and f.newest is None


def test_target_that_says_none_is_not_a_container():
    """rc 1 with `none`: not a container; the kernel probe runs."""
    r = FakeRunner(_script())
    assert boot_facts(r).container is False
    r.assert_done()


@pytest.mark.parametrize(
    "bad",
    [
        Result(127, b"", b"sh: systemd-detect-virt: not found"),
        Result(1, b"", b""),
        Result(0, b"", b""),
        Result(0, b"none\n", b""),
        Result(2, b"none\n", b""),
    ],
)
def test_container_probe_that_did_not_answer_raises(bad):
    """decision 0021: rc 127 (not installed) or an answer that is not rc 0 + type / rc 1 +
    `none` is `BootProbeFailed`, never "not a container"."""
    with pytest.raises(BootProbeFailed):
        boot_facts(FakeRunner(_script(over=(3, bad))))
