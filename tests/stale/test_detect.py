# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Finding services that hold deleted libraries (decision 0037). FakeRunner only."""

from __future__ import annotations

import re

import pytest

from autohotfix.stale.detect import SNIPPET, StaleProbeFailed, StaleScan, stale_units
from autohotfix.target.runner import FakeRunner, Result, TargetUnreachable

ARGV = ["sh", "-c", SNIPPET]
LIB = "/usr/lib/examplelib/libexample.so.1"
OUT = (
    f"410\texampleworker\texampleworker.service\t{LIB}\n"
    "410\texampleworker\texampleworker.service\t/lib/x86_64-linux-gnu/libb.so\n"
    "1\tdbus-daemon\tdbus.service\t/usr/lib/x86_64-linux-gnu/libc.so.6\n"
    "777\tsh\t-\t/usr/lib/x86_64-linux-gnu/libc.so.6\n"
    "END 4\n"
)


def res(out=OUT, rc=0, **kw):
    return Result(rc, out.encode(), b"", **kw)


def scan(result):
    r = FakeRunner([(ARGV, None, result)])
    out = stale_units(r)
    r.assert_done()
    return out, r


def test_parses_units_and_orphans():
    out, r = scan(res())
    assert out == StaleScan(
        units={
            "exampleworker.service": ("/lib/x86_64-linux-gnu/libb.so", LIB),
            "dbus.service": ("/usr/lib/x86_64-linux-gnu/libc.so.6",),
        },
        orphans=((777, "sh"),),
    )
    assert r.calls[0].argv == ARGV  # no extra argv: nothing interpolated


def test_path_with_spaces_and_duplicates():
    out, _ = scan(
        res(
            "5\ta b\tx.service\t/usr/lib/with space/libq.so\n"
            "5\ta b\tx.service\t/usr/lib/with space/libq.so\n"
            "END 2\n"
        )
    )
    assert out.units == {"x.service": ("/usr/lib/with space/libq.so",)}


def test_clean_host_is_empty_scan():
    out, _ = scan(res("END 0\n"))
    assert out == StaleScan(units={}, orphans=())


@pytest.mark.parametrize(
    "result",
    [
        res(OUT.replace("END 4\n", "")),
        res(OUT.replace("END 4", "END 3")),
        res(OUT, rc=1),
        res("", 0),
        res(OUT, timed_out=True),
        res(OUT, overflow=True),
        res("garbage line\nEND 1\n"),
        res("x\ty\tz\t/usr/lib/a\nEND 1\n"),
    ],
)
def test_no_trustworthy_end_line_is_a_failed_probe(result):
    r = FakeRunner([(ARGV, None, result)])
    with pytest.raises(StaleProbeFailed):
        stale_units(r)


def test_unreachable_is_a_failed_probe():
    r = FakeRunner([(ARGV, None, TargetUnreachable("down", ""))])
    with pytest.raises(StaleProbeFailed):
        stale_units(r)


def test_snippet_has_no_format_placeholders():
    assert not re.search(r"(?<!\$)\{\w*\}", SNIPPET)
    assert "%s" in SNIPPET  # printf formats only
