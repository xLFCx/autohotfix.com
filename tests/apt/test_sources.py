# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Installed SOURCE packages for the OSV check (decision 0064 amended, 0080): one dpkg-query,
fixed argv behind `apt.probe.ENV`; the OS release maps to an OSV ecosystem or to None."""

from __future__ import annotations

import pytest

from autohotfix.apt.probe import ENV, AptProbeFailed
from autohotfix.apt.sources import QUERY_FORMAT, ecosystem, installed_sources
from autohotfix.target.runner import FakeRunner, Result, TargetUnreachable

ARGV = ENV + ["dpkg-query", "-W", "-f", QUERY_FORMAT]


def _r(out, rc=0, **kw):
    return FakeRunner([(ARGV, None, Result(rc, out.encode(), b"", **kw))])


LISTING = (
    "libssl3t64:amd64\topenssl\t3.5.1-1\t3.5.1-1\tii \n"
    "openssl\topenssl\t3.5.1-1\t3.5.1-1\tii \n"
    "libc6:amd64\tglibc\t2.41-12\t2.41-12\tii \n"
    "zlib1g:amd64\tzlib\t1:1.3.dfsg+really1.3.1-1\t1:1.3.dfsg+really1.3.1-1+b1\thi \n"
    "oldpkg\toldpkg\t1.0-1\t1.0-1\trc \n"
    "gone\tgone\t\t\tun \n"
    "nosrcver\tnosrcver\t\t2.0-1\tii \n"
)


def test_sources_group_binaries_by_source_and_version():
    r = _r(LISTING)
    got = installed_sources(r)
    r.assert_done()
    assert got == {
        ("openssl", "3.5.1-1"): ("libssl3t64:amd64", "openssl"),
        ("glibc", "2.41-12"): ("libc6:amd64",),
        # held (hi) is installed: a held package is exactly what apt does not offer (0080)
        ("zlib", "1:1.3.dfsg+really1.3.1-1"): ("zlib1g:amd64",),
        ("nosrcver", "2.0-1"): ("nosrcver",),  # empty source version: the binary version
    }


def test_the_argv_is_fixed_behind_env():
    r = _r(LISTING)
    installed_sources(r)
    assert r.calls[0].argv == ARGV
    assert QUERY_FORMAT.startswith("${binary:Package}\\t${source:Package}\\t${source:Version}")


@pytest.mark.parametrize(
    "out",
    [
        "a\tb\tc\n",  # too few fields
        "BAD NAME\tsrc\t1.0\t1.0\tii \n",
        "pkg\tsrc$(x)\t1.0\t1.0\tii \n",
        "pkg\tsrc\t1.0 ;rm\t1.0\tii \n",
        "pkg:BAD\tsrc\t1.0\t1.0\tii \n",
        "",  # an empty listing is never "nothing installed"
        "x\tx\t1\t1\trc \n",  # nothing installed at all
    ],
)
def test_unreadable_output_fails(out):
    with pytest.raises(AptProbeFailed):
        installed_sources(_r(out))


def test_rc_and_unreachable_fail():
    with pytest.raises(AptProbeFailed, match="rc 2"):
        installed_sources(_r(LISTING, rc=2))
    r = FakeRunner([(ARGV, None, TargetUnreachable("x", ""))])
    with pytest.raises(AptProbeFailed, match="unreachable"):
        installed_sources(r)


@pytest.mark.parametrize(
    ("os_name", "eco"),
    [
        ("debian-12", "Debian:12"),
        ("debian-13", "Debian:13"),
        ("ubuntu-22.04", "Ubuntu:22.04:LTS"),
        ("ubuntu-24.04", "Ubuntu:24.04:LTS"),
        ("debian-11", None),
        ("ubuntu-24.10", None),
        ("rocky-9", None),
        ("", None),
    ],
)
def test_ecosystem(os_name, eco):
    assert ecosystem(os_name) == eco
