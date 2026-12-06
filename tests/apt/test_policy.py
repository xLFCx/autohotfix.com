# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Reading each candidate's Origin and Label from `apt-cache policy` (I2; decisions 0021, 0043)."""

from __future__ import annotations

import pytest

from autohotfix.apt.policy import POLICY_ARGV, Files, candidate_files, parse_files, parse_versions
from autohotfix.apt.probe import ENV, AptProbeFailed
from autohotfix.target.runner import FakeRunner, Result

# Shapes captured from a real `apt-cache policy` (apt 3.0); hosts are example names.
FILES = """\
Package files:
 100 /var/lib/dpkg/status
     release a=now
 500 http://deb.example.org/debian trixie/main amd64 Packages
     release v=13.8,o=Debian,a=stable,n=trixie,l=Debian,c=main,b=amd64
     origin deb.example.org
 500 http://security.example.org/debian-security trixie-security/main amd64 Packages
     release v=13,o=Debian,a=stable-security,n=trixie-security,l=Debian-Security,c=main,b=amd64
     origin security.example.org
 500 https://pkg.example.com/repo any/main amd64 Packages
     release o=examplevendor,n=any,c=main,b=amd64
     origin pkg.example.com
 500 https://nolabel.example.com/repo stable/main amd64 Packages
     release a=stable,n=stable,c=main,b=amd64
     origin nolabel.example.com
Pinned packages:
"""

VERSIONS = """\
curl:
  Installed: 8.14.1-2
  Candidate: 8.14.1-2+deb13u1
  Version table:
     8.14.1-2+deb13u1 500
        500 http://security.example.org/debian-security trixie-security/main amd64 Packages
 *** 8.14.1-2 500
        500 http://deb.example.org/debian trixie/main amd64 Packages
        100 /var/lib/dpkg/status
exampletool:
  Installed: 1.0
  Candidate: 1.1
  Version table:
     1.1 500
        500 https://pkg.example.com/repo any/main amd64 Packages
 *** 1.0 100
        100 /var/lib/dpkg/status
examplebare:
  Installed: 2.0
  Candidate: 2.1
  Version table:
     2.1 500
        500 https://nolabel.example.com/repo stable/main amd64 Packages
 *** 2.0 100
        100 /var/lib/dpkg/status
libexample1:i386:
  Installed: 3.0
  Candidate: 3.1
  Version table:
     3.1 500
        500 http://deb.example.org/debian trixie/main amd64 Packages
        500 https://pkg.example.com/repo any/main amd64 Packages
 *** 3.0 100
        100 /var/lib/dpkg/status
"""


def _res(out, rc=0):
    return Result(rc, out.encode(), b"")


def test_parse_files_reads_origin_and_label_per_source():
    files = parse_files(FILES)
    assert files["http://deb.example.org/debian trixie/main amd64 Packages"].origins == frozenset(
        {"Debian"}
    )
    sec = "http://security.example.org/debian-security trixie-security/main amd64 Packages"
    assert files[sec].origins == frozenset({"Debian", "Debian-Security"})
    assert files["https://pkg.example.com/repo any/main amd64 Packages"].origins == frozenset(
        {"examplevendor"}
    )
    assert files["https://nolabel.example.com/repo stable/main amd64 Packages"].origins == (
        frozenset()
    )


def test_parse_versions_lists_the_sources_of_each_version():
    v = parse_versions(VERSIONS)
    assert v["curl"]["8.14.1-2+deb13u1"] == (
        "http://security.example.org/debian-security trixie-security/main amd64 Packages",
    )
    assert v["libexample1:i386"]["3.1"] == (
        "http://deb.example.org/debian trixie/main amd64 Packages",
        "https://pkg.example.com/repo any/main amd64 Packages",
    )


def test_candidate_origins_one_call_each_and_unknown_when_neither():
    """I2: o= OR l= per source; a source with neither, or no block, is unknown (None)."""
    want = {"curl": "8.14.1-2+deb13u1", "exampletool": "1.1", "examplebare": "2.1",
            "libexample1:i386": "3.1", "examplemissing": "9.9", "curl-wrongver": "1"}  # fmt: skip
    names = list(want)
    r = FakeRunner(
        [
            (ENV + POLICY_ARGV, None, _res(FILES)),
            (ENV + [*POLICY_ARGV, "--", *names], None, _res(VERSIONS)),
        ]
    )
    got = candidate_files(r, want)
    r.assert_done()
    assert {k: v.origins for k, v in got.items()} == {
        "curl": frozenset({"Debian", "Debian-Security"}),
        "exampletool": frozenset({"examplevendor"}),
        "examplebare": None,
        "libexample1:i386": frozenset({"Debian", "examplevendor"}),
        "examplemissing": None,
        "curl-wrongver": None,
    }


def test_candidate_suites_are_archive_and_codename_of_every_file():
    want = {"curl": "8.14.1-2+deb13u1", "exampletool": "1.1", "examplebare": "2.1",
            "libexample1:i386": "3.1", "examplemissing": "9.9"}  # fmt: skip
    r = FakeRunner(
        [
            (ENV + POLICY_ARGV, None, _res(FILES)),
            (ENV + [*POLICY_ARGV, "--", *want], None, _res(VERSIONS)),
        ]
    )
    got = candidate_files(r, want)
    assert got["curl"].suites == frozenset({"stable-security", "trixie-security"})
    assert got["exampletool"].suites == frozenset({"any"})  # n= only
    assert got["examplebare"].suites == frozenset({"stable"})
    assert got["examplebare"].origins is None  # origins unknown does not blank the suites
    assert got["libexample1:i386"].suites == frozenset({"stable", "trixie", "any"})
    assert got["examplemissing"] == Files(None, None)


def test_real_release_lines_with_spaces_in_the_label():
    text = (
        "Package files:\n"
        " 500 http://p.example.com/pve trixie/pve-no-subscription amd64 Packages\n"
        "     release o=Proxmox,a=stable,n=trixie,l=Proxmox Debian Repository,c=pve-no-"
        "subscription,b=amd64\n"
        " 100 /var/lib/dpkg/status\n     release a=now\n"
    )
    f = parse_files(text)["http://p.example.com/pve trixie/pve-no-subscription amd64 Packages"]
    assert f.origins == frozenset({"Proxmox", "Proxmox Debian Repository"})
    assert f.suites == frozenset({"stable", "trixie"})
    assert parse_files(text)["/var/lib/dpkg/status"].suites == frozenset({"now"})


def test_a_hostile_archive_makes_suites_unknown_only():
    f = parse_files(FILES.replace("a=stable-security", "a=stable\x1b-security"))
    got = f["http://security.example.org/debian-security trixie-security/main amd64 Packages"]
    assert got.suites is None
    assert got.origins == frozenset({"Debian", "Debian-Security"})


@pytest.mark.parametrize("bad", ["o=Deb\x1bian", "l=Exa\tmple"])
def test_control_characters_make_the_source_unknown(bad):
    """I2: a hostile Origin/Label never matches anything and is never auto."""
    files = FILES.replace("o=examplevendor", bad)
    assert (
        parse_files(files)["https://pkg.example.com/repo any/main amd64 Packages"].origins is None
    )


def test_policy_that_fails_is_a_probe_failure():
    r = FakeRunner([(ENV + POLICY_ARGV, None, _res("", rc=100))])
    with pytest.raises(AptProbeFailed):
        candidate_files(r, {"curl": "1"})


def test_no_candidates_runs_nothing():
    assert candidate_files(FakeRunner([]), {}) == {}


def test_a_label_with_a_comma_is_read_whole():
    """decision 0021: `l=Foo, Inc` is one Label; truncating it would let origins_off fail open."""
    files = FILES.replace(
        "release o=examplevendor,n=any", "release o=examplevendor,l=Foo, Inc,n=any"
    )
    got = parse_files(files)["https://pkg.example.com/repo any/main amd64 Packages"].origins
    assert got == frozenset({"examplevendor", "Foo, Inc"})


def test_the_normal_release_line_is_unchanged_by_the_key_split():
    """decision 0021: a plain apt release line still yields its o= and l= only."""
    got = parse_files(FILES)
    src = "http://security.example.org/debian-security trixie-security/main amd64 Packages"
    assert got[src].origins == frozenset({"Debian", "Debian-Security"})
