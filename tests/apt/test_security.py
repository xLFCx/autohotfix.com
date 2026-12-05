# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Security label and priority packages (apt watch design section 2)."""

from __future__ import annotations

import pytest

from autohotfix.apt.classify import classify
from autohotfix.apt.parse import AptUpgrade
from autohotfix.apt.policy import POLICY_ARGV, candidate_files
from autohotfix.apt.probe import ENV
from autohotfix.apt.security import PRIORITY, is_priority, label
from autohotfix.target.runner import FakeRunner, Result

UBUNTU_FILES = """\
Package files:
 100 /var/lib/dpkg/status
     release a=now
 500 http://u.example.org/ubuntu noble-updates/main amd64 Packages
     release v=24.04,o=Ubuntu,a=noble-updates,n=noble,l=Ubuntu,c=main,b=amd64
 500 http://u.example.org/ubuntu noble-security/main amd64 Packages
     release v=24.04,o=Ubuntu,a=noble-security,n=noble,l=Ubuntu,c=main,b=amd64
Pinned packages:
"""
UBUNTU_VERSIONS = """\
curl:
  Candidate: 8.5-2ubuntu10.6
  Version table:
     8.5-2ubuntu10.6 500
        500 http://u.example.org/ubuntu noble-updates/main amd64 Packages
        500 http://u.example.org/ubuntu noble-security/main amd64 Packages
 *** 8.5-2 500
        100 /var/lib/dpkg/status
vim:
  Candidate: 9.1-1
  Version table:
     9.1-1 500
        500 http://u.example.org/ubuntu noble-updates/main amd64 Packages
 *** 9.0-1 100
        100 /var/lib/dpkg/status
"""


def _suites(files: str, versions: str, want: dict[str, str]):
    r = FakeRunner(
        [
            (ENV + POLICY_ARGV, None, Result(0, files.encode(), b"")),
            (ENV + [*POLICY_ARGV, "--", *want], None, Result(0, versions.encode(), b"")),
        ]
    )
    return {k: v.suites for k, v in candidate_files(r, want).items()}


def test_security_if_any_file_is_security():
    got = _suites(UBUNTU_FILES, UBUNTU_VERSIONS, {"curl": "8.5-2ubuntu10.6", "vim": "9.1-1"})
    assert label(got["curl"]) == "security"  # offered by -updates AND -security
    assert label(got["vim"]) == "regular"  # -updates only


def test_debian_security_archive():
    assert label(frozenset({"stable-security", "trixie-security"})) == "security"
    assert label(frozenset({"trixie-security"})) == "security"


def test_regular():
    assert label(frozenset({"stable", "trixie"})) == "regular"
    assert label(frozenset({"noble-updates", "noble"})) == "regular"


def test_unknown_fields_unknown():
    files = "Package files:\n 500 http://x.example.org/r any/main amd64 Packages\n     origin x\n"
    vers = (
        "foo:\n  Version table:\n     2 500\n"
        "        500 http://x.example.org/r any/main amd64 Packages\n"
    )
    got = candidate_files(
        FakeRunner(
            [
                (ENV + POLICY_ARGV, None, Result(0, files.encode(), b"")),
                (ENV + [*POLICY_ARGV, "--", "foo"], None, Result(0, vers.encode(), b"")),
            ]
        ),
        {"foo": "2"},
    )["foo"]
    assert got.suites is None
    assert label(got.suites) == "unknown"
    assert label(None) == "unknown"
    up = AptUpgrade("foo", "1", "2", "amd64", "x", "foo")
    verdict = classify(up, exclude=(), origins_off=(), pve_node=False, origins=got.origins)
    assert verdict == "origin_unknown"


@pytest.mark.parametrize("name", ["libssl3t64", "linux-image-amd64", "openssh-server", "sudo"])
def test_priority_patterns(name):
    assert is_priority(name)


@pytest.mark.parametrize("name", ["libsudo-foo", "curl", "openssh-client"])
def test_not_priority(name):
    assert not is_priority(name)


def test_priority_list_is_the_spec_list():
    assert PRIORITY == (
        "openssl", "libssl*", "linux-image-*", "linux-signed-*", "grub*", "shim*", "nginx*",
        "postgresql*", "docker*", "containerd*", "openvpn*", "openssh-server", "sudo", "libc6",
    )  # fmt: skip
