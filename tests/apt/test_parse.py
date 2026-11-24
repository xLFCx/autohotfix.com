# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Parsing apt simulate and dpkg output (decisions 0001, 0028, 0036)."""

from __future__ import annotations

import pytest

from autohotfix.apt.parse import (
    AptParseError,
    AptUpgrade,
    deb_filename,
    parse_dpkg_query,
    parse_simulate,
    ships_service,
)

DEBIAN = """\
NOTE: This is only a simulation!
Reading package lists...
Building dependency tree...
Reading state information...
Calculating upgrade...
The following packages have been kept back:
  examplekept
The following packages will be upgraded:
  curl libexamplelib1 examplepkg
3 upgraded, 0 newly installed, 0 to remove and 1 not upgraded.
Inst curl [7.88.1-10+deb12u4] (7.88.1-10+deb12u5 Debian-Security:12/stable-security [amd64])
Inst libexamplelib1 [1:2.3-4] (1:2.3-5 Debian:12.5/stable, Debian-Security:12/stable-security [amd64])
Inst examplepkg [1.0-1] (1.0-2 Docker CE:bookworm [all]) []
Inst examplenew (0.5-1 Debian:12.5/stable [amd64])
Remv exampleold [0.1-1]
Conf curl (7.88.1-10+deb12u5 Debian-Security:12/stable-security [amd64])
"""

UBUNTU = """\
Reading package lists...
The following upgrades have been deferred due to phasing:
  examplephased libexamplelib1
The following packages have been kept back:
  examplekept
0 upgraded, 0 newly installed, 0 to remove and 3 not upgraded.
"""


def test_debian_fixture_fields():
    r = parse_simulate(DEBIAN)
    assert r.upgrades == (
        AptUpgrade(
            "curl",
            "7.88.1-10+deb12u4",
            "7.88.1-10+deb12u5",
            "amd64",
            "Debian-Security:12/stable-security",
        ),
        AptUpgrade(
            "libexamplelib1",
            "1:2.3-4",
            "1:2.3-5",
            "amd64",
            "Debian:12.5/stable, Debian-Security:12/stable-security",
        ),
        AptUpgrade("examplepkg", "1.0-1", "1.0-2", "all", "Docker CE:bookworm"),
    )
    assert r.held_back == ("examplekept",)
    assert r.new == ("examplenew",)
    assert r.removed == ("exampleold",)
    assert r.deferred == ()


def test_ubuntu_phased_goes_to_deferred():
    r = parse_simulate(UBUNTU)
    assert r.deferred == ("examplephased", "libexamplelib1")
    assert r.held_back == ("examplekept",)
    assert r.upgrades == ()


@pytest.mark.parametrize(
    "line",
    [
        "Inst curl [1.0] 2.0 Debian [amd64]",
        "Inst curl [1.0] (2.0 Debian)",
        "Remv",
        "Inst Bad_Name [1.0] (2.0 Debian [amd64])",
        "Inst curl [1.0 rm] (2.0 Debian [amd64])",
        "Inst curl [1.0] (2.0;id Debian [amd64])",
        "Inst curl [1.0] (2.0 Debian [AMD 64])",
        "Remv bad$name [1.0]",
    ],
)
def test_malformed_line_is_a_parse_error(line):
    with pytest.raises(AptParseError) as e:
        parse_simulate("Reading package lists...\n" + line + "\n")
    assert line in str(e.value)


def test_bad_name_in_kept_back_list_is_an_error():
    with pytest.raises(AptParseError):
        parse_simulate("The following packages have been kept back:\n  ok-pkg bad;name\n")


def test_deb_filename_escapes_epoch_colon():
    assert deb_filename("pkg", "1:2.3-4", "amd64") == "pkg_1%3a2.3-4_amd64.deb"
    assert deb_filename("pkg", "2.3-4", "all") == "pkg_2.3-4_all.deb"
    with pytest.raises(AptParseError):
        deb_filename("pkg", "1 2", "amd64")


def test_ships_service_wants_a_service_unit():
    assert ships_service("/usr\n/lib/systemd/system/examplesvc.service\n/usr/bin/x\n")
    assert ships_service("/usr/lib/systemd/system/examplesvc.service\n")
    assert not ships_service("/lib/systemd/system/examplesvc.timer\n/usr/bin/x\n")
    assert not ships_service("/lib/systemd/system/examplesvc.service.d/x.conf\n")
    assert not ships_service("")


def test_parse_dpkg_query_reads_only_ii_rows():
    out = parse_dpkg_query("curl\t7.88.1-10\tii \nlibexamplelib1\t1:2.3-4\tii \n\n")
    assert out == {"curl": "7.88.1-10", "libexamplelib1": "1:2.3-4"}


def test_parse_dpkg_query_other_status_is_an_error():
    with pytest.raises(AptParseError):
        parse_dpkg_query("curl\t7.88.1-10\tii \nexamplepkg\t1.0-1\tiU \n")
    with pytest.raises(AptParseError):
        parse_dpkg_query("garbage line\n")
