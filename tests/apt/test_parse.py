# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Parsing apt simulate and dpkg output (decisions 0001, 0028, 0036)."""

from __future__ import annotations

import pytest

from autohotfix.apt.parse import (
    AptParseError,
    AptUpgrade,
    deb_filename,
    is_template_unit,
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


MULTIARCH = """\
The following packages have been kept back:
  libfoo:i386 plainpkg
Inst libc6:i386 [2.36-9] (2.36-9+deb12u4 Debian-Security:12/stable-security [i386])
Inst libnewbit:i386 (1.0-1 Debian:12/stable [i386])
Remv libold:i386 [1.0-1]
Purg gonepkg [1.0-1]
"""


def test_multiarch_tokens_parse():
    r = parse_simulate(MULTIARCH)
    (up,) = r.upgrades
    assert (up.name, up.arch, up.qualified) == ("libc6", "i386", "libc6:i386")
    assert r.held_back == ("libfoo:i386", "plainpkg")
    assert r.new == ("libnewbit:i386",)
    assert r.removed == ("libold:i386", "gonepkg")
    plain = parse_simulate("Inst curl [1-1] (1-2 Debian [amd64])\n").upgrades[0]
    assert plain.qualified == "curl"


@pytest.mark.parametrize("tok", ["name:ba d", "name:", "name:AMD"])
def test_bad_arch_tokens_raise(tok):
    with pytest.raises(AptParseError):
        parse_simulate(f"Inst {tok} [1-1] (1-2 Debian [amd64])\n")
    with pytest.raises(AptParseError):
        parse_simulate(f"The following packages have been kept back:\n  {tok}\n")
    with pytest.raises(AptParseError):
        parse_simulate(f"Remv {tok} [1-1]\n")


@pytest.mark.parametrize("line", ["Inst", "Remv", "Purg", "Purg bad$name [1]"])
def test_bare_or_bad_verb_lines_raise(line):
    with pytest.raises(AptParseError):
        parse_simulate(line + "\n")


def test_dpkg_query_keys_on_binary_package():
    out = parse_dpkg_query("libc6:amd64\t2.36-9\tii \nlibc6:i386\t2.36-8\tii \ncurl\t1-1\tii \n")
    assert out == {"libc6:amd64": "2.36-9", "libc6:i386": "2.36-8", "curl": "1-1"}


def test_dpkg_query_duplicate_key_raises():
    with pytest.raises(AptParseError):
        parse_dpkg_query("libc6\t2.36-9\tii \nlibc6\t2.36-8\tii \n")


def test_real_debian13_simulate_with_trailing_dependency_groups():
    """Real apt output: trailing ` [pkg on pkg]` groups after the version parenthesis."""
    from pathlib import Path

    text = (Path(__file__).parent / "fixtures" / "simulate_debian13_real.txt").read_text()
    r = parse_simulate(text)
    assert [(u.name, u.old, u.new, u.arch, u.origin) for u in r.upgrades] == [
        ("bash", "5.2.37-2+b9", "5.2.37-2+b10", "amd64", "Debian:13.8/stable"),
        (
            "libsmartcols1",
            "2.41-5",
            "2.41.5-0+deb13u1",
            "amd64",
            "Debian-Security:13/stable-security, Debian:13.8/stable",
        ),
        ("examplelib", "1.0", "1.1", "all", "examplerepo:lab"),
    ]
    assert (r.held_back, r.deferred, r.new, r.removed) == ((), (), (), ())


def test_junk_after_trailing_groups_still_raises():
    with pytest.raises(AptParseError):
        parse_simulate("Inst curl [1-1] (1-2 Debian [amd64]) [a on b] junk\n")


SHOW_VERSIONS_KEPT = """\
Reading package lists...
Building dependency tree...
Reading state information...
Calculating upgrade...
The following packages have been kept back:
   examplekept (1.0-1 => 1.0-2)
   libexamplekept1:i386 (2:3.1-1 => 2:3.1-2)
The following upgrades have been deferred due to phasing:
   examplephased (0.9-1 => 0.9-1ubuntu1)
The following packages will be upgraded:
   curl (7.88.1-10+deb12u4 => 7.88.1-10+deb12u5)
1 upgraded, 0 newly installed, 0 to remove and 3 not upgraded.
Inst curl [7.88.1-10+deb12u4] (7.88.1-10+deb12u5 Debian-Security:12/stable-security [amd64])
"""


def test_show_versions_kept_back_and_phased_lines_parse():
    """C2: with APT::Get::Show-Versions=1 apt prints `name (old => new)` under both headers."""
    r = parse_simulate(SHOW_VERSIONS_KEPT)
    assert r.held_back == ("examplekept", "libexamplekept1:i386")
    assert r.deferred == ("examplephased",)
    assert [u.name for u in r.upgrades] == ["curl"]


def test_show_versions_keep_the_candidate():
    """Ruling R23: a kept-back or deferred `name (old => new)` keeps (installed, candidate);
    a bare-listed name has none."""
    r = parse_simulate(SHOW_VERSIONS_KEPT)
    assert r.versions == {
        "examplekept": ("1.0-1", "1.0-2"),
        "libexamplekept1:i386": ("2:3.1-1", "2:3.1-2"),
        "examplephased": ("0.9-1", "0.9-1ubuntu1"),
    }
    bare = "The following packages have been kept back:\n  examplekept\n"
    assert parse_simulate(bare).versions == {}


@pytest.mark.parametrize(
    "line",
    [
        "   examplekept (1.0-1 => )",
        "   examplekept (1.0 1 => 1.0-2)",
        "   examplekept (1.0-1 => 1.0-2) extra",
        "   examplekept (1.0-1 -> 1.0-2)",
        "   examplekept (1.0-1 => 1.0/2)",
    ],
)
def test_bad_show_versions_entry_raises(line):
    text = f"The following packages have been kept back:\n{line}\n"
    with pytest.raises(AptParseError):
        parse_simulate(text)


def test_not_upgraded_count_must_match_listed_names():
    """C2: kept back + deferred names must equal apt's own "N not upgraded" (decision 0021)."""
    text = SHOW_VERSIONS_KEPT.replace("and 3 not upgraded", "and 4 not upgraded")
    with pytest.raises(AptParseError, match="not upgraded"):
        parse_simulate(text)


def test_not_upgraded_count_without_summary_line_is_not_checked():
    text = "The following packages have been kept back:\n   examplekept (1.0-1 => 1.0-2)\n"
    assert parse_simulate(text).held_back == ("examplekept",)


def test_install_simulate_skips_the_not_upgraded_check():
    """An `install --only-upgrade` simulate counts every other upgradable package, unlisted."""
    text = (
        "1 upgraded, 0 newly installed, 0 to remove and 55 not upgraded.\n"
        "Inst curl [7.88.1-10+deb12u4] (7.88.1-10+deb12u5 Debian-Security:12/stable-security"
        " [amd64])\n"
    )
    assert [u.name for u in parse_simulate(text, upgrade=False).upgrades] == ["curl"]
    with pytest.raises(AptParseError):
        parse_simulate(text)


def test_ships_service_also_matches_init_d_scripts():
    """I5 (decision 0036): a SysV init script is a service too (systemd-sysv-generator)."""
    assert ships_service("/etc/init.d/examplesvc\n")
    assert not ships_service("/etc/init.d/\n/etc/init.d/sub/x\n")


def test_shipped_units_names_each_unit():
    """I1: the units a package ships, an init.d script as its generated `.service`."""
    from autohotfix.apt.parse import shipped_units

    text = (
        "/lib/systemd/system/examplesvc.service\n/usr/lib/systemd/system/exampleb.service\n"
        "/etc/init.d/examplesvc\n/etc/init.d/exampleold\n/lib/systemd/system/x.timer\n"
    )
    assert shipped_units(text) == ("exampleb.service", "exampleold.service", "examplesvc.service")


@pytest.mark.parametrize(
    ("unit", "template"),
    [
        ("sshd@.service", True),
        ("getty@.service", True),
        ("example@.socket", True),
        ("ssh.service", False),
        ("getty@tty1.service", False),  # a running instance, not a shipped file
        ("@.service", False),
    ],
)
def test_template_unit_files_are_recognised(unit, template):
    """R1 (decision 0019): only the `name@.<type>` template form."""
    assert is_template_unit(unit) is template
