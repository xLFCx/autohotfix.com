# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""apt target probes (FakeRunner-scripted; no network)."""

from __future__ import annotations

import pytest

from autohotfix.apt.probe import (
    ENV,
    AptBusy,
    AptProbeFailed,
    dpkg_audit,
    installed,
    pve_node,
    refresh_index,
    rollback_copy,
    ships_services,
    simulate,
)
from autohotfix.target.runner import FakeRunner, Result, TargetUnreachable

FNAME = "examplepkg_1%3a1.0-1_amd64.deb"
CACHED = f"/var/cache/apt/archives/{FNAME}"
SAVED = f"/var/cache/autohotfix/debs/{FNAME}"
SIM = (
    "Reading package lists...\n"
    "Inst examplepkg [1:1.0-1] (1:1.0-2 Debian-Security:12/stable-security [amd64])\n"
)


def res(rc=0, out="", err="", **kw):
    return Result(rc, out.encode(), err.encode(), **kw)


def step(argv, result):
    return (ENV + argv, None, result)


def test_refresh_lock_is_busy():
    err = "E: Could not get lock /var/lib/apt/lists/lock"
    r = FakeRunner([step(["apt-get", "update", "-q"], res(100, err=err))])
    with pytest.raises(AptBusy):
        refresh_index(r)
    assert r.calls[0].timeout == 600


def test_refresh_lock_frontend_is_busy():
    err = "E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend)"
    r = FakeRunner([step(["apt-get", "update", "-q"], res(100, err=err))])
    with pytest.raises(AptBusy):
        refresh_index(r)


def test_reads_that_check_an_install_survive_one_dropped_connection():
    """decision 0021 (2026-12-22): `dpkg --audit` and `dpkg-query` are sent once more after a
    drop; `apt-get update` writes and is sent once."""
    down = TargetUnreachable("down", "")
    r = FakeRunner([step(["dpkg", "--audit"], down), step(["dpkg", "--audit"], res())])
    assert dpkg_audit(r).ok
    r.assert_done()
    r = FakeRunner([step(["dpkg", "--audit"], down)] * 2)
    with pytest.raises(AptProbeFailed):
        dpkg_audit(r)
    r.assert_done()
    r = FakeRunner([step(["apt-get", "update", "-q"], down)])
    with pytest.raises(AptProbeFailed):
        refresh_index(r)
    assert len(r.calls) == 1


def test_refresh_rc100_fails():
    r = FakeRunner([step(["apt-get", "update", "-q"], res(100, err="E: Some index failed"))])
    with pytest.raises(AptProbeFailed):
        refresh_index(r)


def test_refresh_keeps_warning():
    r = FakeRunner(
        [step(["apt-get", "update", "-q"], res(0, out="Hit:1 x\nW: Skipping acquire\n"))]
    )
    s = refresh_index(r)
    assert s.ok and "W: Skipping acquire" in s.detail


@pytest.mark.parametrize(
    "line",
    [
        "W: Failed to fetch http://deb.example.com/dists/s/InRelease  Could not connect",
        "W: Some index files failed to download. They have been ignored, or old ones used instead.",
        (
            "W: An error occurred during the signature verification. The repository is not updated and "
            "the previous index files will be used. GPG error: http://deb.example.com s InRelease"
        ),
    ],
)
def test_refresh_that_kept_an_old_index_is_not_ok(line):
    """apt exits 0 here; reproduced with apt 3.0.4 and a stopped mirror."""
    r = FakeRunner([step(["apt-get", "update", "-q"], res(0, out="Hit:1 x\n", err=line + "\n"))])
    s = refresh_index(r)
    assert s.ok is False and line[:60] in s.detail


@pytest.mark.parametrize(
    "outcome",
    [TargetUnreachable("down", ""), res(timed_out=True), res(overflow=True)],
)
def test_refresh_unreachable_timeout_overflow(outcome):
    r = FakeRunner([step(["apt-get", "update", "-q"], outcome)])
    with pytest.raises(AptProbeFailed):
        refresh_index(r)


SIM_ARGV = ["apt-get", "--simulate", "-q", "-o", "APT::Get::Show-Versions=1", "upgrade"]


def test_simulate_parses():
    out = simulate(FakeRunner([step(SIM_ARGV, res(0, SIM))]))
    assert [u.qualified for u in out.upgrades] == ["examplepkg"]


def test_simulate_lock_busy_and_failure():
    with pytest.raises(AptBusy):
        simulate(FakeRunner([step(SIM_ARGV, res(100, err="E: Could not get lock x"))]))
    with pytest.raises(AptProbeFailed):
        simulate(FakeRunner([step(SIM_ARGV, res(100, err="E: broken"))]))
    with pytest.raises(AptProbeFailed):
        simulate(FakeRunner([step(SIM_ARGV, res(0, "Inst bad;name [1] (2 o [amd64])\n"))]))


def test_pve_node():
    argv = ["test", "-d", "/etc/pve"]
    assert pve_node(FakeRunner([step(argv, res(0))])) is True
    assert pve_node(FakeRunner([step(argv, res(1))])) is False
    with pytest.raises(AptProbeFailed):
        pve_node(FakeRunner([step(argv, res(127))]))


def test_installed_uses_binary_package_format():
    fmt = "${binary:Package}\\t${Version}\\t${db:Status-Abbrev}\\n"
    argv = ["dpkg-query", "-W", "-f", fmt, "--", "examplepkg", "libexamplelib1:i386"]
    out = "examplepkg\t1:1.0-1\tii \nlibexamplelib1:i386\t2.3-4\tii \n"
    got = installed(FakeRunner([step(argv, res(0, out))]), ["examplepkg", "libexamplelib1:i386"])
    assert got == {"examplepkg": "1:1.0-1", "libexamplelib1:i386": "2.3-4"}


def test_installed_missing_name_fails_and_bad_name_precedes_call():
    fmt = "${binary:Package}\\t${Version}\\t${db:Status-Abbrev}\\n"
    argv = ["dpkg-query", "-W", "-f", fmt, "--", "examplepkg", "other"]
    with pytest.raises(AptProbeFailed):
        installed(FakeRunner([step(argv, res(0, "examplepkg\t1\tii \n"))]), ["examplepkg", "other"])
    r = FakeRunner([])
    with pytest.raises(ValueError):
        installed(r, ["bad;rm"])
    assert r.calls == []


def test_ships_services():
    unit = "/lib/systemd/system/exampleapp.service\n"
    r = FakeRunner(
        [
            step(["dpkg", "-L", "--", "exampleapp"], res(0, "/usr/bin/x\n" + unit)),
            step(["dpkg", "-L", "--", "examplelib"], res(0, "/usr/lib/x.so\n")),
        ]
    )
    assert ships_services(r, ["exampleapp", "examplelib"]) == {
        "exampleapp": ("exampleapp.service",),
        "examplelib": (),
    }
    with pytest.raises(AptProbeFailed):
        ships_services(
            FakeRunner([step(["dpkg", "-L", "--", "exampleapp"], res(1))]), ["exampleapp"]
        )


def test_rollback_copy_found_in_archives():
    r = FakeRunner([step(["test", "-f", CACHED], res(0))])
    assert rollback_copy(r, "examplepkg", "1:1.0-1", "amd64") == CACHED
    r.assert_done()


DLDIR = "/var/cache/autohotfix/debs"
MKDIR = step(["install", "-d", "-m", "0700", "--", DLDIR], res(0))


def dl_argv(spec):
    return ["env", "-C", DLDIR, "apt-get", "download", "-q", "--", spec]


def test_rollback_copy_downloads():
    r = FakeRunner(
        [
            step(["test", "-f", CACHED], res(1)),
            step(["test", "-f", SAVED], res(1)),
            MKDIR,
            step(dl_argv("examplepkg:amd64=1:1.0-1"), res(0)),
            step(["test", "-f", SAVED], res(0)),
        ]
    )
    assert rollback_copy(r, "examplepkg", "1:1.0-1", "amd64") == SAVED
    r.assert_done()


def test_rollback_copy_foreign_arch():
    f = "libexamplelib1_2.3-4_i386.deb"
    r = FakeRunner(
        [
            step(["test", "-f", f"/var/cache/apt/archives/{f}"], res(1)),
            step(["test", "-f", f"{DLDIR}/{f}"], res(1)),
            MKDIR,
            step(dl_argv("libexamplelib1:i386=2.3-4"), res(0)),
            step(["test", "-f", f"{DLDIR}/{f}"], res(0)),
        ]
    )
    assert rollback_copy(r, "libexamplelib1", "2.3-4", "i386") == f"{DLDIR}/{f}"
    r.assert_done()


def test_rollback_copy_arch_all_uses_bare_spec():
    f = "exampledata_1.0-1_all.deb"
    r = FakeRunner(
        [
            step(["test", "-f", f"/var/cache/apt/archives/{f}"], res(1)),
            step(["test", "-f", f"{DLDIR}/{f}"], res(1)),
            MKDIR,
            step(dl_argv("exampledata=1.0-1"), res(0)),
            step(["test", "-f", f"{DLDIR}/{f}"], res(0)),
        ]
    )
    assert rollback_copy(r, "exampledata", "1.0-1", "all") == f"{DLDIR}/{f}"
    r.assert_done()


def test_rollback_copy_already_saved_no_download():
    r = FakeRunner([step(["test", "-f", CACHED], res(1)), step(["test", "-f", SAVED], res(0))])
    assert rollback_copy(r, "examplepkg", "1:1.0-1", "amd64") == SAVED
    r.assert_done()


def test_rollback_copy_download_fails_or_file_absent():
    miss = [step(["test", "-f", CACHED], res(1)), step(["test", "-f", SAVED], res(1)), MKDIR]
    dl = step(dl_argv("examplepkg:amd64=1:1.0-1"), res(100, err="E: no"))
    assert rollback_copy(FakeRunner(miss + [dl]), "examplepkg", "1:1.0-1", "amd64") is None
    ok_dl = step(dl_argv("examplepkg:amd64=1:1.0-1"), res(0))
    r = FakeRunner(miss + [ok_dl, step(["test", "-f", SAVED], res(1))])
    assert rollback_copy(r, "examplepkg", "1:1.0-1", "amd64") is None


def test_rollback_copy_validates_before_any_call():
    r = FakeRunner([])
    for args in (
        ("bad;rm", "1", "amd64"),
        ("examplepkg", "1;x", "amd64"),
        ("examplepkg", "1", "a b"),
    ):
        with pytest.raises(ValueError):
            rollback_copy(r, *args)
    assert r.calls == []


def test_dpkg_audit():
    argv = ["dpkg", "--audit"]
    assert dpkg_audit(FakeRunner([step(argv, res(0))])).ok
    bad = dpkg_audit(
        FakeRunner([step(argv, res(0, "The following packages are only half configured:\n"))])
    )
    assert not bad.ok and "half configured" in bad.detail


def test_every_argv_is_a_list_of_strings():
    r = FakeRunner([step(SIM_ARGV, res(0, SIM))])
    simulate(r)
    assert all(isinstance(a, str) for c in r.calls for a in c.argv)


def _inst_script(out):
    fmt = "${binary:Package}\\t${Version}\\t${db:Status-Abbrev}\\n"
    return FakeRunner([step(["dpkg-query", "-W", "-f", fmt, "--", "libc6"], res(0, out))])


def test_installed_bare_request_matches_single_native_multiarch_row():
    r = _inst_script("libc6:amd64\t2.36-9\tii \n")
    assert installed(r, ["libc6"], {"libc6": "amd64"}) == {"libc6": "2.36-9"}


def test_installed_picks_the_requested_arch():
    out = "libc6:amd64\t2.36-9\tii \nlibc6:i386\t2.36-9\tii \n"
    assert installed(_inst_script(out), ["libc6"], {"libc6": "i386"}) == {"libc6": "2.36-9"}


def test_installed_ambiguous_without_arch():
    out = "libc6:amd64\t2.36-9\tii \nlibc6:i386\t2.36-9\tii \n"
    with pytest.raises(AptProbeFailed, match="ambiguous"):
        installed(_inst_script(out), ["libc6"])
