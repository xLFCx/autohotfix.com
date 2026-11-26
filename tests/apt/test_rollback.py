# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""apt rollback from saved .deb copies (FakeRunner; no network)."""

from __future__ import annotations

from autohotfix.apt.apply import WRITE_ENV
from autohotfix.apt.rollback import _INSTALL, rollback_apt
from autohotfix.lanes.result import LaneResult, Step
from autohotfix.target.runner import FakeRunner
from tests.apt._helpers import DEB, SNAP_ARGV, query, res, snap, snap_res, step, ver

CONFIGURE = ["dpkg", "--force-confold", "--force-confdef", "--configure", "-a"]
RESTORE = _INSTALL + [DEB]


_PRE = {
    "examplepkg": "1.0-1\tii",
    "otherpkg": "2.0-1\tii",
    "libother1": "3.1-1\tii",
}


def failed_run(**kw):
    base = {
        "outcome": "failed",
        "all_checks_ran": False,
        "decision": None,
        "steps": (),
        "backups": (DEB,),
        "root_drift": (),
        "install_sent": True,
        "before": {"examplepkg": "1.0-1"},
        "pkg_snapshot": dict(_PRE),
    }
    base.update(kw)
    return LaneResult(**base)


def step_w(argv, result):
    return (WRITE_ENV + argv, None, result)


AUDIT = ["dpkg", "--audit"]
RC_SEEN = (Step("apt-get install", False, "rc 100: E: Sub-process /usr/bin/dpkg returned 1"),)


def script(final="1.0-1", audit="", configure_rc=0, interrupted=True, after_configure=None):
    """configure first only after an interrupted install; after the reinstall, configure
    once more only when the audit is not clean, then audit again; then the outcome checks."""
    s = [step_w(CONFIGURE, res(configure_rc))] if interrupted else []
    s += [step_w(RESTORE, res(0)), step(AUDIT, res(0, audit))]
    if audit:
        again = audit if after_configure is None else after_configure
        s += [step_w(CONFIGURE, res(configure_rc)), step(AUDIT, res(0, again))]
    return s + [step(query("examplepkg"), ver("examplepkg", final)), snap(final)]


def test_rollback_after_interrupted_install_in_order():
    """I3 (decision 0046): no exit code came back (unreachable, timeout): finish dpkg's work
    first."""
    r = FakeRunner(script())
    out = rollback_apt(r, failed_run())
    r.assert_done()
    assert (out.ok, out.all_checks_ran) == (True, True)
    assert r.calls[0].argv[-5:] == CONFIGURE and "NEEDRESTART_SUSPEND=1" in r.calls[0].argv[:8]
    for flag in ("--no-remove", "--no-install-recommends", "Dpkg::Options::=--force-confdef"):
        assert flag in r.calls[1].argv
    assert r.calls[0].argv[-5:] == CONFIGURE and r.calls[1].argv[-2:] == ["--", DEB]
    assert all(isinstance(a, str) for c in r.calls for a in c.argv)


def test_apt_returned_an_exit_code_skips_configure_before_the_reinstall():
    """I3 (decision 0046): apt returned (rc 100 from a failing postinst): the saved .debs
    replace the half-configured package without re-running the broken postinst first."""
    r = FakeRunner(script(interrupted=False))
    out = rollback_apt(r, failed_run(steps=RC_SEEN))
    r.assert_done()
    assert (out.ok, out.all_checks_ran) == (True, True)
    assert r.calls[0].argv[-2:] == ["--", DEB]
    assert not any(c.argv[-5:] == CONFIGURE for c in r.calls)


def test_dirty_audit_after_the_reinstall_runs_configure_once_then_re_audits():
    """I3 (decision 0046): configure -a after the reinstall only when the audit is dirty; the
    re-audit decides."""
    r = FakeRunner(script(interrupted=False, audit="x half-configured", after_configure=""))
    out = rollback_apt(r, failed_run(steps=RC_SEEN))
    r.assert_done()
    assert (out.ok, out.all_checks_ran) == (True, True)
    assert [s.name for s in out.steps if s.name.startswith("dpkg")] == [
        "dpkg audit", "dpkg --configure -a", "dpkg audit",
    ]  # fmt: skip


def test_final_versions_differ_is_not_ok():
    out = rollback_apt(FakeRunner(script(final="1.0-2")), failed_run())
    assert not out.ok and out.all_checks_ran


def test_dirty_audit_is_not_ok():
    out = rollback_apt(FakeRunner(script(audit="package x half-configured")), failed_run())
    assert not out.ok and out.all_checks_ran


def test_configure_failure_alone_does_not_fail_a_verified_rollback():
    """A failing maintainer script fails `dpkg --configure -a` again (lab, plan 6 task 9); the
    saved packages replace that package, and the checks after the install are the proof."""
    r = FakeRunner(script(configure_rc=1))
    out = rollback_apt(r, failed_run())
    r.assert_done()
    assert (out.ok, out.all_checks_ran) == (True, True)
    assert not next(s for s in out.steps if s.name == "dpkg --configure -a").ok


def test_configure_failure_and_a_dirty_audit_is_not_ok():
    r = FakeRunner(script(configure_rc=1, audit="package x half-configured"))
    out = rollback_apt(r, failed_run())
    r.assert_done()
    assert not out.ok and out.all_checks_ran


def test_configure_failure_and_versions_not_restored_is_not_ok():
    out = rollback_apt(FakeRunner(script(configure_rc=1, final="1.0-2")), failed_run())
    assert not out.ok and out.all_checks_ran


def test_configure_that_could_not_run_means_checks_did_not_run():
    s = script()
    s[0] = step_w(CONFIGURE, res(timed_out=True))
    out = rollback_apt(FakeRunner(s), failed_run())
    assert not out.ok and not out.all_checks_ran


def test_configure_after_the_reinstall_that_could_not_run_means_checks_did_not_run():
    s = script(interrupted=False, audit="x half-configured", after_configure="")
    s[2] = step_w(CONFIGURE, res(timed_out=True))
    out = rollback_apt(FakeRunner(s), failed_run(steps=RC_SEEN))
    assert not out.ok and not out.all_checks_ran


def test_dpkg_query_timeout_means_checks_did_not_run():
    s = script()
    s[3] = step(query("examplepkg"), res(timed_out=True))
    out = rollback_apt(FakeRunner(s), failed_run())
    assert not out.ok and not out.all_checks_ran


def test_nothing_to_restore_from_is_not_ok():
    r = FakeRunner([])
    out = rollback_apt(r, failed_run(backups=()))
    assert not out.ok and not out.all_checks_ran and not r.calls


def test_hostile_deb_path_refused():
    r = FakeRunner([])
    out = rollback_apt(r, failed_run(backups=("-oAPT::x=1",)))
    assert not out.ok and not r.calls


def test_extra_removal_during_rollback_is_not_ok():
    s = script()
    s[4] = step(SNAP_ARGV, snap_res(omit=("libother1",)))
    out = rollback_apt(FakeRunner(s), failed_run())
    assert not out.ok and out.all_checks_ran
    assert (
        "libother1 removed" in next(x for x in out.steps if x.name == "package set restored").detail
    )


def test_extra_new_package_and_unrelated_change_not_ok():
    for post in (
        snap_res(extra="newdep\t1.0\tii \n"),
        res(0, "examplepkg\t1.0-1\tii \notherpkg\t2.0-9\tii \nlibother1\t3.1-1\tii \n"),
    ):
        s = script()
        s[4] = step(SNAP_ARGV, post)
        assert not rollback_apt(FakeRunner(s), failed_run()).ok


def test_no_pre_write_snapshot_cannot_verify():
    s = script()
    del s[4]
    out = rollback_apt(FakeRunner(s), failed_run(pkg_snapshot={}))
    assert not out.ok and not out.all_checks_ran


def test_rollback_multiarch_native_names_inside_set():
    deb = "/var/cache/apt/archives/libc6_2.36-8_amd64.deb"
    pre = {"libc6:amd64": "2.36-8\tii", "otherpkg": "2.0-1\tii"}
    run_ = failed_run(backups=(deb,), before={"libc6": "2.36-8"}, pkg_snapshot=pre)
    fmt = "${binary:Package}\\t${Version}\\t${db:Status-Abbrev}\\n"
    s = [
        step_w(CONFIGURE, res(0)),
        step_w(_INSTALL + [deb], res(0)),
        step(["dpkg", "--audit"], res(0)),
        step(["dpkg-query", "-W", "-f", fmt, "--", "libc6"], res(0, "libc6:amd64\t2.36-8\tii \n")),
        step(SNAP_ARGV, res(0, "libc6:amd64\t2.36-8\tii \notherpkg\t2.0-1\tii \n")),
    ]
    out = rollback_apt(FakeRunner(s), run_)
    assert out.ok and out.all_checks_ran


def test_deb_archs_qualified_token_takes_its_qualifier():
    """M1 (decision 0028): `libc6:i386` is i386 whatever .debs are saved; a bare token gets
    the arch of the .deb no qualified token claimed, so each token has its own .deb."""
    from autohotfix.apt.rollback import _deb_archs

    debs = [
        "/var/cache/apt/archives/libc6_2.36-8_amd64.deb",
        "/var/cache/apt/archives/libc6_2.36-8_i386.deb",
    ]
    assert _deb_archs(debs, ["libc6", "libc6:i386"]) == {"libc6": "amd64", "libc6:i386": "i386"}
    assert _deb_archs(debs, ["libc6:i386", "libc6"]) == {"libc6": "amd64", "libc6:i386": "i386"}
    assert _deb_archs(debs[:1], ["libc6"]) == {"libc6": "amd64"}
    assert _deb_archs(debs, ["libc6"]) == {}  # two candidates, no qualifier: not guessed
