# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""apt apply: exact install, verify on the host (FakeRunner; no network)."""

from __future__ import annotations

import pytest

from autohotfix.apt.apply import _INSTALL, WRITE_ENV, apply_apt
from autohotfix.apt.closure import SIM_INSTALL
from autohotfix.target.runner import FakeRunner, TargetUnreachable
from tests.apt._helpers import DEB, SNAP_ARGV, fetched, query, res, row, snap, step, ver

INSTALL = _INSTALL + ["examplepkg=1.0-2"]


def _inst_line(name, old, new):
    return f"Inst {name} [{old}] ({new} Debian-Security:13/stable-security [amd64])\n"


def closure(out=None, rc=0):
    """The exact-change simulate right before the write (C1)."""
    text = _inst_line("examplepkg", "1.0-1", "1.0-2") if out is None else out
    return step(SIM_INSTALL + ["examplepkg=1.0-2"], res(rc, text))


def inst(result):
    return (WRITE_ENV + INSTALL, None, result)


def audit(out=""):
    return step(["dpkg", "--audit"], res(0, out))


def run(script, rows=None):
    """``script`` without the download: it is put after the installed-version read."""
    started = []
    rows = rows or [row()]
    r = FakeRunner([*script[:1], fetched(rows), *script[1:]] if len(script) > 1 else script)
    out = apply_apt(r, rows, "t", lambda: started.append(1))
    return r, out, started


def test_happy_path():
    r, out, started = run(
        [
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            snap(),
            closure(),
            inst(res(0, "Setting up examplepkg")),
            step(query("examplepkg"), ver("examplepkg", "1.0-2")),
            audit(),
            snap("1.0-2"),
        ]
    )
    r.assert_done()
    assert (out.outcome, out.all_checks_ran, out.decision) == ("passed", True, None)
    assert started == [1] and out.install_sent and out.write_sent
    assert out.backups == (DEB,)
    assert out.before == {"examplepkg": "1.0-1"} and out.after == {"examplepkg": "1.0-2"}
    assert r.calls[4].timeout == 1800
    assert "examplepkg=1.0-2" in r.calls[4].argv and r.calls[3].argv[-2] == "--"
    assert all(isinstance(a, str) for c in r.calls for a in c.argv)


def test_installed_version_moved_never_installs():
    r, out, started = run([step(query("examplepkg"), ver("examplepkg", "1.0-9"))])
    r.assert_done()
    assert out.outcome == "did_not_run" and not started and not out.install_sent
    assert "installed version moved" in out.steps[-1].name


@pytest.mark.parametrize("bad", [row("excluded"), row("held_back"), row(deb=None)])
def test_gate_refuses_before_any_call(bad):
    r, out, started = run([], [bad])
    assert out.outcome == "did_not_run" and not started and not r.calls


def test_interrupted_dpkg_is_failed():
    err = "E: dpkg was interrupted, you must manually run 'dpkg --configure -a'"
    _, out, _ = run(
        [
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            snap(),
            closure(),
            inst(res(100, err=err)),
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            audit("package examplepkg is half-configured"),
            snap("1.0-2"),
        ]
    )
    assert out.outcome == "failed" and out.install_sent and out.all_checks_ran


LOCK = "E: Could not get lock /var/lib/dpkg/lock-frontend"


def test_lock_before_dpkg_is_did_not_run_when_host_untouched():
    _, out, _ = run(
        [
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            snap(),
            closure(),
            inst(res(100, err=LOCK)),
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            audit(),
        ]
    )
    assert out.outcome == "did_not_run" and not out.install_sent and out.all_checks_ran


def test_lock_but_versions_moved_is_failed():
    _, out, _ = run(
        [
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            snap(),
            closure(),
            inst(res(100, err=LOCK)),
            step(query("examplepkg"), ver("examplepkg", "1.0-2")),
            audit(),
        ]
    )
    assert out.outcome == "failed" and out.install_sent


def test_lock_but_dirty_audit_is_failed():
    _, out, _ = run(
        [
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            snap(),
            closure(),
            inst(res(100, err=LOCK)),
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            audit("package x half-configured"),
        ]
    )
    assert out.outcome == "failed" and out.install_sent


def test_lock_after_unpack_is_failed():
    err = "E: Could not get lock /var/lib/dpkg/lock-frontend"
    _, out, _ = run(
        [
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            snap(),
            closure(),
            inst(res(100, "Unpacking examplepkg (1.0-2) over (1.0-1)", err)),
            step(query("examplepkg"), ver("examplepkg", "1.0-2")),
            audit(),
            snap("1.0-2"),
        ]
    )
    assert out.outcome == "failed" and out.install_sent


def test_verify_mismatch_is_failed():
    _, out, _ = run(
        [
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            snap(),
            closure(),
            inst(res(0)),
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            audit(),
            snap("1.0-2"),
        ]
    )
    assert out.outcome == "failed" and out.all_checks_ran
    assert "want 1.0-2" in next(x for x in out.steps if x.name == "versions verified").detail


def test_dirty_audit_is_failed():
    _, out, _ = run(
        [
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            snap(),
            closure(),
            inst(res(0)),
            step(query("examplepkg"), ver("examplepkg", "1.0-2")),
            audit("package x is not configured"),
            snap("1.0-2"),
        ]
    )
    assert out.outcome == "failed" and out.all_checks_ran


@pytest.mark.parametrize("outcome", [res(timed_out=True), TargetUnreachable("down", "")])
def test_install_timeout_or_drop_is_failed_unverified(outcome):
    _, out, _ = run(
        [step(query("examplepkg"), ver("examplepkg", "1.0-1")), snap(), closure(), inst(outcome)]
    )
    assert out.outcome == "failed" and not out.all_checks_ran and out.install_sent


def test_verify_read_failure_is_failed_not_passed():
    _, out, _ = run(
        [
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            snap(),
            closure(),
            inst(res(0)),
            step(query("examplepkg"), res(timed_out=True)),
            audit(),
            snap("1.0-2"),
        ]
    )
    assert out.outcome == "failed" and not out.all_checks_ran


def _verify_script(post):
    return [
        step(query("examplepkg"), ver("examplepkg", "1.0-1")),
        snap(),
        closure(),
        inst(res(0)),
        step(query("examplepkg"), ver("examplepkg", "1.0-2")),
        audit(),
        post,
    ]


def test_extra_removal_is_failed_and_named():
    _, out, _ = run(_verify_script(snap("1.0-2", omit=("libother1",))))
    assert out.outcome == "failed" and "libother1 removed" in out.steps[-1].detail


def test_extra_new_package_is_failed():
    _, out, _ = run(_verify_script(snap("1.0-2", extra="newdep\t1.0\tii \n")))
    assert out.outcome == "failed" and "newdep newly installed" in out.steps[-1].detail


def test_unrelated_version_change_is_failed():
    s = _verify_script(snap("1.0-2"))
    s[-1] = step(
        __import__("tests.apt._helpers", fromlist=["x"]).SNAP_ARGV,
        res(0, "examplepkg\t1.0-2\tii \notherpkg\t2.0-2\tii \nlibother1\t3.1-1\tii \n"),
    )
    _, out, _ = run(s)
    assert out.outcome == "failed" and "otherpkg changed" in out.steps[-1].detail


def test_snapshot_before_write_failing_is_did_not_run():
    r, out, started = run(
        [step(query("examplepkg"), ver("examplepkg", "1.0-1")), step(SNAP_ARGV, res(1))]
    )
    r.assert_done()
    assert out.outcome == "did_not_run" and not started and not out.install_sent
    assert not any("install" in c.argv and "--download-only" not in c.argv for c in r.calls)


def test_not_installed_row_appearing_is_ignored():
    _, out, _ = run(_verify_script(snap("1.0-2", extra="libssl3\t\tun \n")))
    assert out.outcome == "passed"


def test_ii_to_rc_change_is_caught():
    post = res(0, "examplepkg\t1.0-2\tii \notherpkg\t2.0-1\trc \nlibother1\t3.1-1\tii \n")
    _, out, _ = run(_verify_script(step(SNAP_ARGV, post)))
    assert out.outcome == "failed" and "otherpkg changed" in out.steps[-1].detail


def test_failure_detail_lists_every_package_uncapped():
    extra = "".join(f"newdep{i}\t1\tii \n" for i in range(12))
    _, out, _ = run(_verify_script(snap("1.0-2", extra=extra)))
    assert out.steps[-1].detail.count("newly installed") == 12


def test_snapshot_not_in_artifacts():
    _, out, _ = run(_verify_script(snap("1.0-2")))
    assert out.artifacts == {} and out.pkg_snapshot["otherpkg"] == "2.0-1\tii"


def test_bare_multiarch_upgrade_native_name_is_inside_the_set():
    up = row(name="libc6", old="2.36-8", new="2.36-9")
    pre = res(0, "libc6:amd64\t2.36-8\tii \n")
    post = res(0, "libc6:amd64\t2.36-9\tii \n")
    base = "otherpkg\t2.0-1\tii \n"
    s1 = step(SNAP_ARGV, res(0, "libc6:amd64\t2.36-8\tii \n" + base))
    s2 = step(SNAP_ARGV, res(0, "libc6:amd64\t2.36-9\tii \n" + base))
    q = step(query("libc6"), pre)
    inst_ = (WRITE_ENV + _INSTALL + ["libc6=2.36-9"], None, res(0))
    sim = step(SIM_INSTALL + ["libc6=2.36-9"], res(0, _inst_line("libc6", "2.36-8", "2.36-9")))
    _, out, _ = run([q, s1, sim, inst_, step(query("libc6"), post), audit(), s2], [up])
    assert out.outcome == "passed" and out.after == {"libc6": "2.36-9"}


def test_install_argv_has_no_remove_and_needrestart_suspended():
    r, _, _ = run(_verify_script(snap("1.0-2")))
    argv = r.calls[4].argv
    assert "--no-remove" in argv and "NEEDRESTART_SUSPEND=1" in argv[:8]


def test_oserror_during_install_is_failed_with_facts():
    _, out, _ = run(
        [
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            snap(),
            closure(),
            inst(OSError("pipe broke")),
        ]
    )
    assert out.outcome == "failed" and not out.all_checks_ran and out.install_sent
    assert out.before == {"examplepkg": "1.0-1"} and out.backups == (DEB,)


def test_oserror_after_install_is_failed_with_facts():
    _, out, _ = run(
        [
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            snap(),
            closure(),
            inst(res(0)),
            step(query("examplepkg"), OSError("boom")),
        ]
    )
    assert out.outcome == "failed" and not out.all_checks_ran and out.write_sent
    assert out.steps[-1].name == "after write"
    assert out.before == {"examplepkg": "1.0-1"} and out.backups == (DEB,)


@pytest.mark.parametrize(
    "out, named",
    [
        (_inst_line("examplepkg", "1.0-1", "1.0-2") + _inst_line("libc6", "2.41-1", "2.41-2"),
         "libc6 2.41-2"),
        (_inst_line("examplepkg", "1.0-1", "1.0-3"), "examplepkg 1.0-3 (planned 1.0-2)"),
        (_inst_line("examplepkg", "1.0-1", "1.0-2") + "Inst examplenew (1.0 Debian:13 [amd64])\n",
         "examplenew newly installed"),
    ],
)  # fmt: skip
def test_closure_differs_at_apply_time_is_did_not_run_and_installs_nothing(out, named):
    """C1 (decisions 0021, 0029): right before the write, apt must change exactly the set."""
    r, res_, started = run(
        [step(query("examplepkg"), ver("examplepkg", "1.0-1")), snap(), closure(out)]
    )
    r.assert_done()
    assert res_.outcome == "did_not_run" and not started and not res_.install_sent
    assert res_.steps[-1].name == "change closure" and named in res_.steps[-1].detail
    assert res_.steps[-1].detail.startswith("apt would also change: ")


def test_closure_simulate_failing_is_did_not_run_unverified():
    r, out, started = run(
        [step(query("examplepkg"), ver("examplepkg", "1.0-1")), snap(), closure(rc=100)]
    )
    r.assert_done()
    assert out.outcome == "did_not_run" and not out.all_checks_ran and not started


def test_every_member_backup_goes_to_the_rollback():
    """C1 (decision 0028): a change set's every saved .deb is in `backups`."""
    other = "/var/cache/apt/archives/examplelib_1.0-1_amd64.deb"
    rows = [row(), row(deb=other, name="examplelib")]
    q = step(query("examplepkg", "examplelib"),
             res(0, "examplepkg\t1.0-1\tii \nexamplelib\t1.0-1\tii \n"))  # fmt: skip
    sim = step(SIM_INSTALL + ["examplepkg=1.0-2", "examplelib=1.0-2"],
               res(0, _inst_line("examplelib", "1.0-1", "1.0-3")))  # fmt: skip
    _, out, _ = run([q, snap(), sim], rows)
    assert out.backups == (DEB, other) and out.outcome == "did_not_run"


def test_closure_simulate_hitting_the_lock_is_did_not_run_busy():
    r, out, started = run(
        [
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            snap(),
            step(SIM_INSTALL + ["examplepkg=1.0-2"], res(100, err=LOCK)),
        ]
    )
    r.assert_done()
    assert out.outcome == "did_not_run" and not started and "lock is held" in out.steps[-1].detail


def test_apt_exit_seen_tells_an_interrupted_install_from_one_that_returned():
    """I3: the rollback runs configure -a first only when no exit code came back."""
    from autohotfix.apt.apply import apt_exit_seen

    q = step(query("examplepkg"), ver("examplepkg", "1.0-1"))
    _, timed, _ = run([q, snap(), closure(), inst(res(timed_out=True))])
    assert not apt_exit_seen(timed)
    _, raised, _ = run([q, snap(), closure(), inst(OSError("pipe broke"))])
    assert not apt_exit_seen(raised)
    err = "E: Sub-process /usr/bin/dpkg returned an error code (1)"
    _, rc100, _ = run(
        [q, snap(), closure(), inst(res(100, err=err)), q, audit("x half-configured"), snap()]
    )
    assert apt_exit_seen(rc100) and rc100.outcome == "failed"
