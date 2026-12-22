# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""npm rollback (decision 0022): package.json and the lock back from their backups in place,
`npm ci` on the old lock as the owner, every touched lock path back at its old version and
every added path absent; never raises, and an unproven rollback is not ok (0026)."""

from __future__ import annotations

import json

import pytest

from autohotfix.engine.decide import Change, Decision
from autohotfix.lanes.npm import NPM_LANE, rollback_npm
from autohotfix.lanes.result import LaneResult, RollbackResult, Step
from autohotfix.target.runner import FakeRunner, TargetUnreachable
from tests.lanes.test_npm_lane import (
    HOME,
    LOCK,
    LOCK_BAK,
    LOCK_OLD,
    MAN,
    MAN_BAK,
    OWNER,
    PASSWD,
    PKG_OLD,
    TIMED_OUT,
    ci_argv,
    mk_tree,
    ok,
    versions_argv,
)

UNREACH = TargetUnreachable("app1", "ssh: connect to host app1.example.lan port 22: timed out")
P_PKG = "node_modules/examplepkg"
P_ADDED = "node_modules/newdep"
P_REMOVED = "node_modules/olddep"
CHANGES = (Change(P_PKG, "1.2.0", "1.2.3"), Change(P_ADDED, None, "0.4.0"))
BEFORE = {P_PKG: "1.2.0", P_REMOVED: "3.1.0"}  # what apply records: changed + removed
PATHS = [P_PKG, P_ADDED, P_REMOVED]
BACK = {P_PKG: "1.2.0", P_ADDED: None, P_REMOVED: "3.1.0"}


def mk_res(
    *,
    install_sent=True,
    restored=None,
    backups=(MAN_BAK, LOCK_BAK),
    changes=CHANGES,
    before=BEFORE,
    write_sent=None,
):
    dec = None if changes is None else Decision("apply", "eligible", None, changes)
    return LaneResult(
        "failed",
        True,
        dec,
        (Step("install", True, "npm ci"),),
        tuple(backups),
        (),
        install_sent=install_sent,
        before=dict(before),
        after={P_PKG: "1.2.3", P_ADDED: "0.4.0"},
        manifest_restored=restored,
        write_sent=install_sent if write_sent is None else write_sent,
    )


def uid():
    return (["id", "-u", "--", OWNER], None, ok(b"1001\n"))


def restore(live, bak, data, reread=None):
    return [
        (["cat", "--", bak], OWNER, ok(data)),
        (["tee", "--", live], OWNER, ok(data), data),
        (["cat", "--", live], OWNER, ok(data if reread is None else reread)),
    ]


def manifests():
    return [*restore(MAN, MAN_BAK, PKG_OLD), *restore(LOCK, LOCK_BAK, LOCK_OLD)]


def home():
    return (["getent", "passwd", "--", OWNER], None, ok(PASSWD))


def ci(res=None):
    return (ci_argv(), OWNER, res or ok())


def versions(got=None):
    return (versions_argv(PATHS), OWNER, ok(json.dumps(BACK if got is None else got).encode()))


def run(script, res=None) -> tuple[RollbackResult, FakeRunner]:
    r = FakeRunner(script)
    out = rollback_npm(r, mk_tree(), mk_res() if res is None else res)
    r.assert_done()
    for s in out.steps:  # FakeRunner raises AssertionError on a mismatch; rollback swallows it
        assert "AssertionError" not in s.detail, s
    return out, r


def failed(out):
    return [s for s in out.steps if not s.ok]


# ------------------------------------------------------------------------------- tests


def test_happy_path_restores_in_place_then_npm_ci_then_old_versions():
    """0022: package.json then the lock, each `cat` backup -> `tee` live -> re-read; then
    npm ci as the owner with the owner's home; then the versions read."""
    out, r = run([uid(), *manifests(), home(), ci(), versions()])
    assert out.ok is True and out.all_checks_ran is True
    assert failed(out) == []
    ci_call = next(c for c in r.calls if c.argv == ci_argv())
    assert ci_call.as_user == OWNER and ci_call.home == HOME and ci_call.timeout == 900.0
    ver = next(c for c in r.calls if c.argv[:2] == ["node", "-e"])
    assert ver.home == HOME
    tees = [c.argv[2] for c in r.calls if c.argv[0] == "tee"]
    assert tees == [MAN, LOCK]  # package.json first
    assert not any(c.argv[0] in ("cp", "mv", "rm") for c in r.calls)  # in place only


def test_nothing_sent_is_nothing_to_roll_back():
    out, r = run([], mk_res(install_sent=False))
    assert out.ok and out.all_checks_ran
    assert out.steps == (Step("rollback", True, "nothing to roll back"),)
    assert r.calls == []


def test_written_but_not_installed_restores_the_manifests_only():
    """Final review I1: the manifests may have been written, the install never sent: restore
    both in place and verify them; no npm ci (node_modules was never touched)."""
    out, r = run([uid(), *manifests()], mk_res(install_sent=False, write_sent=True))
    assert out.ok is True and out.all_checks_ran is True
    assert not any(c.argv[0] == "npm" for c in r.calls)
    assert [c.argv[2] for c in r.calls if c.argv[0] == "tee"] == [MAN, LOCK]


@pytest.mark.parametrize("restored", [None, False])
def test_written_restore_unproven_and_unreachable_is_not_ok(restored):
    res = mk_res(install_sent=False, write_sent=True, restored=restored)
    out, _ = run([uid(), (["cat", "--", MAN_BAK], OWNER, UNREACH), (["cat", "--", LOCK_BAK], OWNER, UNREACH)], res)  # fmt: skip
    assert out.ok is False and out.all_checks_ran is False


def test_written_and_restored_by_the_lane_is_nothing_to_roll_back():
    out, r = run([], mk_res(install_sent=False, write_sent=True, restored=True))
    assert out.ok and r.calls == []


def test_manifest_restored_by_the_lane_skips_the_restore():
    out, r = run([uid(), home(), ci(), versions()], mk_res(restored=True))
    assert out.ok and out.all_checks_ran
    assert not any(c.argv[0] in ("tee", "cat") for c in r.calls)


def test_manifest_restore_attempted_but_not_verified_is_restored_again():
    """Ruling 4: False (attempted, not verified) restores just like None."""
    out, _ = run([uid(), *manifests(), home(), ci(), versions()], mk_res(restored=False))
    assert out.ok


def test_old_version_not_restored_is_not_ok():
    got = dict(BACK, **{P_PKG: "1.2.3"})
    out, _ = run([uid(), *manifests(), home(), ci(), versions(got)])
    assert out.ok is False and out.all_checks_ran is True
    (bad,) = failed(out)
    assert bad.name == "rollback_verify" and P_PKG in bad.detail and "1.2.0" in bad.detail


def test_added_path_still_present_is_not_ok():
    out, _ = run([uid(), *manifests(), home(), ci(), versions(dict(BACK, **{P_ADDED: "0.4.0"}))])
    assert out.ok is False
    assert P_ADDED in failed(out)[0].detail


def test_removed_path_must_come_back_at_its_old_version():
    out, _ = run(
        [uid(), *manifests(), home(), ci(), versions(dict(BACK, **{P_REMOVED: None})),
         (["cat", "--", LOCK], OWNER, ok(LOCK_OLD))]  # may the old lock leave it out here? no
    )  # fmt: skip
    assert out.ok is False
    assert P_REMOVED in failed(out)[0].detail


@pytest.mark.parametrize("backups", [(LOCK_BAK,), (MAN_BAK,), ()])
def test_backup_missing_is_not_ok_and_no_npm_ci(backups):
    script = [uid()]
    if MAN_BAK in backups:
        script += restore(MAN, MAN_BAK, PKG_OLD)
    if LOCK_BAK in backups:
        script += restore(LOCK, LOCK_BAK, LOCK_OLD)
    out, r = run(script, mk_res(backups=backups))
    assert out.ok is False
    assert any(s.name == "rollback_manifest" and "backup not found" in s.detail for s in out.steps)
    assert not any(c.argv[:2] == ["npm", "ci"] for c in r.calls)


def test_restore_reread_differs_is_not_ok_and_no_npm_ci():
    script = [
        uid(),
        *restore(MAN, MAN_BAK, PKG_OLD, reread=b"{}"),
        *restore(LOCK, LOCK_BAK, LOCK_OLD),
    ]
    out, r = run(script)
    assert out.ok is False
    assert any("NOT verified" in s.detail for s in failed(out))
    assert not any(c.argv[:2] == ["npm", "ci"] for c in r.calls)


def test_npm_ci_fails_is_not_ok_but_versions_still_read():
    out, _ = run([uid(), *manifests(), home(), ci(ok(rc=1)), versions()])
    assert out.ok is False and out.all_checks_ran is True
    assert [s.name for s in failed(out)] == ["rollback_install"]


@pytest.mark.parametrize("fail", [UNREACH, TIMED_OUT])
def test_runner_failure_is_not_ok_and_not_all_checks_ran(fail):
    out, _ = run([uid(), *manifests(), home(), ci(fail), versions()])
    assert out.ok is False and out.all_checks_ran is False


def test_unreadable_versions_is_not_all_checks_ran():
    out, _ = run([uid(), *manifests(), home(), ci(), (versions_argv(PATHS), OWNER, ok(b"nope"))])
    assert out.ok is False and out.all_checks_ran is False


def test_root_owner_writes_nothing():
    out, r = run([(["id", "-u", "--", OWNER], None, ok(b"0\n"))])
    assert out.ok is False and out.all_checks_ran is False
    assert len(r.calls) == 1


def test_never_raises_a_runner_that_raises_on_every_call():
    """Ruling 6: the owner check is the first call; its exception is swallowed there and
    recorded as an unresolved owner, so nothing else is sent."""
    calls = []

    class Boom:
        def run(self, argv, **k):
            calls.append(argv)
            raise RuntimeError("kaboom")

    out = rollback_npm(Boom(), mk_tree(), mk_res())
    assert out.ok is False and out.all_checks_ran is False
    assert out.steps == (Step("owner", False, f"cannot resolve tree owner {OWNER}"),)
    assert calls == [["id", "-u", "--", OWNER]]


def test_never_raises_an_exception_inside_the_rollback_is_a_recorded_miss():
    """Ruling 6: an exception raised by the rollback's own code (a backup entry that is not
    a str) is the step `unexpected_error`: not ok, all_checks_ran False."""
    r = FakeRunner([uid()])
    out = rollback_npm(r, mk_tree(), mk_res(backups=(42, LOCK_BAK)))
    r.assert_done()
    assert out.ok is False and out.all_checks_ran is False
    (bad,) = failed(out)
    assert bad.name == "unexpected_error" and "AttributeError" in bad.detail


def test_no_decision_verifies_the_recorded_before_paths():
    """decision None: the touched paths come from `res.before` alone (changed + removed)."""
    paths = sorted(BEFORE)
    got = {P_PKG: "1.2.0", P_REMOVED: "3.1.0"}
    script = [
        uid(),
        *manifests(),
        home(),
        ci(),
        (versions_argv(paths), OWNER, ok(json.dumps(got).encode())),
    ]
    out, r = run(script, mk_res(changes=None))
    assert out.ok is True and out.all_checks_ran is True
    ver = next(c for c in r.calls if c.argv[:2] == ["node", "-e"])
    assert json.loads(ver.argv[-1]) == paths


def test_no_decision_and_no_before_is_a_miss_not_a_pass():
    """Nothing recorded to compare to: the restore and npm ci still run, but the rollback is
    never proven (0021: a check that could not run is not a pass)."""
    out, r = run([uid(), *manifests(), home(), ci()], mk_res(changes=None, before={}))
    assert out.ok is False and out.all_checks_ran is False
    (bad,) = failed(out)
    assert bad.name == "rollback_verify" and "no touched lock path" in bad.detail
    assert not any(c.argv[:2] == ["node", "-e"] for c in r.calls)


def test_npm_lane_rollback_is_rollback_npm():
    out = NPM_LANE.rollback(FakeRunner([]), mk_tree(), mk_res(install_sent=False))
    assert out.ok and out.steps[0].detail == "nothing to roll back"
