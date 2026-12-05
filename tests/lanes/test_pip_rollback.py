# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""pip rollback (decision 0022): old versions back, added packages gone, manifest restored,
both verified by outcome; never raises, and an unproven rollback is not ok (0026)."""

from __future__ import annotations

import dataclasses

import pytest

from autohotfix.engine.decide import Change, Decision
from autohotfix.lanes.pip import RollbackResult, rollback_pip
from autohotfix.lanes.result import LaneResult, Step
from autohotfix.target.runner import FakeRunner, Result, TargetUnreachable
from tests.lanes.test_pip_lane import (
    NEW_TEXT,
    OLD_TEXT,
    OWNER,
    Cmd,
    fp,
    mk_tree,
    ok,
    uid_entry,
)

C = Cmd()
BEFORE = {"examplepkg": "1.2.0", "flask": "3.0.0", "pip": "24.0"}
AFTER = {"examplepkg": "1.2.3", "flask": "3.0.0", "newdep": "0.4.0", "pip": "24.0"}
UNREACH = TargetUnreachable("app1", "ssh: connect to host app1.example.lan port 22: timed out")
CHANGES = (Change("examplepkg", "1.2.0", "1.2.3"), Change("newdep", None, "0.4.0"))


def mk_res(changes=CHANGES, *, install_sent=True, restored=None, backups=(C.bak,)):
    dec = Decision("apply", "eligible", None, changes) if changes is not None else None
    return LaneResult(
        "failed",
        True,
        dec,
        (Step("install", True, "x"),),
        tuple(backups),
        (),
        install_sent=install_sent,
        before=dict(BEFORE),
        after=dict(AFTER),
        manifest_restored=restored,
    )


def uninstall(*names):
    return [C.py, "-I", "-m", "pip", "uninstall", "-y", "--disable-pip-version-check", *names]


def probe():
    return (C.probe("venv"), OWNER, ok())


def manifest_entries(bak_bytes=OLD_TEXT, reread=OLD_TEXT):
    return [
        (["cat", "--", C.bak], OWNER, ok(bak_bytes)),
        (C.tee(), OWNER, ok(bak_bytes), bak_bytes),
        (C.cat_man(), OWNER, ok(reread)),
    ]


def run(script, res=None):
    r = FakeRunner([uid_entry(), *script])
    out = rollback_pip(r, mk_tree(), mk_res() if res is None else res)
    r.assert_done()
    _no_script_error(out)
    return out, r


def _no_script_error(out):
    """FakeRunner raises AssertionError on an unscripted call; the rollback would swallow it."""
    for s in out.steps:
        assert "AssertionError" not in s.detail, s


def test_happy_rollback_exact_argv_order():
    out, r = run(
        [
            probe(),
            (C.rollback_install("examplepkg==1.2.0"), OWNER, ok()),
            (uninstall("newdep"), OWNER, ok()),
            (C.fingerprint(), OWNER, fp(NEW_TEXT, BEFORE)),
            *manifest_entries(),
        ]
    )
    assert isinstance(out, RollbackResult)
    assert out.ok and out.all_checks_ran, out.steps
    assert all(c.timeout == 600 for c in r.calls[2:4])
    assert dataclasses.is_dataclass(out)
    with pytest.raises(dataclasses.FrozenInstanceError):
        out.ok = False  # type: ignore[misc]


def test_install_names_sorted_and_dotvenv_probe():
    changes = (
        Change("zeta", "2.0", "2.1"),
        Change("alpha", "1.0", "1.1"),
        Change("yy", None, "1"),
        Change("bb", None, "1"),
    )
    before = {"zeta": "2.0", "alpha": "1.0"}
    c = Cmd(venv=".venv")
    res = dataclasses.replace(mk_res(changes), before=before)
    r = FakeRunner(
        [
            uid_entry(),
            (C.probe("venv"), OWNER, ok(rc=1)),
            (C.probe(".venv"), OWNER, ok()),
            (c.rollback_install("alpha==1.0", "zeta==2.0"), OWNER, ok()),
            ([c.py, *uninstall("bb", "yy")[1:]], OWNER, ok()),
            (c.fingerprint(), OWNER, fp(NEW_TEXT, before)),
            *manifest_entries(),
        ]
    )
    out = rollback_pip(r, mk_tree(), res)
    r.assert_done()
    _no_script_error(out)
    assert out.ok and out.all_checks_ran, out.steps


def test_new_package_only_is_uninstalled():
    res = mk_res((Change("newdep", None, "0.4.0"),))
    out, _ = run(
        [
            probe(),
            (uninstall("newdep"), OWNER, ok()),
            (C.fingerprint(), OWNER, fp(NEW_TEXT, BEFORE)),
            *manifest_entries(),
        ],
        res,
    )
    assert out.ok and out.all_checks_ran, out.steps


def test_old_wheel_download_fails_still_uninstalls_and_restores_manifest():
    still_new = {**BEFORE, "examplepkg": "1.2.3"}
    out, _ = run(
        [
            probe(),
            (
                C.rollback_install("examplepkg==1.2.0"),
                OWNER,
                Result(1, b"", b"No matching distribution"),
            ),
            (uninstall("newdep"), OWNER, ok()),
            (C.fingerprint(), OWNER, fp(NEW_TEXT, still_new)),
            *manifest_entries(),
        ]
    )
    assert not out.ok
    assert out.all_checks_ran
    assert any(s.name == "rollback_install" and not s.ok for s in out.steps)
    assert any(s.name == "rollback_manifest" and s.ok for s in out.steps)


def test_fingerprint_still_shows_new_version_not_ok():
    out, _ = run(
        [
            probe(),
            (C.rollback_install("examplepkg==1.2.0"), OWNER, ok()),
            (uninstall("newdep"), OWNER, ok()),
            (C.fingerprint(), OWNER, fp(NEW_TEXT, AFTER)),
            *manifest_entries(),
        ]
    )
    assert not out.ok and out.all_checks_ran
    v = next(s for s in out.steps if s.name == "rollback_verify")
    assert not v.ok and "examplepkg" in v.detail and "newdep" in v.detail


def test_other_package_differs_fails_and_is_named():
    drifted = {**BEFORE, "flask": "3.1.0"}
    out, _ = run(
        [
            probe(),
            (C.rollback_install("examplepkg==1.2.0"), OWNER, ok()),
            (uninstall("newdep"), OWNER, ok()),
            (C.fingerprint(), OWNER, fp(NEW_TEXT, drifted)),
            *manifest_entries(),
        ]
    )
    assert not out.ok
    v = next(s for s in out.steps if s.name == "rollback_verify")
    assert "flask" in v.detail


def test_pep440_equal_version_counts_as_restored():
    out, _ = run(
        [
            probe(),
            (C.rollback_install("examplepkg==1.2.0"), OWNER, ok()),
            (uninstall("newdep"), OWNER, ok()),
            (C.fingerprint(), OWNER, fp(NEW_TEXT, {**BEFORE, "examplepkg": "1.2"})),
            *manifest_entries(),
        ]
    )
    assert out.ok, out.steps


def test_manifest_already_restored_no_manifest_write():
    out, r = run(
        [
            probe(),
            (C.rollback_install("examplepkg==1.2.0"), OWNER, ok()),
            (uninstall("newdep"), OWNER, ok()),
            (C.fingerprint(), OWNER, fp(OLD_TEXT, BEFORE)),
        ],
        mk_res(restored=True),
    )
    assert out.ok and out.all_checks_ran, out.steps
    assert not any(c.argv[0] in ("tee", "cat", "cp") for c in r.calls)


@pytest.mark.parametrize("backups", [(), (C.bak, C.bak + "x"), ("/srv/exampleapp/other.bak.1",)])
def test_backup_missing_or_ambiguous_not_ok(backups):
    out, r = run(
        [
            probe(),
            (C.rollback_install("examplepkg==1.2.0"), OWNER, ok()),
            (uninstall("newdep"), OWNER, ok()),
            (C.fingerprint(), OWNER, fp(NEW_TEXT, BEFORE)),
        ],
        mk_res(backups=backups),
    )
    assert not out.ok
    m = next(s for s in out.steps if s.name == "rollback_manifest")
    assert not m.ok and "backup not found" in m.detail
    assert not any(c.argv[0] in ("tee", "cp") for c in r.calls)


def test_manifest_reread_differs_not_ok():
    out, _ = run(
        [
            probe(),
            (C.rollback_install("examplepkg==1.2.0"), OWNER, ok()),
            (uninstall("newdep"), OWNER, ok()),
            (C.fingerprint(), OWNER, fp(NEW_TEXT, BEFORE)),
            *manifest_entries(reread=NEW_TEXT),
        ]
    )
    assert not out.ok and out.all_checks_ran


def test_manifest_write_failure_not_ok():
    out, _ = run(
        [
            probe(),
            (C.rollback_install("examplepkg==1.2.0"), OWNER, ok()),
            (uninstall("newdep"), OWNER, ok()),
            (C.fingerprint(), OWNER, fp(NEW_TEXT, BEFORE)),
            (["cat", "--", C.bak], OWNER, ok(OLD_TEXT)),
            (C.tee(), OWNER, Result(1, b"", b"Permission denied"), OLD_TEXT),
            (C.cat_man(), OWNER, ok(NEW_TEXT)),
        ]
    )
    assert not out.ok


def test_unreachable_mid_rollback_not_ok_all_checks_false():
    out, _ = run(
        [
            probe(),
            (C.rollback_install("examplepkg==1.2.0"), OWNER, ok()),
            (uninstall("newdep"), OWNER, UNREACH),
            (C.fingerprint(), OWNER, UNREACH),
            (["cat", "--", C.bak], OWNER, UNREACH),
        ]
    )
    assert not out.ok and not out.all_checks_ran
    names = [s.name for s in out.steps]
    assert "rollback_uninstall" in names and "rollback_verify" in names


def test_probe_failure_not_ok_all_checks_false():
    out, _ = run(
        [
            (C.probe("venv"), OWNER, UNREACH),
            *manifest_entries(),
        ]
    )
    assert not out.ok and not out.all_checks_ran


@pytest.mark.parametrize(
    "res",
    [
        mk_res(install_sent=False),
        mk_res(None, restored=True),
        mk_res((), restored=True),
        mk_res((Change("examplepkg", "1.2.0", "1.2.0"),), restored=True),
    ],
)
def test_nothing_to_roll_back_no_runner_call(res):
    r = FakeRunner([])
    out = rollback_pip(r, mk_tree(), res)
    assert out == RollbackResult(True, True, (Step("rollback", True, "nothing to roll back"),))
    assert r.calls == []


def test_never_raises_on_unexpected_exception():
    out, _ = run([(C.probe("venv"), OWNER, RuntimeError("boom")), *manifest_entries()])
    assert not out.ok and not out.all_checks_ran
    assert any("boom" in s.detail for s in out.steps)


# ---------------------------------------------------------------- fix round 1


def _owner_tree(owner):
    return dataclasses.replace(mk_tree(), owner=owner)


def test_root_owner_refused_with_no_runner_call():
    r = FakeRunner([])
    out = rollback_pip(r, _owner_tree("root"), mk_res())
    assert not out.ok and not out.all_checks_ran
    assert r.calls == []
    assert out.steps[0].name == "owner" and "root" in out.steps[0].detail


@pytest.mark.parametrize(
    "uid_res", [ok(b"0\n"), ok(b"nope\n"), Result(1, b"", b"no such user"), UNREACH]
)
def test_owner_uid_zero_or_unresolved_only_that_call(uid_res):
    r = FakeRunner([uid_entry(res=uid_res)])
    out = rollback_pip(r, mk_tree(), mk_res())
    r.assert_done()
    _no_script_error(out)
    assert not out.ok and not out.all_checks_ran
    assert [s.name for s in out.steps] == ["owner"]


def test_empty_before_never_ok_but_still_restores():
    res = dataclasses.replace(mk_res((Change("examplepkg", "1.2.0", "1.2.3"),)), before={})
    out, _ = run(
        [
            probe(),
            (C.rollback_install("examplepkg==1.2.0"), OWNER, ok()),
            (C.fingerprint(), OWNER, fp(NEW_TEXT, {"examplepkg": "1.2.0"})),
            *manifest_entries(),
        ],
        res,
    )
    assert not out.ok and not out.all_checks_ran
    assert any("no pre-plan fingerprint" in s.detail for s in out.steps)
    assert any(s.name == "rollback_manifest" and s.ok for s in out.steps)


def test_exception_in_packages_still_restores_manifest():
    out, _ = run(
        [
            probe(),
            (C.rollback_install("examplepkg==1.2.0"), OWNER, OSError("disk gone")),
            *manifest_entries(),
        ]
    )
    assert not out.ok and not out.all_checks_ran
    assert any(s.name == "unexpected_error" and "disk gone" in s.detail for s in out.steps)
    assert any(s.name == "rollback_manifest" and s.ok for s in out.steps)


def test_exception_in_manifest_recorded():
    out, _ = run(
        [
            probe(),
            (C.rollback_install("examplepkg==1.2.0"), OWNER, ok()),
            (uninstall("newdep"), OWNER, ok()),
            (C.fingerprint(), OWNER, fp(NEW_TEXT, BEFORE)),
            (["cat", "--", C.bak], OWNER, OSError("io")),
        ]
    )
    assert not out.ok and not out.all_checks_ran
    assert any(s.name == "rollback_verify" and s.ok for s in out.steps)
    # final review M9: the exception itself is recorded, by name and type
    (err,) = [s for s in out.steps if s.name == "unexpected_error"]
    assert not err.ok and err.detail.startswith("OSError") and "io" in err.detail


@pytest.mark.parametrize("changes", [None, (), (Change("examplepkg", "1.2.0", "1.2.0"),)])
def test_no_package_changes_still_restores_manifest(changes):
    out, r = run(manifest_entries(), mk_res(changes))
    assert out.ok and out.all_checks_ran, out.steps
    assert not any("pip" in c.argv for c in r.calls)
