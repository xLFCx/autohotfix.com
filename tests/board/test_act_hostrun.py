# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The host page's Reboot and Revert buttons (launch review B8; decisions 0049 r10, 0027 and
0069 as amended 2026-12-05): each runs the CLI command's own function (`_cli_reboot.reboot_one`,
`_cli_revert._show` + `_locked`) with the board's keys, behind the session, CSRF, serve flags
and setup lock. The fakes of tests/test_cli_reboot.py and tests/test_cli_revert.py: no host,
no hypervisor, no network."""

from __future__ import annotations

import pytest

from autohotfix import _cli_reboot, _cli_revert
from autohotfix.board import app as board_app
from tests.board._pages_env import app_client
from tests.board.test_act import BY, WHY, _csrf, _loc, _msg
from tests.engine.test_run_reboot import _cfgdoc, _hostdoc
from tests.test_cli_reboot import OUTSIDE, mk  # noqa: F401
from tests.test_cli_revert import HOLD_WHY, SNAP, R


def _board(env, tmp_path):
    c = app_client(env, tmp_path)
    c.ctx.importer = board_app.ImportCfg(env.keys, env.tmp / "kh")
    c.ctx.background = lambda fn: fn()  # the job runs inline: its message is the next page's
    return c


def _post(c, name, csrf=None, **fields):
    form = {"csrf": _csrf(c) if csrf is None else csrf, "by": BY, "reason": WHY}
    return c.call("POST", f"/act/{name}", form | fields)


# --- reboot -------------------------------------------------------------------------------------


def test_reboot_button_runs_the_cli_reboot_and_records_via(mk, tmp_path):  # noqa: F811
    """B8 point 2 (0049 r10): the button is `reboot_one`, the function `autohotfix reboot`
    runs; its change rows carry the person, `outside_window` and via="board"."""
    e = mk(_cfgdoc([_hostdoc("web1", 101, window=OUTSIDE)]))
    c = _board(e, tmp_path)
    r = _post(c, "reboot_now", host="web1", outside="yes")
    assert r["status"] == 303 and _loc(r) == "/hosts/web1"
    assert _msg(c, r).startswith("reboot web1: passed")
    want = {"by": BY, "reason": WHY, "outside_window": True, "via": "board"}
    (ch,) = e.rows("change_reboot")
    assert {k: ch.payload["waivers"][k] for k in want} == want


def test_reboot_button_calls_reboot_one_with_the_boards_paths(mk, tmp_path, monkeypatch):  # noqa: F811
    e = mk(_cfgdoc([_hostdoc("web1", 101)]))
    c = _board(e, tmp_path)
    seen = []

    def spy(ctx, host, by, reason, outside, via=None):
        seen.append((ctx.keys_dir, ctx.known_hosts, ctx.secrets_dir, host, by, reason, outside,
                     via))  # fmt: skip
        return 2, {"outcome": "did_not_run", "row": {"why": "nothing asks"}}

    monkeypatch.setattr(_cli_reboot, "reboot_one", spy)
    assert _msg(c, _post(c, "reboot_now", host="web1", outside="no")) == (
        "reboot web1: did_not_run: nothing asks"
    )
    assert seen == [(e.keys, e.tmp / "kh", c.ctx.secrets_dir, "web1", BY, WHY, False, "board")]


@pytest.mark.parametrize(
    ("change", "outside", "why"),
    [
        ({"window": OUTSIDE}, "no", "outside the reboot window"),
        ({"reboot": "never"}, "yes", "reboot is never for this host (web1)"),
        ({"approved": False}, "yes", "host web1 is not approved"),
    ],
)
def test_reboot_button_refuses_before_anything_runs(mk, tmp_path, monkeypatch, change, outside,  # noqa: F811
                                                    why):  # fmt: skip
    h = _hostdoc("web1", 101, window=change.pop("window", ("10:00", "14:00")))
    e = mk(_cfgdoc([h | change]))
    c = _board(e, tmp_path)
    ran = []
    monkeypatch.setattr(c.ctx, "background", ran.append)
    msg = _msg(c, _post(c, "reboot_now", host="web1", outside=outside))
    assert msg.startswith("reboot web1: refused: ") and why in msg
    assert ran == [] and e.rows("change_started") == []


def test_reboot_button_with_the_kill_switch_runs_nothing(mk, tmp_path):  # noqa: F811
    """Fix round 1: the kill switch (0034) stops the board's reboot as it stops the CLI's."""
    from autohotfix.state.controls import KILL_SET

    e = mk(_cfgdoc([_hostdoc("web1", 101)]))
    e.append(KILL_SET, None, {"by": "op", "reason": "incident"})
    c = _board(e, tmp_path)
    msg = _msg(c, _post(c, "reboot_now", host="web1", outside="no"))
    assert msg.startswith("reboot web1: did_not_run") and "kill" in msg
    assert e.rig.calls == [] and e.rows("change_started") == []


def test_a_second_reboot_click_while_one_runs_runs_nothing(mk, tmp_path):  # noqa: F811
    """Fix round 1: a second click while the first holds the host lock (0032) is not run."""
    from autohotfix.state.lock import host_lock

    e = mk(_cfgdoc([_hostdoc("web1", 101)]))
    c = _board(e, tmp_path)
    with host_lock(e.state, "web1", timeout_s=0.0):  # the first click's turn holds it
        msg = _msg(c, _post(c, "reboot_now", host="web1", outside="no"))
    assert msg.startswith("reboot web1: did_not_run") and "lock" in msg
    assert e.rig.calls == [] and e.rows("change_started") == []


@pytest.mark.parametrize(
    ("fields", "bad"),
    [({"host": "web9", "outside": "no"}, "host"), ({"host": "web1", "outside": "maybe"}, "outside"),
     ({"host": "web1"}, "outside"), ({"host": "web1", "outside": "no", "by": ""}, "by")],
)  # fmt: skip
def test_reboot_button_bad_field_is_400(mk, tmp_path, fields, bad):  # noqa: F811
    e = mk(_cfgdoc([_hostdoc("web1", 101)]))
    c = _board(e, tmp_path)
    r = _post(c, "reboot_now", **fields)
    assert r["status"] == 400 and f"bad request: {bad}" in r["body"]


@pytest.mark.parametrize("name", ["reboot_now", "revert", "notify_set"])
def test_buttons_need_login_csrf_and_the_serve_flags(mk, tmp_path, name):  # noqa: F811
    e = mk(_cfgdoc([_hostdoc("web1", 101)]))
    c = _board(e, tmp_path)
    assert _post(c, name, csrf="wrong", host="web1")["status"] == 403
    form = {"csrf": _csrf(c), "host": "web1"}
    r = c.call("POST", f"/act/{name}", form, cookies={})
    assert r["status"] == 303 and _loc(r) == "/login"
    c.ctx.importer = None
    assert _post(c, name, host="web1")["status"] == 404
    assert e.rows("change_started") == []


# --- revert -------------------------------------------------------------------------------------


@pytest.fixture
def rv(tmp_path, monkeypatch):
    (tmp_path / "r").mkdir()
    r = R(tmp_path / "r", monkeypatch)
    return r, _board(r.env, tmp_path)


def test_revert_button_runs_revert_apply_and_holds_the_host(rv):
    """B8 point 4 (decision 0027): the button re-selects and re-proves like `revert apply`,
    writes the hold FIRST, then `snapshot_revert` with via="board"."""
    r, c = rv
    r.net()
    res = _post(c, "revert", host="web1", snapshot=SNAP, confirm=SNAP, unreachable="no")
    assert _loc(res) == "/hosts/web1"
    assert _msg(c, res) == f"revert web1 to {SNAP}: done; {HOLD_WHY}"
    assert r.backend.reverts == [("snapshot", SNAP)]
    assert r.backend.kinds_at_call[0][-1] == "host_hold"  # the hold before the call
    (rev,) = r.env.rows("snapshot_revert")
    assert rev.payload["via"] == "board" and rev.payload["by"] == BY and rev.payload["ok"]
    assert r.env.rows("host_hold")[0].payload["via"] == "board"


def test_revert_button_calls_the_cli_functions(rv, monkeypatch):
    r, c = rv
    r.net()
    seen = []
    real_show = _cli_revert._show

    def show(a):
        seen.append(("show", a.host, a.snapshot))
        return real_show(a)

    def locked(a):
        seen.append(("locked", a.confirm, a.target_unreachable, a.keys_dir, a.key, a.via))
        return 0, {"hold": "held"}

    monkeypatch.setattr(_cli_revert, "_show", show)
    monkeypatch.setattr(_cli_revert, "_locked", locked)
    _msg(c, _post(c, "revert", host="web1", snapshot=SNAP, confirm=SNAP, unreachable="yes"))
    assert seen == [("show", "web1", SNAP), ("locked", SNAP, True, r.env.keys, None, "board")]


@pytest.mark.parametrize(
    ("setup", "confirm", "why"),
    [
        (lambda r: r.net(), "not-the-name", "type the snapshot name exactly"),
        (lambda r: None, SNAP, "not a recorded snapshot of web1"),
        (lambda r: r.net(kind="backup"), SNAP, "restore"),
    ],
)
def test_revert_refusals_write_nothing(rv, setup, confirm, why):
    r, c = rv
    setup(r)
    n = len(r.env.rows())
    msg = _msg(c, _post(c, "revert", host="web1", snapshot=SNAP, confirm=confirm,
                        unreachable="no"))  # fmt: skip
    assert msg.startswith(f"revert web1 to {SNAP}: refused: ") and why in msg
    assert r.backend.reverts == [] and len(r.env.rows()) == n


def test_revert_failure_after_the_call_keeps_the_hold(tmp_path, monkeypatch, capfd):
    from autohotfix.hypervisor.base import HvFailed

    (tmp_path / "r").mkdir()
    r = R(tmp_path / "r", monkeypatch, revert_raises=HvFailed("rollback task failed"))
    c = _board(r.env, tmp_path)
    r.net()
    msg = _msg(c, _post(c, "revert", host="web1", snapshot=SNAP, confirm=SNAP, unreachable="no"))
    assert msg == f"revert web1 to {SNAP}: failed; the host stays held: see its rows"
    assert r.env.rows("host_hold") and r.env.rows("snapshot_revert")[0].payload["ok"] is False
    err = capfd.readouterr().err
    assert "rollback task failed" not in err  # the CLI's failure line is not the board's log
    assert err.splitlines()[0] == "board: revert started"
    assert err.splitlines()[-1] == "board: revert failed"


def test_unreachable_target_needs_the_box(tmp_path, monkeypatch):
    (tmp_path / "r").mkdir()
    r = R(tmp_path / "r", monkeypatch, runner=OSError("no key file"))
    c = _board(r.env, tmp_path)
    r.net()
    msg = _msg(c, _post(c, "revert", host="web1", snapshot=SNAP, confirm=SNAP, unreachable="no"))
    assert "cannot reach host web1 over SSH" in msg and r.backend.reverts == []
    assert "target-unreachable" not in msg  # the board names its own box, not the CLI flag
    msg = _msg(c, _post(c, "revert", host="web1", snapshot=SNAP, confirm=SNAP, unreachable="yes"))
    assert msg.endswith(HOLD_WHY)
    assert r.env.rows("snapshot_revert")[0].payload["target_check"] == "skipped-unreachable"


def test_reboot_button_never_installs_a_held_kernel_package(mk, tmp_path):  # noqa: F811
    """review r1 #2: the board's Reboot button goes through the same package-hold read."""
    from tests.test_cli_reboot import _kernel_apt, _pkg_hold_kernel, _PkgRig

    e = mk(_cfgdoc([_hostdoc("web1", 101, window=OUTSIDE)]), _PkgRig())
    e.extra = {"apt": _kernel_apt()}
    _pkg_hold_kernel(e)
    c = _board(e, tmp_path)
    _post(c, "reboot_now", host="web1", outside="yes")
    assert e.rig.packages == [()]
