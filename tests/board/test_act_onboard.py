# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The onboarding forms with no secret (launch review B8; decisions 0060 r2 and 0069 as amended
2026-12-05): unit pickup/precheck/health, reboot policy and window, the watch toggle (0058),
removing and testing an alert channel. Each is a `person` proposal through
`actions.person_propose` (the `proposals add` path), approved on the proposals page."""

from __future__ import annotations

import pytest

from autohotfix import actions
from autohotfix.board import _act_onboard
from autohotfix.config.write import load_live
from autohotfix.notify import run as nr
from tests.board._pages_env import APP, NOW, app_client, make
from tests.board.test_act import BY, WHY, _count, _csrf, _loc, _msg, _ppost
from tests.engine.test_run import UNIT, _doc, _host

CHAN = {"name": "ops", "kind": "webhook", "url": "https://hooks.example/a", "auth": False}


def _doc_bare():
    """web1 has a unit as inventory proposes it: `restart` and no precheck (B8)."""
    h = _host("web1", "192.0.2.10", [APP])
    h["units"] = [{"name": UNIT, "pickup": "restart"}]
    d = _doc([h, _host("web2", "192.0.2.11", [APP])])
    d["global"]["notify"] = [CHAN]
    return d


@pytest.fixture
def board(tmp_path):
    env = make(tmp_path, _doc_bare())
    return env, app_client(env, tmp_path)


def _post(c, name, back="/hosts/web1", csrf=None, **fields):
    form = {"csrf": _csrf(c) if csrf is None else csrf, "by": BY, "reason": WHY, "back": back}
    return c.call("POST", f"/act/{name}", form | fields)


UNIT_FORM = {"host": "web1", "unit": UNIT, "how": "keep", "how_arg": "", "check_cmd": "",
             "health_url": "", "health_expect": "", "health_clear": "no"}  # fmt: skip


def _props(env):
    s = env.store()
    try:
        return s.open_proposals()
    finally:
        s.close()


def _approve(c, env, base="1"):
    ids = [p.id for p in _props(env)]
    return _msg(c, _ppost(c, "proposals_approve", ids, base=base))


def test_unit_precheck_completes_a_restart_unit_through_proposal_and_approve(board):
    """B8 point 1 (0060 r2 as amended 2026-11-27): a unit proposed with `restart` and no
    precheck gets one from the board; the proposal is approved on Proposals and the config then
    holds the precheck, the health check and the new pickup."""
    env, c = board
    form = UNIT_FORM | {"check_cmd": "/srv/exampleapp/venv/bin/python -c 'import app'",
                        "health_url": "http://192.0.2.10:8080/health", "health_expect": "204",
                        "how": "drain", "how_arg": "30"}  # fmt: skip
    rows = _count(env)
    r = _post(c, "unit_set", **form)
    assert r["status"] == 303 and _loc(r) == "/hosts/web1"
    msg = _msg(c, r)
    assert msg.startswith("done: proposal #") and "approve on Proposals" in msg
    props = _props(env)
    assert sorted(p.path for p in props) == [
        f"hosts[web1].units[{UNIT}].health", f"hosts[web1].units[{UNIT}].pickup",
        f"hosts[web1].units[{UNIT}].precheck",
    ]  # fmt: skip
    assert all(p.source == "person" and p.evidence["via"] == "board" for p in props)
    assert all(p.evidence["by"] == BY and p.evidence["base_version"] == 1 for p in props)
    assert _count(env) == rows  # the proposal is the record: no ledger row (as sign-off)
    assert "approved 3 proposal(s): config is now version 2" in _approve(c, env)
    u = load_live(env.cfg)[1].hosts[0].units[0]
    assert u.precheck.endswith("'import app'") and u.pickup.kind == "drain" and u.pickup.secs == 30
    assert [(h.url, h.expect) for h in u.health] == [("http://192.0.2.10:8080/health", 204)]


def _load(env):
    return load_live(env.cfg)[1]


def test_unit_set_uses_the_proposals_add_function(board, monkeypatch):
    """B8: one shared function, the one `proposals add` calls (0070 r3), with via="board"."""
    _env, c = board
    seen = []
    real = actions.person_propose

    def spy(*a, **kw):
        seen.append((a[2], a[3], a[6]))
        return real(*a, **kw)

    monkeypatch.setattr(actions, "person_propose", spy)
    _msg(c, _post(c, "unit_set", **UNIT_FORM | {"how": "reload"}))
    assert seen == [(f"hosts[web1].units[{UNIT}].pickup", "reload", "board")]


@pytest.mark.parametrize(
    ("over", "why"),
    [
        ({}, _act_onboard.NOTHING),
        ({"how": "restart"}, _act_onboard.NOTHING),  # already restart
        ({"how": "drain"}, "pickup drain needs seconds"),
        ({"how": "drain", "how_arg": "soon"}, "the config would not load"),
        ({"how": "graceful"}, "pickup graceful needs a command"),
        ({"how": "reload", "how_arg": "30"}, "pickup reload takes no seconds or command"),
        ({"how": "keep", "how_arg": "30"}, "pickup keep takes no seconds or command"),
        ({"unit": "other.service", "check_cmd": "true"}, "unit other.service is not in the config"),
        ({"health_url": "ftp://example.test/"}, "the config would not load"),
    ],
)
def test_unit_set_refusals_write_nothing(board, over, why):
    env, c = board
    n = _count(env)
    msg = _msg(c, _post(c, "unit_set", **UNIT_FORM | over))
    assert msg.startswith("refused: ") and why in msg
    assert _props(env) == [] and _count(env) == n


@pytest.mark.parametrize(
    ("field", "value"),
    [("unit", "-x.service"), ("unit", "x"), ("how", "kill"), ("check_cmd", "a\nb"),
     ("health_expect", "99"), ("health_clear", "maybe"), ("host", "web9")],
)  # fmt: skip
def test_unit_set_bad_field_is_400_naming_it(board, field, value):
    env, c = board
    r = _post(c, "unit_set", **UNIT_FORM | {field: value})
    assert r["status"] == 400 and f"bad request: {field}" in r["body"]
    assert value not in r["body"] or len(value) < 3
    assert _props(env) == []


def test_a_second_proposal_for_the_same_path_is_refused(board):
    env, c = board
    _msg(c, _post(c, "unit_set", **UNIT_FORM | {"check_cmd": "true"}))
    msg = _msg(c, _post(c, "unit_set", **UNIT_FORM | {"check_cmd": "false"}))
    assert "is already open: approve or reject it on Proposals first" in msg
    assert len(_props(env)) == 1


@pytest.mark.parametrize("case", ["csrf", "login"])
def test_forms_need_csrf_and_login(board, case):
    env, c = board
    for name, fields in [("unit_set", UNIT_FORM), ("watch_set", {"host": "web1", "watch": "off"}),
                         ("reboot_policy", {"host": "web1", "reboot": "allowed",
                                            "reboot_window": ""}),
                         ("notify_remove", {"channel": "ops"}),
                         ("notify_test", {"channel": "ops"})]:  # fmt: skip
        if case == "csrf":
            r = _post(c, name, csrf="wrong", **fields)
            assert r["status"] == 403, name
        else:
            form = {"csrf": _csrf(c), "by": BY, "reason": WHY, "back": "/"} | fields
            r = c.call("POST", f"/act/{name}", form, cookies={})
            assert r["status"] == 303 and _loc(r) == "/login", name
    assert _props(env) == []


def test_reboot_policy_and_window_through_approve(board):
    """B8 point 2: `reboot` and the reboot window, as two proposals of one submit; the window
    proposal keeps the host's deploy window and time zone."""
    env, c = board
    win = "02:00-04:00, 22:00-23:30"
    r = _post(c, "reboot_policy", host="web1", reboot="allowed", reboot_window=win)
    assert _msg(c, r).startswith("done: proposal #")
    assert sorted(p.path for p in _props(env)) == ["hosts[web1].reboot", "hosts[web1].windows"]
    assert "config is now version 2" in _approve(c, env)
    h = _load(env).hosts[0]
    assert h.reboot == "allowed"
    assert h.windows.reboot == (("02:00", "04:00"), ("22:00", "23:30"))
    assert h.windows.deploy == (("10:00", "14:00"),) and h.windows.tz == "UTC"


@pytest.mark.parametrize(
    ("fields", "why", "code"),
    [
        ({"reboot": "ask", "reboot_window": ""}, _act_onboard.NOTHING, 303),
        ({"reboot": "keep", "reboot_window": "none"}, _act_onboard.NOTHING, 303),
        ({"reboot": "keep", "reboot_window": "25:00-26:00"}, "the config would not load", 303),
        ({"reboot": "sometimes", "reboot_window": ""}, "bad request: reboot", 400),
        ({"reboot": "keep", "reboot_window": "after lunch"}, "bad request: reboot_window", 400),
    ],
)
def test_reboot_policy_refusals(board, fields, why, code):
    env, c = board
    r = _post(c, "reboot_policy", host="web1", **fields)
    assert r["status"] == code
    assert why in (_msg(c, r) if code == 303 else r["body"])
    assert _props(env) == []


def test_watch_toggle_proposes_the_value_and_does_not_change_the_default(board):
    """B8 point 5 (decision 0058): the toggle is a person proposal of
    `hosts[<id>].low_risk_during_watch`; the config default is untouched here."""
    env, c = board
    assert _load(env).hosts[0].low_risk_during_watch is True  # the loader's default (G5 flips it)
    assert _act_onboard.NOTHING in _msg(c, _post(c, "watch_set", host="web1", watch="on"))
    assert _msg(c, _post(c, "watch_set", host="web1", watch="off")).startswith("done: proposal")
    (p,) = _props(env)
    assert (p.path, p.value) == ("hosts[web1].low_risk_during_watch", False)
    _approve(c, env)
    assert _load(env).hosts[0].low_risk_during_watch is False


def test_notify_remove_proposes_the_list_without_the_channel(board):
    """B8 point 3 (0060 r2 as amended 2026-12-05): removing a channel is a `global.notify`
    proposal; an unknown channel is refused."""
    env, c = board
    assert "no alert channel named nope" in _msg(c, _post(c, "notify_remove", back="/setup",
                                                          channel="nope"))  # fmt: skip
    r = _post(c, "notify_remove", back="/setup", channel="OPS")
    assert _loc(r) == "/setup" and _msg(c, r).startswith("done: proposal")
    (p,) = _props(env)
    assert (p.path, p.value, p.host_id) == ("global.notify", [], None)
    _approve(c, env)
    assert _load(env).global_.notify == ()


def test_notify_test_calls_the_cli_function(board, monkeypatch):
    """B8 point 3: "send test alert" is `notify.run.notify_test`, the function `autohotfix
    notify test` calls (decision 0063 r7), with the board's secrets dir."""
    env, c = board
    seen = []

    def spy(ctx, name):
        seen.append((ctx.config_dir, ctx.state, ctx.secrets_dir, ctx.now(), name))
        return 0, {"channel": name, "accepted": True, "why": ""}

    monkeypatch.setattr(nr, "notify_test", spy)
    msg = _msg(c, _post(c, "notify_test", back="/setup", channel="ops"))
    assert msg == "done: test message on ops: accepted"
    assert seen == [(env.cfg, env.state, c.ctx.secrets_dir, NOW, "ops")]
    monkeypatch.setattr(nr, "notify_test", lambda ctx, n: (1, {"channel": n, "accepted": False,
                                                               "why": "HTTP 500"}))  # fmt: skip
    assert _msg(c, _post(c, "notify_test", channel="ops")) == (
        "failed: test message on ops: not accepted: HTTP 500"
    )
    monkeypatch.setattr(nr, "notify_test", lambda ctx, n: (2, f"no channel named {n!r}"))
    assert _msg(c, _post(c, "notify_test", channel="zz")).startswith("refused: no channel")


def test_notify_test_for_real_records_its_row_with_no_network(board, monkeypatch):
    """The real `notify_test` with a fake transport (0041): its `notify_test` row is written."""
    env, c = board
    from autohotfix.notify import transports

    monkeypatch.setattr(transports, "send", lambda ch, s, d, at: None)
    assert _msg(c, _post(c, "notify_test", channel="ops")).endswith("accepted")
    assert env.rows("notify_test")[-1].payload == {"channel": "ops", "accepted": True, "why": ""}


def test_notify_test_sends_outside_the_board_writer_lock(board, monkeypatch):
    """M3 (fix round 1): a test alert's network delivery never holds `_act._LOCK`, so a slow
    channel cannot stall every other board write."""
    from autohotfix.board import _act

    held = []

    def spy(ctx, name):
        held.append(_act._LOCK.locked())
        return 0, {"channel": name, "accepted": True, "why": ""}

    monkeypatch.setattr(nr, "notify_test", spy)
    _env, c = board
    assert _msg(c, _post(c, "notify_test", channel="ops")).endswith("accepted")
    assert held == [False]
