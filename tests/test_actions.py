# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""One implementation of the control writes (decision 0069 r2; 0011, 0033, 0034, 0023, 0025,
0026): the CLI and the board write the same rows and refuse with the same texts."""

from __future__ import annotations

import json
import sqlite3
from datetime import timedelta

import pytest

from autohotfix import actions, cli
from autohotfix.config import load_live
from autohotfix.state import controls as c
from autohotfix.state import needs_human as nh
from autohotfix.state.holds import open_holds
from autohotfix.state.store import Store
from tests.test_cli import NOW, TREE, _doc, env  # noqa: F401 - the shared lane fixture

WHO = actions.Who("alex-example", "maintenance window")
CLI_WHO = ["--by", WHO.by, "--reason", WHO.reason]


def _seed_hold(s: Store) -> None:
    s.ledger_append("host_hold", "web1", {"host": "web1", "tag": "t1", "reason": "rollback failed"})


def _seed_nh(s: Store, n: int = 1) -> None:
    for i in range(n):
        s.ledger_append("change_started", "web1", {"host": "web1", "tag": f"t{i}", "tree": TREE})
        s.ledger_append(
            "change_pip", "web1",
            {"outcome": "failed", "all_checks_ran": True, "mode": "apply", "tag": f"t{i}"},
        )  # fmt: skip


def _seed_all(s: Store) -> None:
    _seed_hold(s)
    _seed_nh(s, 3)


@pytest.fixture
def twin(env, tmp_path):  # noqa: F811
    """A second DB with the same seed, for the action side of a parity check."""
    from autohotfix.approve import bootstrap

    path = tmp_path / "twin.db"
    s = Store(path)
    bootstrap(tmp_path / "cfg2", _doc(), "op", s)
    s.close()
    for p in (env.state, path):
        s = Store(p)
        _seed_all(s)
        s.close()
    return path


def _cli(env, *argv):  # noqa: F811
    code = cli.main([*argv])
    assert code == 0
    s = Store(env.state)
    try:
        return s.ledger()[-1]
    finally:
        s.close()


def _last(path):
    s = Store(path)
    try:
        return s.ledger()[-1]
    finally:
        s.close()


def _same(a, b) -> None:
    assert (a.kind, a.host_id, a.payload) == (b.kind, b.host_id, b.payload)


def _cfg(env):  # noqa: F811
    return load_live(env.cfg)[1]


def test_each_action_row_matches_cli_payload(env, twin):  # noqa: F811
    """0069 r2: with via=None every action appends the row the CLI command appends."""
    st = ["--state", str(env.state)]
    cd = ["--config-dir", str(env.cfg)]
    s = Store(twin)
    try:
        cases = [
            (["kill", "set", *st, *CLI_WHO], lambda: actions.kill(s, "set", WHO, None)),
            (["kill", "clear", *st, *CLI_WHO], lambda: actions.kill(s, "clear", WHO, None)),
            (
                ["pause", "set", *st, *cd, "--host", "web1", "--for", "4h", *CLI_WHO],
                lambda: actions.pause_set(
                    s, _cfg(env), "web1", timedelta(hours=4), cli._now(), WHO, None
                ),
            ),
            (
                ["pause", "release", *st, *cd, "--host", "web1", *CLI_WHO],
                lambda: actions.pause_release(s, _cfg(env), "web1", cli._now(), WHO, None),
            ),
            (
                ["hold", "release", *st, "--host", "web1", *CLI_WHO],
                lambda: actions.hold_release(s, "web1", WHO, None),
            ),
            (
                ["breaker", "resume", *st, *cd, *CLI_WHO],
                lambda: actions.breaker_resume(s, _cfg(env), cli._now(), WHO, None),
            ),
            (
                ["needs-human", "ack", *st, "--host", "web1", "--tag", "t0", *CLI_WHO],
                lambda: actions.needs_human_ack(s, "web1", "t0", WHO, None),
            ),
        ]
        for argv, act in cases:
            row = _cli(env, *argv)
            r = act()
            assert r.code == 0 and isinstance(r.out, dict), (argv, r)
            _same(row, _last(twin))
            assert "via" not in row.payload
    finally:
        s.close()


def test_via_board_adds_only_via(env, twin):  # noqa: F811
    """0069: via="board" adds exactly one key, "via": "board", to each payload."""
    s = Store(twin)
    t = Store(env.state)
    try:
        calls = [
            lambda s, v: actions.kill(s, "set", WHO, v),
            lambda s, v: actions.pause_set(s, _cfg(env), "web1", timedelta(hours=1), NOW, WHO, v),
            lambda s, v: actions.pause_release(s, _cfg(env), "web1", NOW, WHO, v),
            lambda s, v: actions.hold_release(s, "web1", WHO, v),
            lambda s, v: actions.breaker_resume(s, _cfg(env), NOW, WHO, v),
            lambda s, v: actions.needs_human_ack(s, "web1", "t0", WHO, v),
            lambda s, v: actions.kill(s, "clear", WHO, v),
        ]
        for call in calls:
            assert call(t, None).code == 0
            assert call(s, "board").code == 0
            plain, board = t.ledger()[-1], s.ledger()[-1]
            assert (plain.kind, plain.host_id) == (board.kind, board.host_id)
            assert board.payload.pop("via") == "board"
            assert board.payload == plain.payload
    finally:
        s.close()
        t.close()


def test_refusals_match_cli_text(env, twin, capsys):  # noqa: F811
    """0069 r2, 0033, 0034, 0026, 0023, 0025: a refusal is the CLI's text and writes no row."""
    st = ["--state", str(env.state)]
    cd = ["--config-dir", str(env.cfg)]
    s = Store(twin)
    cfg = _cfg(env)
    n0 = len(s.ledger())
    try:

        def cli_err(*argv) -> str:
            capsys.readouterr()
            assert cli.main([*argv]) == 2
            return capsys.readouterr().err.removeprefix("autohotfix: ").rstrip("\n")

        # kill already clear / already set
        assert cli_err("kill", "clear", *st, *CLI_WHO) == actions.kill(s, "clear", WHO, None).out
        assert actions.kill(s, "set", WHO, "board").code == 0
        assert cli.main(["kill", "set", *st, *CLI_WHO]) == 0
        assert cli_err("kill", "set", *st, *CLI_WHO) == actions.kill(s, "set", WHO, None).out
        # unknown host
        bad = cli_err("pause", "release", *st, *cd, "--host", "nope", *CLI_WHO)
        assert bad == actions.pause_release(s, cfg, "nope", NOW, WHO, None).out
        # no open pause
        none = cli_err("pause", "release", *st, *cd, "--host", "web2", *CLI_WHO)
        assert none == actions.pause_release(s, cfg, "web2", NOW, WHO, None).out
        # shortening
        for argv in (["pause", "set", *st, *cd, "--host", "web2", "--for", "24h", *CLI_WHO],):
            assert cli.main(argv) == 0
        assert actions.pause_set(s, cfg, "web2", timedelta(hours=24), NOW, WHO, None).code == 0
        short = cli_err("pause", "set", *st, *cd, "--host", "web2", "--for", "1h", *CLI_WHO)
        assert short == actions.pause_set(s, cfg, "web2", timedelta(hours=1), NOW, WHO, None).out
        assert "release it first to shorten" in short
        # no open hold, no open needs-human, breaker not tripped
        for h in ("web2",):
            e = cli_err("hold", "release", *st, "--host", h, *CLI_WHO)
            assert e == actions.hold_release(s, h, WHO, None).out
        e = cli_err("needs-human", "ack", *st, "--host", "web2", "--tag", "zz", *CLI_WHO)
        assert e == actions.needs_human_ack(s, "web2", "zz", WHO, None).out
        # the seed's 3 needs-human results trip the breaker; resume it, then it is not tripped
        assert cli.main(["breaker", "resume", *st, *cd, *CLI_WHO]) == 0
        assert actions.breaker_resume(s, cfg, NOW, WHO, None).code == 0
        e = cli_err("breaker", "resume", *st, *cd, *CLI_WHO)
        assert e == actions.breaker_resume(s, cfg, NOW, WHO, None).out == "breaker is not tripped"
    finally:
        s.close()
    assert n0 > 0


def test_config_only_pause_refusal_text(env):  # noqa: F811
    """0045, 0033: a pause that only the config holds is refused with the config text."""
    env.reconfig(_doc(paused_until="2026-12-01T00:00:00+00:00"))
    s = Store(env.state)
    try:
        r = actions.pause_release(s, _cfg(env), "web1", NOW, WHO, "board")
        assert r.code == 2
        assert r.out == (
            "host 'web1' is paused in the config (paused_until "
            "2026-12-01T00:00:00+00:00); edit the config to lift it (decision 0045)"
        )
    finally:
        s.close()


def test_readers_accept_via_rows(env):  # noqa: F811
    """0069, 0011: rows written with via="board" read exactly like CLI rows (0034, 0033,
    0026, 0023, 0025)."""
    s = Store(env.state)
    cfg = _cfg(env)
    try:
        _seed_all(s)
        assert actions.kill(s, "set", WHO, "board").code == 0
        flag = c.kill_switch(s)
        assert flag is not None and flag.by == WHO.by and flag.reason == WHO.reason
        assert actions.kill(s, "clear", WHO, "board").code == 0
        assert c.kill_switch(s) is None
        assert actions.pause_set(s, cfg, "web1", timedelta(hours=4), NOW, WHO, "board").code == 0
        p = c.pauses(s, NOW)["web1"]
        assert p.by == WHO.by and p.reason == WHO.reason
        assert actions.pause_release(s, cfg, "web1", NOW, WHO, "board").code == 0
        assert "web1" not in c.pauses(s, NOW)
        assert "web1" in open_holds(s)
        assert actions.hold_release(s, "web1", WHO, "board").code == 0
        assert "web1" not in open_holds(s)
        assert {n.tag for n in nh.open_needs_human(s)} == {"t0", "t1", "t2"}
        assert actions.needs_human_ack(s, "web1", "t0", WHO, "board").code == 0
        assert "t0" not in {n.tag for n in nh.open_needs_human(s)}
        assert nh.breaker(s, cfg, NOW) is not None
        assert actions.breaker_resume(s, cfg, NOW, WHO, "board").code == 0
        assert nh.breaker(s, cfg, NOW) is None
    finally:
        s.close()


def test_ack_notes_for_lost_and_parked_are_moved_verbatim(env):  # noqa: F811
    """0048 rulings J and U (0023): the lost-net ack note is unchanged."""
    s = Store(env.state)
    try:
        s.ledger_append("safety_net_lost", "web1", {"host": "web1", "tag": "t7", "ref": "x"})
        r = actions.needs_human_ack(s, "web1", "t7", WHO, None)
        assert r.code == 0 and r.out == {
            "acked": "t7",
            "host": "web1",
            "note": "closes the safety_net_lost row of tag t7 and also any open "
            "needs-human result of tag t7",
        }
    finally:
        s.close()


@pytest.mark.parametrize(
    ("by", "reason", "bad"),
    [
        ("alex-example", "ok", None),
        ("  alex-example  ", "ok", None),
        ("", "ok", "by"),
        ("   ", "ok", "by"),
        ("alex-example", "", "reason"),
        ("alex-example", " \t ", "reason"),
        ("alex\nexample", "ok", "by"),
        ("alex-example", "line one\nline two", "reason"),
        ("alex\u202eexample", "ok", "by"),  # bidi override
        ("alex-example", "ok\u200f", "reason"),  # right-to-left mark
        ("a" * 201, "ok", "by"),
        ("alex-example", "r" * 201, "reason"),
        ("a" * 200, "r" * 200, None),
        (None, "ok", "by"),
        ("alex-example", 5, "reason"),
        (b"alex", "ok", "by"),
    ],
)
def test_check_who(by, reason, bad):
    """0069 r2, 0011: check_who applies the CLI `one_line` rules and names the bad field."""
    assert actions.check_who(by, reason) == bad


def test_pause_for_choices():
    """0069, 0033: the board's four lengths, all inside the CLI's 1 h .. 7 d."""
    assert actions.PAUSE_FOR == {
        "1h": timedelta(hours=1),
        "4h": timedelta(hours=4),
        "24h": timedelta(hours=24),
        "7d": timedelta(days=7),
    }


def test_unreadable_control_row_raises_no_write(env):  # noqa: F811
    """0069, 0021, 0033, 0034: a control row that cannot be read raises, and no row is written."""
    s = Store(env.state)
    cfg = _cfg(env)
    try:
        s.ledger_append("kill_switch_set", None, {"by": 5})  # not a readable control row
        s.ledger_append("host_pause", "web1", {"by": "x", "reason": "y", "until": "garbage"})
        n = len(s.ledger())
        with pytest.raises((c.ControlUnreadable, sqlite3.Error, ValueError)):
            actions.kill(s, "clear", WHO, "board")
        with pytest.raises((c.ControlUnreadable, sqlite3.Error, ValueError)):
            actions.pause_set(s, cfg, "web1", timedelta(hours=1), NOW, WHO, "board")
        with pytest.raises((c.ControlUnreadable, sqlite3.Error, ValueError)):
            actions.pause_release(s, cfg, "web1", NOW, WHO, "board")
        assert len(s.ledger()) == n
    finally:
        s.close()


def test_cli_output_unchanged_for_hold_release(env, capsys):  # noqa: F811
    """0026, 0011: `hold release` still prints the same JSON."""
    s = Store(env.state)
    _seed_hold(s)
    s.close()
    code = cli.main(["hold", "release", "--state", str(env.state), "--host", "web1", *CLI_WHO])
    out = capsys.readouterr().out
    assert code == 0 and set(json.loads(out)) == {"released", "since"}


def test_ack_parked_note_is_verbatim(env):  # noqa: F811
    """0048 ruling U (0023): the parked ack note text, byte for byte from the CLI."""
    s = Store(env.state)
    try:
        s.ledger_append(
            "safety_net", "web1",
            {"host": "web1", "tag": "t8", "kind": "backup", "ref": "n", "where": "pbs1"},
        )  # fmt: skip
        s.ledger_append(
            "safety_net_pruned", "web1",
            {"host": "web1", "tag": "t8", "kind": "backup", "reason": "incomplete", "found": 0},
        )  # fmt: skip
        r = actions.needs_human_ack(s, "web1", "t8", WHO, None)
        assert r.out == {
            "acked": "t8",
            "host": "web1",
            "note": "backup nets are taken again on web1 (the backup of tag t8 "
            "was not found on storage pbs1)",
        }
    finally:
        s.close()


@pytest.mark.parametrize(
    ("by", "reason", "field"),
    [
        ("x\n", "r", "by"),
        (" x", "r", "by"),
        ("", "r", "by"),
        ("x", "\u202e", "reason"),
        ("x", "r" * 201, "reason"),
        ("x", "r ", "reason"),
        (None, "r", "by"),
    ],
)
def test_who_validates_itself(by, reason, field):
    """0011, 0069: a Who that is not one stripped printable line raises, naming the field."""
    with pytest.raises(ValueError, match=field):
        actions.Who(by, reason)


def test_kill_rejects_any_action_but_set_and_clear(env):  # noqa: F811
    """0034, 0069: a typo or `status` never lifts a set kill switch; no row is written."""
    s = Store(env.state)
    try:
        assert actions.kill(s, "set", WHO, None).code == 0
        n = len(s.ledger())
        for bad in ("status", "", "Set"):
            with pytest.raises(ValueError):
                actions.kill(s, bad, WHO, None)  # type: ignore[arg-type]
        assert len(s.ledger()) == n and c.kill_switch(s) is not None
    finally:
        s.close()


def test_via_accepts_only_none_or_board(env):  # noqa: F811
    """0069: any other via is a ValueError and writes nothing."""
    s = Store(env.state)
    try:
        n = len(s.ledger())
        for bad in ("web", "", "Board"):
            with pytest.raises(ValueError):
                actions.kill(s, "set", WHO, bad)
        assert len(s.ledger()) == n
    finally:
        s.close()


@pytest.mark.parametrize("field", ["--by", "--reason"])
@pytest.mark.parametrize("bad", ["a\nb", "a\tb", "x" * 201, "a\u202eb"])
def test_hold_release_refuses_a_bad_who_before_any_write(env, capsys, field, bad):  # noqa: F811
    """0011, 0026: `hold release` gets the one_line refusal (argparse), never a ValueError,
    and the host stays held."""
    s = Store(env.state)
    _seed_hold(s)
    s.close()
    argv = ["hold", "release", "--state", str(env.state), "--host", "web1", *CLI_WHO]
    argv[argv.index(field) + 1] = bad
    with pytest.raises(SystemExit) as ei:
        cli.main(argv)
    err = capsys.readouterr().err
    assert ei.value.code == 2 and "one non-empty printable line" in err
    assert "ValueError" not in err
    s = Store(env.state)
    try:
        assert "web1" in open_holds(s)
    finally:
        s.close()


def test_hold_release_strips_padding_and_keeps_the_empty_refusal(env, capsys):  # noqa: F811
    """0011, 0026: padded values are stored stripped; a blank one keeps the old text."""
    s = Store(env.state)
    _seed_hold(s)
    s.close()
    base = ["hold", "release", "--state", str(env.state), "--host", "web1"]
    assert cli.main([*base, "--by", "  ", "--reason", "r"]) == 2
    assert "--by and --reason must not be empty (decision 0011)" in capsys.readouterr().err
    assert cli.main([*base, "--by", "  alex  ", "--reason", " why "]) == 0
    s = Store(env.state)
    try:
        row = s.ledger()[-1]
        assert row.payload == {"host": "web1", "by": "alex", "reason": "why"}
    finally:
        s.close()
