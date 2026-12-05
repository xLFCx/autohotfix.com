# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix proposals list|approve|reject` (decision 0053 r7; spec §12.6)."""

from __future__ import annotations

import json

import pytest

from autohotfix import approve, cli
from autohotfix.config.load import load_config
from autohotfix.state.store import Store

HOST = {"id": "web1", "addr": "192.0.2.10", "ssh_user": "root", "os": "debian-12",
        "windows": {"tz": "UTC"}}  # fmt: skip


@pytest.fixture
def env(tmp_path):
    state, cfg = tmp_path / "state.db", tmp_path / "cfg"
    s = Store(state)
    approve.bootstrap(cfg, {"schema": 1, "hosts": [HOST]}, "op", s)
    new = {**HOST, "id": "h_1a2b3c4d", "addr": "192.0.2.11"}
    pid = s.add_proposal("import", "h_1a2b3c4d", "hosts[h_1a2b3c4d]", new, {"by": "alice"})
    other = s.add_proposal("inventory", "web1", "hosts[web1].os", "debian-13", {})
    s.close()
    return state, cfg, pid, other


def test_proposals_list_json(env, capsys):
    state, _, pid, other = env
    assert cli.main(["proposals", "list", "--state", str(state), "--json"]) == 0
    got = json.loads(capsys.readouterr().out)
    assert [g["id"] for g in got] == [pid, other]
    assert got[0]["source"] == "import" and got[0]["value"]["addr"] == "192.0.2.11"
    assert cli.main(["proposals", "list", "--state", str(state), "--host", "web1"]) == 0
    assert capsys.readouterr().out == f'{other} inventory web1 hosts[web1].os "debian-13"\n'


def test_proposals_list_text_shows_values_cut_at_200(env, capsys):
    """Minor 12: the text list shows each value as JSON, cut at 200 characters with "…"."""
    state, _, _, other = env
    s = Store(state)
    trees = [{"path": f"/srv/app{i}", "kind": "pip"} for i in range(9)]
    long = s.add_proposal("inventory", "web1", "hosts[web1].trees", trees, {"x": 1})
    s.close()
    assert cli.main(["proposals", "list", "--state", str(state), "--host", "web1"]) == 0
    lines = capsys.readouterr().out.splitlines()
    head = f"{long} inventory web1 hosts[web1].trees "
    assert lines[0] == f'{other} inventory web1 hosts[web1].os "debian-13"'
    assert lines[1].startswith(head + '[{"kind": "pip", "path": "/srv/app0"}, ')
    assert len(lines[1]) == len(head) + 200 and lines[1].endswith("\u2026")


def test_rejecting_an_old_import_proposal_still_names_the_key(env, capsys):
    """Minor 7b: a hosts[<id>] import proposal without the removal facts in its evidence."""
    state, _, pid, other = env
    assert cli.main(["proposals", "reject", "--state", str(state), "--by", "op", str(pid),
                     str(other)]) == 0  # fmt: skip
    out = capsys.readouterr().out.splitlines()
    assert out == ["rejected 2 proposal(s)", (
        f"proposal {pid}: the key commented autohotfix-h_1a2b3c4d is still installed on "
        f"192.0.2.11 for user {HOST['ssh_user']}; this proposal does not record the keys dir "
        "or known_hosts file the import used: on the host, delete that authorized_keys line; "
        "then forget the host key of 192.0.2.11 (the board's Setup page: Forget host key). "
        "The key files host-h_1a2b3c4d.key(.pub) are no longer used")]  # fmt: skip


def test_proposals_approve_writes_new_version(env, capsys):
    state, cfg, pid, _ = env
    argv = ["proposals", "approve", "--state", str(state), "--config-dir", str(cfg),
            "--base-version", "1", "--by", "alice", str(pid)]  # fmt: skip
    assert cli.main(argv) == 0
    assert "version 2" in capsys.readouterr().out
    assert sorted(h.id for h in load_config(cfg / "v2.json").hosts) == ["h_1a2b3c4d", "web1"]


def test_proposals_approve_stale_base_exit_3(env, capsys):
    state, cfg, pid, _ = env
    argv = ["proposals", "approve", "--state", str(state), "--config-dir", str(cfg),
            "--base-version", "0", "--by", "alice", str(pid)]  # fmt: skip
    assert cli.main(argv) == 3
    assert "config is at version 1" in capsys.readouterr().err
    assert not (cfg / "v2.json").exists()


def test_proposals_approve_unknown_id_exit_2(env, capsys):
    state, cfg, *_ = env
    argv = ["proposals", "approve", "--state", str(state), "--config-dir", str(cfg),
            "--base-version", "1", "--by", "alice", "999"]  # fmt: skip
    assert cli.main(argv) == 2
    assert "999" in capsys.readouterr().err


def test_proposals_reject(env, capsys):
    state, _cfg, pid, other = env
    assert cli.main(["proposals", "reject", "--state", str(state), "--by", "alice", str(pid)]) == 0
    s = Store(state)
    assert s.get_proposal(pid).status == "rejected"
    assert [p.id for p in s.open_proposals()] == [other]
    s.close()
    assert cli.main(["proposals", "reject", "--state", str(state), "--by", "a", str(pid)]) == 2
    assert "not open" in capsys.readouterr().err


def test_proposals_approve_oserror_exit_4(env, monkeypatch, capsys):
    """An OSError out of approve (link ok, commit failed) names the type, says the new version
    may exist, prints no traceback, and exits 4."""
    state, cfg, pid, _ = env

    def boom(*a, **k):
        raise OSError(5, "io")

    monkeypatch.setattr("autohotfix._actions_proposals.approve", boom)
    argv = ["proposals", "approve", "--state", str(state), "--config-dir", str(cfg),
            "--base-version", "1", "--by", "alice", str(pid)]  # fmt: skip
    assert cli.main(argv) == 4
    err = capsys.readouterr().err
    assert "OSError" in err and "may exist" in err and "Traceback" not in err


def test_cli_approve_commit_failure_exits_4(env, monkeypatch, capsys):
    """A sqlite error after the version file was linked is exit 4 with the "may exist" text,
    never a traceback (0070 r5, amended plan 16)."""
    import sqlite3

    state, cfg, pid, _ = env

    def link_then_fail(store, cfg_dir, *a, **k):
        (cfg_dir / "config.v2.json").write_text("{}")  # stands in for the linked new version
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr("autohotfix._actions_proposals.approve", link_then_fail)
    argv = ["proposals", "approve", "--state", str(state), "--config-dir", str(cfg),
            "--base-version", "1", "--by", "alice", str(pid)]  # fmt: skip
    assert cli.main(argv) == 4
    err = capsys.readouterr().err
    assert "OperationalError while approving: the new version may exist" in err
    assert "Traceback" not in err
    assert (cfg / "config.v2.json").exists()


def test_proposals_approve_has_no_apply_parameter():
    import inspect

    from autohotfix import actions

    assert "apply" not in inspect.signature(actions.proposals_approve).parameters


UNITS = [{"name": "app.service", "pickup": "restart"}]


def test_subpath_of_unapproved_host_is_refused_with_a_clear_message(env, capsys):
    """A host only in an open hosts[<id>] proposal: its inventory sub-path proposals cannot
    be approved alone (decision 0054 r7); the message names the proposal to approve first."""
    state, cfg, pid, _ = env
    s = Store(state)
    sub = s.add_proposal(
        "inventory", "h_1a2b3c4d", "hosts[h_1a2b3c4d].units", UNITS, {"x": 1, "base_version": 1}
    )
    s.close()
    argv = ["proposals", "approve", "--state", str(state), "--config-dir", str(cfg),
            "--base-version", "1", "--by", "alice", str(sub)]  # fmt: skip
    assert cli.main(argv) == 2
    err = capsys.readouterr().err
    assert "host h_1a2b3c4d is not in the config" in err
    assert f"approve its hosts[h_1a2b3c4d] proposal ({pid}) first, or in the same call" in err
    assert not (cfg / "v2.json").exists()


def test_whole_host_applies_before_its_subpaths_in_one_call(env, capsys):
    """A store-level supersession guard: a newer hosts[<id>] proposal than the sub-path (a real
    import cannot reach this today) still inserts the host first, then the sub-path, in one
    approve (decision 0054 r7)."""
    state, cfg, pid, _ = env
    s = Store(state)
    sub = s.add_proposal(
        "inventory", "h_1a2b3c4d", "hosts[h_1a2b3c4d].units", UNITS, {"x": 1, "base_version": 1}
    )
    again = s.get_proposal(pid).value
    newer = s.add_proposal("import", "h_1a2b3c4d", "hosts[h_1a2b3c4d]", again, {"by": "bob"})
    s.close()
    assert newer > sub
    argv = ["proposals", "approve", "--state", str(state), "--config-dir", str(cfg),
            "--base-version", "1", "--by", "alice", str(sub), str(newer)]  # fmt: skip
    assert cli.main(argv) == 0, capsys.readouterr().err
    host = next(h for h in load_config(cfg / "v2.json").hosts if h.id == "h_1a2b3c4d")
    assert [u.name for u in host.units] == ["app.service"]


def test_proposals_list_text_has_no_raw_bidi(env, capsys):
    state, _, _, _ = env
    s = Store(state)
    s.add_proposal("inventory", "web1", "hosts[web1].os", "debian" + chr(0x202E) + "13", {})
    s.close()
    assert cli.main(["proposals", "list", "--state", str(state), "--host", "web1"]) == 0
    out = capsys.readouterr().out
    assert chr(0x202E) not in out and chr(92) + "u202e" in out


def _rows(state, kind):
    s = Store(state)
    try:
        return [r.payload for r in s.ledger() if r.kind == kind]
    finally:
        s.close()


def test_cli_approve_bytes_unchanged(env, capsys):
    """decision 0070 r5: the CLI approve prints exactly what it printed before the board shared
    its code, and its config_approved row has no `via` and no `reason`."""
    state, cfg, pid, _ = env
    argv = ["proposals", "approve", "--state", str(state), "--config-dir", str(cfg),
            "--base-version", "0", "--by", "alice", str(pid)]  # fmt: skip
    assert cli.main(argv) == 3
    assert capsys.readouterr() == ("", "autohotfix: config is at version 1\n")
    argv[argv.index("0")] = "1"
    assert cli.main(argv) == 0
    assert capsys.readouterr() == ("approved 1 proposal(s): config is now version 2\n", "")
    (row,) = _rows(state, "config_approved")
    assert sorted(row) == ["diff", "proposal_ids", "version"]


def test_cli_reject_writes_rejected_row(env, capsys):
    """decision 0070 r6: a CLI reject writes one proposals_rejected row `{"ids": [4]}`, with no
    `via` and no `reason`, and prints what it printed before."""
    state, _, _, _ = env
    s = Store(state)
    s.add_proposal("inventory", "web1", "hosts[web1].ssh_user", "root", {})
    four = s.add_proposal("inventory", "web1", "hosts[web1].reboot", {"allowed": False}, {})
    s.close()
    assert four == 4
    assert cli.main(["proposals", "reject", "--state", str(state), "--by", "alice", "4"]) == 0
    assert capsys.readouterr() == ("rejected 1 proposal(s)\n", "")
    assert _rows(state, "proposals_rejected") == [{"ids": [4]}]
    assert cli.main(["proposals", "reject", "--state", str(state), "--by", "alice", "4"]) == 2
    assert capsys.readouterr().err == (
        "autohotfix: ValueError: proposal 4 is not open (status 'rejected')\n"
    )
    assert _rows(state, "proposals_rejected") == [{"ids": [4]}]


def test_board_payload_adds_via_reason(env, tmp_path, capsys):
    """decision 0070 r5: `proposals_approve(..., via="board", reason="checked")` writes the
    CLI's config_approved payload plus exactly `via` and `reason`."""
    from autohotfix import actions

    state, cfg, pid, _ = env
    argv = ["proposals", "approve", "--state", str(state), "--config-dir", str(cfg),
            "--base-version", "1", "--by", "alice", str(pid)]  # fmt: skip
    assert cli.main(argv) == 0
    (cli_row,) = _rows(state, "config_approved")
    state2, cfg2 = tmp_path / "b" / "state.db", tmp_path / "b" / "cfg"
    state2.parent.mkdir()
    s = Store(state2)
    approve.bootstrap(cfg2, {"schema": 1, "hosts": [HOST]}, "op", s)
    new = {**HOST, "id": "h_1a2b3c4d", "addr": "192.0.2.11"}
    pid2 = s.add_proposal("import", "h_1a2b3c4d", "hosts[h_1a2b3c4d]", new, {"by": "alice"})
    r = actions.proposals_approve(s, cfg2, [pid2], "alice", 1, "checked", "board")
    s.close()
    assert r == actions.Result(0, "approved 1 proposal(s): config is now version 2")
    (board_row,) = _rows(state2, "config_approved")
    assert board_row == cli_row | {"via": "board", "reason": "checked"}
