# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix proposals add`: person proposals, approved like any other (decision 0060)."""

from __future__ import annotations

import json

import pytest

from autohotfix import _cli_run, approve, cli
from autohotfix.config.write import load_live
from autohotfix.state.store import Store

# The toggle is off: an unapproved host is not run until approved (decision 0058 r1).
HOST = {"id": "web1", "addr": "192.0.2.10", "ssh_user": "root", "os": "debian-12",
        "windows": {"tz": "UTC"}, "low_risk_during_watch": False}  # fmt: skip
CONN = {"id": "lab", "kind": "proxmox", "url": "https://pve1.example:8006",
        "token_id": "autohotfix@pve!nets", "tls_fingerprint": "ab" * 32}  # fmt: skip


class Boundary(Exception):
    """Where the fake world ends: the engine asked for a runner."""


@pytest.fixture
def env(tmp_path):
    state, cfg = tmp_path / "state.db", tmp_path / "cfg"
    s = Store(state)
    approve.bootstrap(cfg, {"schema": 1, "hosts": [HOST]}, "op", s)
    s.close()
    return state, cfg


def add(env, path, value=None, *extra):
    state, cfg = env
    argv = ["proposals", "add", "--state", str(state), "--config-dir", str(cfg), "--by",
            "alice", "--path", path]  # fmt: skip
    if value is not None:
        argv += ["--value", json.dumps(value)]
    return cli.main(argv + list(extra))


def approve_ids(env, base, *ids):
    state, cfg = env
    return cli.main(["proposals", "approve", "--state", str(state), "--config-dir", str(cfg),
                     "--base-version", str(base), "--by", "bob", *map(str, ids)])  # fmt: skip


def rows(env):
    s = Store(env[0])
    try:
        return s.open_proposals(None)
    finally:
        s.close()


def _added_id(out: str) -> int:
    first = out.splitlines()[0]
    assert first.startswith("proposal ") and " added: approve with proposals approve " in first
    return int(first.split()[1])


def _run(env, tmp_path, monkeypatch, capsys) -> list:
    asked: list = []

    def runner(h, key, known):
        asked.append(h.id)
        raise Boundary("the fake world ends here")

    monkeypatch.setattr(_cli_run, "_make_runner", runner)
    monkeypatch.setattr(_cli_run, "_make_fetchers", dict)
    state, cfg = env
    keys = tmp_path / "keys"
    keys.mkdir(mode=0o700, exist_ok=True)
    (keys / "host-web1.key").touch(mode=0o600)
    cli.main(["run", "--config-dir", str(cfg), "--state", str(state), "--keys-dir",
              str(tmp_path / "keys"), "--known-hosts", str(tmp_path / "kh")])  # fmt: skip
    capsys.readouterr()
    return asked


def test_add_then_approve_host_makes_run_include_it(env, tmp_path, monkeypatch, capsys):
    """decision 0060: approving a host through add + approve makes `run` include it."""
    assert _run(env, tmp_path, monkeypatch, capsys) == []
    assert add(env, "hosts[web1].approved", True) == 0
    out = capsys.readouterr().out
    pid = _added_id(out)
    assert out == (f"proposal {pid} added: approve with proposals approve --base-version 1 "
                   f"{pid}\n")  # fmt: skip
    assert approve_ids(env, 1, pid) == 0
    n, live = load_live(env[1])
    assert n == 2 and live.hosts[0].approved is True
    assert _run(env, tmp_path, monkeypatch, capsys) == ["web1"]


def test_add_hypervisors_insert_loads(env, capsys):
    """decision 0060 r2: a `hypervisors[x]` insert loads; the proposal has no host."""
    assert add(env, "hypervisors[lab]", CONN) == 0
    pid = _added_id(capsys.readouterr().out)
    (p,) = rows(env)
    assert (p.id, p.source, p.host_id, p.path) == (pid, "person", None, "hypervisors[lab]")
    assert approve_ids(env, 1, pid) == 0
    (conn,) = load_live(env[1])[1].hypervisors
    assert (conn.id, conn.kind, conn.url) == ("lab", "proxmox", "https://pve1.example:8006")


def test_add_hypervisors_replace_by_id(env, capsys):
    """decision 0060 r2: `hypervisors[<id>]` replaces the connection with that id."""
    assert add(env, "hypervisors[lab]", CONN) == 0
    assert approve_ids(env, 1, _added_id(capsys.readouterr().out)) == 0
    capsys.readouterr()
    new = CONN | {"url": "https://pve2.example:8006"}
    assert add(env, "hypervisors[lab]", new) == 0
    out = capsys.readouterr().out
    assert "--base-version 2 " in out
    assert approve_ids(env, 2, _added_id(out)) == 0
    (conn,) = load_live(env[1])[1].hypervisors
    assert conn.url == "https://pve2.example:8006"


def test_add_refuses_token_in_value(env, capsys):
    """decision 0060 r3 / decision 0044: a nested token is refused, nothing is recorded, and
    the value is not echoed."""
    value = CONN | {"a": {"token": "s3cr3t-value"}}
    assert add(env, "hypervisors[lab]", value) == 2
    cap = capsys.readouterr()
    assert "token" in cap.err and "s3cr3t-value" not in cap.err + cap.out
    assert rows(env) == []


def test_add_refuses_path_outside_list(env, capsys):
    """decision 0060 r2: `hosts[h].trees` is not a path a person adds."""
    assert add(env, "hosts[web1].trees", []) == 2
    assert "not a path a person adds" in capsys.readouterr().err
    assert rows(env) == []


def test_add_refuses_value_that_would_not_load(env, capsys):
    """decision 0060 r1: `approved: "yes"` is refused with the loader's failure; no row."""
    assert add(env, "hosts[web1].approved", "yes") == 2
    err = capsys.readouterr().err
    assert "$.hosts[0].approved" in err and "would not load" in err
    assert rows(env) == []


def test_add_records_base_version_and_reason(env, tmp_path, capsys):
    """decision 0060 r4: evidence is {base_version, reason}; --value-file works too."""
    f = tmp_path / "value.json"
    f.write_text(json.dumps({"tz": "UTC", "deploy": [["01:00", "05:00"]]}))
    assert add(env, "hosts[web1].windows", None, "--value-file", str(f), "--reason",
               "quiet at night") == 0  # fmt: skip
    (p,) = rows(env)
    assert (p.source, p.host_id) == ("person", "web1")
    assert p.evidence["base_version"] == 1 and p.evidence["reason"] == "quiet at night"
    assert p.evidence["by"] == "alice"


def test_add_needs_exactly_one_value_source(env, tmp_path, capsys):
    with pytest.raises(SystemExit):
        add(env, "hosts[web1].approved", True, "--value-file", str(tmp_path / "x"))
    with pytest.raises(SystemExit):
        add(env, "hosts[web1].approved")
    capsys.readouterr()


def test_add_refuses_bad_json(env, capsys):
    state, cfg = env
    assert cli.main(["proposals", "add", "--state", str(state), "--config-dir", str(cfg),
                     "--by", "a", "--path", "hosts[web1].approved", "--value", "tru"]) == 2  # fmt: skip
    assert "not valid JSON" in capsys.readouterr().err
    assert rows(env) == []


def test_approve_refuses_stale_person_proposal(env, capsys):
    """decision 0060 r4 / decision 0054 r7: a person proposal made against an older version is
    refused at approve (exit 5), like an inventory one."""
    assert add(env, "hosts[web1].approved", True) == 0
    stale = _added_id(capsys.readouterr().out)
    assert add(env, "hypervisors[lab]", CONN) == 0
    assert approve_ids(env, 1, _added_id(capsys.readouterr().out)) == 0
    capsys.readouterr()
    assert approve_ids(env, 2, stale) == 5
    err = capsys.readouterr().err
    assert f"proposal {stale} was made against config version 1" in err
    assert "proposals add" in err
    assert load_live(env[1])[0] == 2


def test_bare_hypervisors_still_forbidden(env, capsys):
    """decision 0060 r2: `hypervisors` without a selector is refused."""
    assert add(env, "hypervisors", [CONN]) == 2
    assert rows(env) == []
