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


# ---- a unit's precheck, pickup and health (0060 r2 as amended in the plan 9 final review) ----

UNIT = "example-web.service"


@pytest.fixture
def unit_env(tmp_path):
    """An imported host whose unit has a pickup and no precheck, as inventory proposes it."""
    state, cfg = tmp_path / "state.db", tmp_path / "cfg"
    host = HOST | {"units": [{"name": UNIT, "pickup": "restart"}],
                   "trees": [{"path": "/srv/exampleapp", "kind": "pip", "owner": "app",
                              "manifest": "requirements.txt", "units": [UNIT]}]}  # fmt: skip
    s = Store(state)
    approve.bootstrap(cfg, {"schema": 1, "hosts": [host]}, "op", s)
    s.close()
    return state, cfg


def test_add_then_approve_unit_precheck_makes_the_unit_admissible(unit_env, capsys):
    """decisions 0016 / 0060 r2 (amended): a restart pickup with no precheck is refused; a
    precheck added and approved through `proposals add` makes it usable."""
    from autohotfix.engine._run_stale import _precheck

    _, live = load_live(unit_env[1])
    assert _precheck(live.hosts[0].units[0]) == f"{UNIT} has no precheck (decision 0016)"
    path = f"hosts[web1].units[{UNIT}]"
    assert add(unit_env, f"{path}.precheck", "/srv/exampleapp/venv/bin/python -c 'import app'") == 0
    p1 = _added_id(capsys.readouterr().out)
    assert add(unit_env, f"{path}.health", [{"url": "http://127.0.0.1:8000/healthz"}]) == 0
    p2 = _added_id(capsys.readouterr().out)
    assert add(unit_env, f"{path}.pickup", "graceful:/bin/systemctl reload example-web") == 0
    p3 = _added_id(capsys.readouterr().out)
    assert approve_ids(unit_env, 1, p1, p2, p3) == 0
    n, live = load_live(unit_env[1])
    u = live.hosts[0].units[0]
    assert n == 2 and _precheck(u) == ("/srv/exampleapp/venv/bin/python", "-c", "import app")
    assert u.pickup.kind == "graceful" and u.health[0].url == "http://127.0.0.1:8000/healthz"


@pytest.mark.parametrize(
    ("path", "why"),
    [
        (f"hosts[web1].units[{UNIT}].ports", "not a path a person adds"),
        (f"hosts[web1].units[{UNIT}].name", "not a path a person adds"),
        (f"hosts[web1].units[{UNIT}]", "not a path a person adds"),
        ("hosts[web1].units[example web].precheck", "not a path a person adds"),
        ("hosts[web1].units[-x.service].precheck", "not a path a person adds"),
        ("hosts[web1].units[example-web].precheck", "not a path a person adds"),
        ("hosts[web1].units[other.service].precheck", "cannot apply"),
    ],
)
def test_add_unit_paths_outside_the_three_fields_refused(unit_env, capsys, path, why):
    """0060 r2 (amended): only precheck, pickup and health of a unit with a valid name that
    the host defines; nothing is recorded."""
    assert add(unit_env, path, "/bin/true") != 0
    assert why in capsys.readouterr().err
    assert rows(unit_env) == []


def test_add_unit_value_still_goes_through_loader_and_secret_scan(unit_env, capsys):
    """0060 r1/r3: a bad pickup is the loader's failure; a secret-named key is refused."""
    path = f"hosts[web1].units[{UNIT}]"
    assert add(unit_env, f"{path}.pickup", "bounce") != 0
    assert "the config would not load" in capsys.readouterr().err
    assert add(unit_env, f"{path}.health", [{"url": "http://127.0.0.1/", "token": "x"}]) != 0
    err = capsys.readouterr().err
    assert "'token'" in err and "--secrets-dir" in err
    assert rows(unit_env) == []


def test_add_apt_exclude_loads(env, capsys):
    """decision 0060 r2: `hosts[h].apt.exclude` is a person path; approved, it loads."""
    assert add(env, "hosts[web1].apt.exclude", ["nginx*"]) == 0
    assert approve_ids(env, 1, _added_id(capsys.readouterr().out)) == 0
    assert load_live(env[1])[1].hosts[0].apt.exclude == ("nginx*",)


def test_add_apt_origins_off_loads(env, capsys):
    """decision 0060 r2: `hosts[h].apt.origins_off` is a person path; approved, it loads."""
    assert add(env, "hosts[web1].apt.origins_off", ["examplevendor"]) == 0
    assert approve_ids(env, 1, _added_id(capsys.readouterr().out)) == 0
    assert load_live(env[1])[1].hosts[0].apt.origins_off == ("examplevendor",)


def test_add_apt_enabled_loads(env, capsys):
    """decision 0060 r2: `hosts[h].apt.enabled` is a person path; approved, it loads."""
    assert add(env, "hosts[web1].apt.enabled", False) == 0
    assert approve_ids(env, 1, _added_id(capsys.readouterr().out)) == 0
    assert load_live(env[1])[1].hosts[0].apt.enabled is False


def test_add_apt_bad_value_refused(env, capsys):
    """decision 0060 r1: an apt value the loader rejects is refused; no row."""
    assert add(env, "hosts[web1].apt.exclude", "nginx*") == 2
    assert rows(env) == []


def _raw_person(env, path, value, host="web1"):
    s = Store(env[0])
    try:
        return s.add_proposal("person", host, path, value, {"base_version": 1})
    finally:
        s.close()


def _no_new_version(env, pid):
    assert [p.id for p in rows(env)] == [pid]
    assert load_live(env[1])[0] == 1


def test_approve_refuses_person_proposal_outside_list(env, capsys):
    """decision 0060 r6: a person row on a path outside r2 is refused (exit 2), names the id
    and the rule, writes no version and stays open."""
    pid = _raw_person(env, "hosts[web1].trees", [])
    capsys.readouterr()
    assert approve_ids(env, 1, pid) == 2
    err = capsys.readouterr().err
    assert f"proposal {pid}" in err and "not a path a person adds" in err
    _no_new_version(env, pid)


def test_approve_refuses_person_proposal_with_secret_key(env, capsys):
    """decision 0060 r6: a person row whose value has a secret-named key is refused (exit 2);
    the value is not echoed."""
    pid = _raw_person(env, "hypervisors[lab]", CONN | {"a": {"token": "s3cr3t-value"}}, None)
    capsys.readouterr()
    assert approve_ids(env, 1, pid) == 2
    cap = capsys.readouterr()
    assert f"proposal {pid}" in cap.err and "token" in cap.err
    assert "s3cr3t-value" not in cap.err + cap.out
    _no_new_version(env, pid)


def test_cli_add_bytes_unchanged(env, capsys):
    """decision 0070 r7: `proposals add` prints exactly what it printed before the board shared
    its code, and its evidence has no `via`."""
    assert add(env, "hosts[web1].approved", True, "--reason", "checked") == 0
    assert capsys.readouterr() == (
        "proposal 1 added: approve with proposals approve --base-version 1 1\n",
        "",
    )
    (p,) = rows(env)
    assert p.evidence == {"base_version": 1, "reason": "checked", "by": "alice"}
    assert add(env, "hosts[web1].nope", True) == 2
    out, err = capsys.readouterr()
    assert out == "" and err.startswith("autohotfix: 'hosts[web1].nope' is not a path a person")


def test_person_propose_adds_via(env):
    """decision 0070 r7: the board's sign-off records evidence {base_version, reason, by, via}
    through the code of `proposals add`, and changes no config."""
    from autohotfix import actions

    state, cfg = env
    s = Store(state)
    r = actions.person_propose(s, cfg, "hosts[web1].approved", True, "alex-example", "ok", "board")
    s.close()
    assert r == actions.Result(0, (1, 1))
    (p,) = rows(env)
    assert p.evidence == {"base_version": 1, "reason": "ok", "by": "alex-example", "via": "board"}
    assert load_live(cfg)[0] == 1


@pytest.mark.parametrize("via", [None, "board"])
def test_person_propose_without_extra_evidence_unchanged(env, via):
    from autohotfix import actions

    state, cfg = env
    s = Store(state)
    actions.person_propose(s, cfg, "hosts[web1].approved", True, "alex-example", "ok", via)
    s.close()
    (p,) = rows(env)
    want = {"base_version": 1, "reason": "ok", "by": "alex-example"}
    assert p.evidence == (want if via is None else {**want, "via": via})


def test_person_propose_extra_evidence_merged(env):
    from autohotfix import actions

    state, cfg = env
    s = Store(state)
    r = actions.person_propose(
        s, cfg, "hosts[web1].approved", True, "alex-example", "ok", "board",
        extra_evidence={"fingerprint": "AB:CD"},
    )  # fmt: skip
    s.close()
    assert r == actions.Result(0, (1, 1))
    (p,) = rows(env)
    assert p.evidence == {
        "base_version": 1, "reason": "ok", "by": "alex-example", "via": "board",
        "fingerprint": "AB:CD",
    }  # fmt: skip


@pytest.mark.parametrize("key", ["base_version", "reason", "by", "via"])
def test_person_propose_extra_evidence_key_collision_raises(env, key):
    from autohotfix import actions

    state, cfg = env
    s = Store(state)
    with pytest.raises(ValueError):
        actions.person_propose(
            s, cfg, "hosts[web1].approved", True, "alex-example", "ok", "board",
            extra_evidence={key: "x"},
        )  # fmt: skip
    s.close()
    assert rows(env) == []


def test_global_notify_add_and_approve_sets_the_channels(env, capsys):
    """decision 0060 r2 as amended 2026-12-05 (launch review B8): `global.notify` is added and
    approved like every person path; the config had no `global` block before."""
    chan = {"name": "ops", "kind": "webhook", "url": "https://hooks.example/a", "auth": True}
    assert add(env, "global.notify", [chan]) == 0
    pid = _added_id(capsys.readouterr().out)
    assert approve_ids(env, 1, pid) == 0
    cfg = load_live(env[1])[1]
    assert [c.name for c in cfg.global_.notify] == ["ops"] and cfg.global_.notify[0].auth
