# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix inventory` (decisions 0054, 0055): config hosts and proposal-only hosts."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from autohotfix import _cli_inventory, approve, cli
from autohotfix.state import inventory as docs
from autohotfix.state.store import Store
from autohotfix.target.runner import TargetUnreachable
from tests.inventory.test_run import CONN, HOST, FakeHv, HostFake

NEW = {**HOST, "id": "h_1a2b3c4d", "addr": "192.0.2.11"}
HV_SECRET = "hv-SENTINEL-91aa"


@pytest.fixture
def env(tmp_path, monkeypatch):
    state, cfg, keys = tmp_path / "state.db", tmp_path / "cfg", tmp_path / "keys"
    keys.mkdir()
    for hid in ("web1", "h_1a2b3c4d"):
        (keys / f"host-{hid}.key").write_text("k")
    s = Store(state)
    approve.bootstrap(cfg, {"schema": 1, "hypervisors": [CONN], "hosts": [HOST]}, "op", s)
    pid = s.add_proposal("import", "h_1a2b3c4d", "hosts[h_1a2b3c4d]", NEW, {"by": "alice"})
    s.close()
    made: list[str] = []

    def runner(host, key, kh):
        made.append(host.id)
        assert key == keys / f"host-{host.id}.key"
        return HostFake()

    monkeypatch.setattr(_cli_inventory, "_make_runner", runner)
    monkeypatch.setattr(_cli_inventory, "_make_backend", lambda conn, d, kh: FakeHv())
    argv = ["inventory", "--state", str(state), "--config-dir", str(cfg), "--keys-dir",
            str(keys), "--known-hosts", str(tmp_path / "kh"), "--secrets-dir", str(tmp_path)]  # fmt: skip
    return state, cfg, keys, argv, made, pid


def _rows(capsys):
    return {r["host"]: r for r in json.loads(capsys.readouterr().out)}


def test_inventory_cli_covers_proposed_hosts(env, capsys):
    """A host only in an open hosts[<id>] proposal is inventoried too, built by the loader's
    own host builder (decision 0042), and the config is never written (decision 0054)."""
    state, cfg, _, argv, made, _ = env
    assert cli.main([*argv, "--json"]) == 0
    rows = _rows(capsys)
    assert sorted(rows) == ["h_1a2b3c4d", "web1"] and made == ["web1", "h_1a2b3c4d"]
    assert all(r["outcome"] == "passed" for r in rows.values())
    s = Store(state)
    try:
        paths = {p.path for p in s.open_proposals("h_1a2b3c4d")}
        assert {"hosts[h_1a2b3c4d]", "hosts[h_1a2b3c4d].units"} <= paths
        assert docs.latest(s, "h_1a2b3c4d")["addr"] == "192.0.2.11"
        assert len([r for r in s.ledger() if r.kind == "inventory_run"]) == 2
    finally:
        s.close()
    assert sorted(p.name for p in cfg.glob("v*.json")) == ["v1.json"]


def test_invalid_proposed_host_is_did_not_run(env, capsys):
    state, _, _, argv, made, _ = env
    s = Store(state)
    s.add_proposal("import", "h_bad", "hosts[h_bad]", {**NEW, "id": "h_bad", "os": 5}, {"x": 1})
    s.close()
    assert cli.main([*argv, "--json"]) == 2
    rows = _rows(capsys)
    assert rows["h_bad"]["outcome"] == "did_not_run" and "h_bad" not in made
    assert rows["h_bad"]["notes"][0].startswith("proposal for h_bad does not validate: ")
    assert rows["web1"]["outcome"] == "passed"


def test_missing_key_is_did_not_run_exit_2(env, capsys):
    _, _, keys, argv, made, _ = env
    (keys / "host-web1.key").unlink()
    assert cli.main([*argv, "--host", "web1"]) == 2
    out = capsys.readouterr().out
    assert out.startswith("web1 did_not_run proposals: -\n  unreachable: ") and made == []


def test_unknown_host_is_a_usage_error(env, capsys):
    *_, argv, _, _ = env
    assert cli.main([*argv, "--host", "nope"]) == 2
    assert "unknown host(s): nope" in capsys.readouterr().err


def test_backend_failure_is_a_note_and_secret_never_printed(env, capsys, monkeypatch):
    """The real factory refuses a 0644 secret file: the note names the reason, never the
    secret, and the other proposals are kept (decisions 0055, 0044)."""
    state, *_, argv, _, _ = env
    secrets = Path(argv[argv.index("--secrets-dir") + 1])
    f = secrets / "proxmox-lab.token"
    f.write_text(HV_SECRET + "\n")
    f.chmod(0o644)
    monkeypatch.setattr(_cli_inventory, "_make_backend", _cli_inventory.backend_for)
    assert cli.main([*argv, "--host", "web1"]) == 0
    out = capsys.readouterr().out
    assert f"  hypervisor lab: secret: secret file {f}: mode 0644 is not 0600" in out
    assert "  hypervisor matching incomplete: nothing proposed\n" in out
    s = Store(state)
    try:
        assert {p.path for p in s.open_proposals("web1")} >= {"hosts[web1].units"}
        blob = json.dumps([docs.latest(s, "web1"), [r.payload for r in s.ledger()]])
    finally:
        s.close()
    assert HV_SECRET not in out + blob


def test_unreachable_host_exit_2(env, capsys, monkeypatch):
    *_, argv, _, _ = env
    unreachable = HostFake({("cat", "/etc/os-release"): TargetUnreachable("web1", "refused")})
    monkeypatch.setattr(_cli_inventory, "_make_runner", lambda h, k, kh: unreachable)
    assert cli.main([*argv, "--host", "web1", "--json"]) == 2
    assert _rows(capsys)["web1"]["proposals"] == []


def test_listing_is_read_once_per_connection(env, capsys, monkeypatch):
    *_, argv, _, _ = env
    hv = FakeHv()
    calls = []
    real = hv.list_guests
    hv.list_guests = lambda: calls.append(1) or real()
    monkeypatch.setattr(_cli_inventory, "_make_backend", lambda conn, d, kh: hv)
    assert cli.main(argv) == 0
    assert calls == [1]


def test_unexpected_error_after_probes_still_stores_the_doc(env, capsys, monkeypatch):
    """Type only, no message, no traceback; the outcome is did_not_run (decision 0054 r8)."""
    state, *_, argv, _, _ = env

    class Boom(FakeHv):
        def guest(self, hv):
            raise RuntimeError("boom-SENTINEL")

    monkeypatch.setattr(_cli_inventory, "_make_backend", lambda conn, d, kh: Boom())
    assert cli.main([*argv, "--host", "web1", "--json"]) == 2
    out = capsys.readouterr()
    row = json.loads(out.out)[0]
    assert row["outcome"] == "did_not_run" and row["notes"] == ["inventory failed (RuntimeError)"]
    s = Store(state)
    try:
        doc = docs.latest(s, "web1")
        assert doc["outcome"] == "did_not_run" and doc["sections"]["os"]["ok"] is True
        assert doc["sections"]["inventory"] == {"ok": False,
                                                "why": "inventory failed (RuntimeError)"}  # fmt: skip
        blob = json.dumps([doc, [r.payload for r in s.ledger()]])
    finally:
        s.close()
    assert "boom-SENTINEL" not in out.out + out.err + blob and "Traceback" not in out.err


def test_key_gives_one_key_for_every_host(env, capsys, monkeypatch, tmp_path):
    """Minor 9: inventory takes the same `--key | --keys-dir` group as run and lane
    (decision 0053 r5)."""
    *_, argv, _, _ = env
    one = tmp_path / "one.key"
    seen = []

    def runner(host, key, kh):
        seen.append((host.id, key))
        return HostFake()

    monkeypatch.setattr(_cli_inventory, "_make_runner", runner)
    i = argv.index("--keys-dir")
    argv = [*argv[:i], "--key", str(one), *argv[i + 2 :]]
    assert cli.main(argv) == 0
    assert seen == [("web1", one), ("h_1a2b3c4d", one)]


@pytest.mark.parametrize("drop", ["both", "neither"])
def test_key_and_keys_dir_are_exactly_one(env, capsys, drop):
    *_, argv, _, _ = env
    i = argv.index("--keys-dir")
    argv = [*argv, "--key", "k"] if drop == "both" else [*argv[:i], *argv[i + 2 :]]
    with pytest.raises(SystemExit) as e:
        cli.main(argv)
    assert e.value.code == 2 and "--key" in capsys.readouterr().err
