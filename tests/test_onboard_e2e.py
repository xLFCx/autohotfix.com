# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""A new appliance onboards one host through the CLI alone, with fakes only (final review C1).

init -> discover -> import (v1) -> the operator's hand version (hypervisors, README steps) ->
inventory -> proposals approve -> the operator's hand version (approved: true) -> run
--keys-dir. No ledger row is seeded by hand (decisions 0052-0055). The run stops at the fake
runner boundary, after the engine chose ``<keys_dir>/host-<id>.key`` for the host.
"""

from __future__ import annotations

import base64
import copy
import io
import json
import sys

from autohotfix import _cli_discover, _cli_import, _cli_inventory, _cli_run, cli
from autohotfix.config.write import config_lock, load_live, write_version
from autohotfix.localrun import FakeLocalRunner
from autohotfix.state.store import Store
from autohotfix.target.runner import Result
from tests.inventory.test_run import CONN, FakeHv, HostFake
from tests.test_cli_discover import FakeSock, connect_adapter
from tests.test_cli_import import HOSTS, SECRET, USER, LocalFake, Session, _hk

ADDR = "192.0.2.5"


class Boundary(Exception):
    """Where the fake world ends: the engine asked for a runner."""


def _hand_version(cfg, edit) -> int:
    """The README's hand edit: copy the newest v<N>.json to v<N+1>.json, bump version, set
    approved_by / approved_at, apply ``edit`` (written under the config lock)."""
    n, _ = load_live(cfg)
    doc = json.loads((cfg / f"v{n}.json").read_text())
    doc = copy.deepcopy(doc) | {"version": n + 1, "approved_by": "alice",
                                "approved_at": "2026-11-27T10:00:00Z"}  # fmt: skip
    edit(doc)
    with config_lock(cfg):
        write_version(cfg, doc)
    assert load_live(cfg)[0] == n + 1
    return n + 1


def _scan_lr():
    line = f"{ADDR} ssh-ed25519 {base64.b64encode(HOSTS[ADDR]).decode()}\n"
    scan = ["ssh-keyscan", "-T", "5", "-t", "ed25519,ecdsa,rsa", "-p", "22", "--", ADDR]
    return FakeLocalRunner([(scan, Result(0, line.encode(), b"")),
                            (["ip", "-j", "neigh"], Result(0, b"[]", b""))])  # fmt: skip


def test_fresh_appliance_onboards_a_host_through_the_cli(tmp_path, monkeypatch, capsys):
    state, cfg, keys, kh = (tmp_path / n for n in ("state.db", "cfg", "keys", "known_hosts"))
    assert cli.main(["init", "--state", str(state), "--config-dir", str(cfg)]) == 0
    assert capsys.readouterr().out == f"state DB {state} created, paired with {cfg}\n"

    def connect(addr, port, timeout):
        assert addr == ADDR
        return FakeSock(b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n")

    monkeypatch.setattr(_cli_discover, "_make_localrunner", _scan_lr)
    monkeypatch.setattr(_cli_discover, "_make_connect", lambda: connect_adapter(connect))
    assert cli.main(["discover", "--state", str(state), "--cidr", f"{ADDR}/32", "--json"]) == 0
    (row,) = json.loads(capsys.readouterr().out)
    assert row["addr"] == ADDR and row["ssh"] is True

    (tmp_path / f"t-{ADDR}").mkdir()
    monkeypatch.setattr(_cli_import, "_make_localrunner", lambda: LocalFake())
    monkeypatch.setattr(_cli_import, "_make_session",
                        lambda lr, addr, user, cred, k: Session(tmp_path / f"t-{addr}", addr))  # fmt: skip
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(f"{SECRET}\n".encode())))
    assert cli.main(["import", "--state", str(state), "--config-dir", str(cfg), "--keys-dir",
                     str(keys), "--known-hosts", str(kh), "--tz", "UTC", "--user", USER,
                     "--by", "alice", "--host-key", _hk(ADDR), "--password-stdin", ADDR]) == 0  # fmt: skip
    hid, _, _, where = capsys.readouterr().out.split()
    assert where == "(v1)"

    _hand_version(cfg, lambda d: d.__setitem__("hypervisors", [CONN]))  # v2

    def inv_runner(host, key, known):
        assert (host.id, key) == (hid, keys / f"host-{hid}.key")
        return HostFake()

    monkeypatch.setattr(_cli_inventory, "_make_runner", inv_runner)
    monkeypatch.setattr(_cli_inventory, "_make_backend", lambda conn, d, k: FakeHv())
    assert cli.main(["inventory", "--state", str(state), "--config-dir", str(cfg), "--keys-dir",
                     str(keys), "--known-hosts", str(kh), "--secrets-dir", str(tmp_path),
                     "--json"]) == 0  # fmt: skip
    (inv,) = json.loads(capsys.readouterr().out)
    assert inv["host"] == hid and inv["outcome"] == "passed" and inv["proposals"]

    assert cli.main(["proposals", "list", "--state", str(state), "--json"]) == 0
    props = json.loads(capsys.readouterr().out)
    assert {p["path"] for p in props} >= {f"hosts[{hid}].trees", f"hosts[{hid}].hypervisor"}
    ids = [str(p["id"]) for p in props]
    assert cli.main(["proposals", "approve", "--state", str(state), "--config-dir", str(cfg),
                     "--base-version", "2", "--by", "alice", *ids]) == 0  # fmt: skip
    capsys.readouterr()

    def approve_host(d):
        next(h for h in d["hosts"] if h["id"] == hid)["approved"] = True

    assert _hand_version(cfg, approve_host) == 4
    host = next(h for h in load_live(cfg)[1].hosts if h.id == hid)
    assert host.approved and host.hypervisor is not None and host.trees

    asked: list[tuple] = []

    def run_runner(h, key, known):
        asked.append((h.id, key, known))
        raise Boundary("the fake world ends here")

    monkeypatch.setattr(_cli_run, "_make_runner", run_runner)
    monkeypatch.setattr(_cli_run, "_make_fetchers", dict)
    code = cli.main(["run", "--config-dir", str(cfg), "--state", str(state), "--keys-dir",
                     str(keys), "--known-hosts", str(kh)])  # fmt: skip
    out = json.loads(capsys.readouterr().out)
    assert asked == [(hid, keys / f"host-{hid}.key", kh)]
    assert code == 2 and any("cannot make the runner: Boundary" in r["why"]
                             for r in out["rows"] if r["host"] == hid), out  # fmt: skip
    s = Store(state)
    try:
        kinds = [r.kind for r in s.ledger()]
    finally:
        s.close()
    assert kinds[0] == "state_init" and "config_bootstrap" in kinds and "host_imported" in kinds
