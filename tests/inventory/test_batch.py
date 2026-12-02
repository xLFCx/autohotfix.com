# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`inventory.batch`: the CLI's per-host loop with a stop check (decision 0076 r6)."""

from __future__ import annotations

from autohotfix import approve
from autohotfix.config.write import load_live
from autohotfix.inventory import batch
from autohotfix.state.store import Store
from tests.inventory.test_run import CONN, HOST, FakeHv, HostFake

NEW = {**HOST, "id": "h_1a2b3c4d", "addr": "192.0.2.11"}
NEW2 = {**HOST, "id": "h_5e6f7a8b", "addr": "192.0.2.12"}


def _world(tmp_path):
    state, cfg_dir = tmp_path / "state.db", tmp_path / "cfg"
    s = Store(state)
    approve.bootstrap(cfg_dir, {"schema": 1, "hypervisors": [CONN], "hosts": [HOST]}, "op", s)
    s.add_proposal("import", NEW["id"], f"hosts[{NEW['id']}]", NEW, {"by": "alice"})
    s.add_proposal("import", NEW2["id"], f"hosts[{NEW2['id']}]", NEW2, {"by": "alice"})
    _, cfg = load_live(cfg_dir)
    return s, cfg


def test_targets_include_proposal_only_hosts(tmp_path):
    s, cfg = _world(tmp_path)
    try:
        ids = [t[0] for t in batch.targets(s, cfg)]
    finally:
        s.close()
    assert ids == ["web1", NEW["id"], NEW2["id"]]


def test_not_started_after_stop(tmp_path):
    s, cfg = _world(tmp_path)
    answers = iter([True, True, False])
    made: list[str] = []

    def make_runner(host):
        made.append(host.id)
        return HostFake()

    try:
        targets = batch.targets(s, cfg)
        backends = {CONN["id"]: FakeHv()}
        results, not_started = batch.run_hosts(
            s, cfg, targets, make_runner, backends, {}, lambda: next(answers)
        )
        rows = [r.host_id for r in s.ledger() if r.kind == "inventory_run"]
    finally:
        s.close()
    assert [h for h, _ in results] == ["web1", NEW["id"]]
    assert all(r.outcome == "passed" for _, r in results)
    assert not_started == [NEW2["id"]] and made == ["web1", NEW["id"]]
    assert NEW2["id"] not in rows and sorted(rows) == sorted(["web1", NEW["id"]])


def test_exception_in_one_host_is_a_row_and_the_rest_run(tmp_path, monkeypatch):
    s, cfg = _world(tmp_path)
    real = batch.inventory_host

    def flaky(store, cfg, host, runner, backends, errors):
        if host.id == "web1":
            raise RuntimeError("no")
        return real(store, cfg, host, runner, backends, errors)

    monkeypatch.setattr(batch, "inventory_host", flaky)
    try:
        targets = batch.targets(s, cfg)[:2]
        results, not_started = batch.run_hosts(
            s, cfg, targets, lambda h: HostFake(), {CONN["id"]: FakeHv()}, {}
        )
        rows = {r.host_id: r.payload for r in s.ledger() if r.kind == "inventory_run"}
    finally:
        s.close()
    assert not_started == [] and [h for h, _ in results] == ["web1", NEW["id"]]
    assert results[0][1].notes == ["inventory failed (RuntimeError)"]
    assert rows["web1"]["outcome"] == "did_not_run" and results[1][1].outcome == "passed"
