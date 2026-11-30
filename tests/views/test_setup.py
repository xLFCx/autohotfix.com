# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The setup view (decision 0072 r1, r2, r5)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from autohotfix.state import observe
from autohotfix.state.store import Store
from autohotfix.views import setup
from tests.observe.test_sample import HOST
from tests.views._setup_data import CONN, HV, discovered, done_host, run_row, world

NOW = datetime(2026, 11, 29, 12, tzinfo=UTC)


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "state.db")
    yield s
    s.close()


def test_runs_newest_first_and_capped(store, tmp_path):
    cfg = world(store, tmp_path / "cfg")
    for n in range(12):
        run_row(store, n)
    store.ledger_append(
        "discover_run", None,
        {"cidrs": ["198.51.100.99/24"], "own": [], "addresses": None, "outcome": "did_not_run",
         "reason": "too large"},
    )  # fmt: skip
    runs = setup.setup(cfg, store, NOW)["runs"]
    assert len(runs) == 10
    assert runs[0]["outcome"] == "did_not_run" and runs[0]["reason"] == "too large"
    assert runs[0]["ssh_hosts"] is None and runs[0]["addresses"] is None
    assert runs[1] == {"at": runs[1]["at"], "outcome": "ok", "reason": None, "addresses": 254,
                       "ssh_hosts": 2, "cidrs": ["198.51.100.11/24"]}  # fmt: skip


def test_hosts_only_ssh_with_imported_as(store, tmp_path):
    cfg = world(store, tmp_path / "cfg")
    discovered(store, "192.0.2.10", mac="02:00:00:00:00:01")
    discovered(store, "192.0.2.99", ssh=False)
    hosts = setup.setup(cfg, store, NOW)["hosts"]
    assert len(hosts) == 1
    h = hosts[0]
    assert h["addr"] == "192.0.2.10" and h["imported_as"] == "web1" and h["supported"] is True
    assert h["keys"][0]["type"] == "ssh-ed25519" and h["mac"] == "02:00:00:00:00:01"
    assert h["os_guess"] == "debian-12" and h["seen_at"]


def test_imports_mix(store, tmp_path):
    cfg = world(store, tmp_path / "cfg")
    store.ledger_append("host_imported", "web1", {
        "host": "web1", "addr": "192.0.2.10", "user": "alex-example", "uid": 1000,
        "os": "debian-12", "key_sha256": "SHA256:x", "from_addr": "192.0.2.10"})  # fmt: skip
    store.ledger_append("host_import_failed", None,
                        {"addr": "192.0.2.11", "step": "connect", "why": "refused"})  # fmt: skip
    rows = setup.setup(cfg, store, NOW)["imports"]
    assert [r["ok"] for r in rows] == [False, True]
    assert rows[0]["host"] is None and rows[0]["why"] == "refused" and rows[0]["step"] == "connect"
    assert rows[1]["host"] == "web1" and rows[1]["user"] == "alex-example"
    assert rows[1]["key_sha256"] == "SHA256:x" and rows[1]["why"] is None


def test_hypervisor_addr_from_url(store, tmp_path):
    host = dict(HOST) | {"hypervisor": HV}
    cfg = world(store, tmp_path / "cfg", [host], [CONN])
    v = setup.setup(cfg, store, NOW)
    assert v["hypervisors"] == [{"id": "lab", "kind": "proxmox", "addr": "192.0.2.5"}]
    assert v["safety_nets"] == [
        {"host": "web1", "hypervisor": "lab", "pre_risky": "snapshot", "backup_storage": None}
    ]


def test_next_steps(store, tmp_path):
    cfg = world(store, tmp_path / "cfg")
    assert setup.setup(cfg, store, NOW)["next"] == [
        {"host": "web1", "steps": ["inventory", "watch", "sign off"]}
    ]


def test_next_steps_done(store, tmp_path):
    cfg = world(store, tmp_path / "cfg", [dict(HOST) | {"approved": True}])
    done_host(store)
    observe.start(store, "web1", 1, datetime(2026, 11, 28, tzinfo=UTC), "op")
    assert setup.setup(cfg, store, NOW)["next"] == [{"host": "web1", "steps": []}]
    observe.start(store, "web1", 48, datetime(2026, 11, 28, tzinfo=UTC), "op")
    assert setup.setup(cfg, store, NOW)["next"][0]["steps"] == ["watch"]


@pytest.mark.parametrize(
    "kind,payload",
    [
        ("discover_run", []),
        ("discover_run", {"addresses": "3", "ssh_hosts": 1, "cidrs": [], "outcome": "ok"}),
        ("discover_run", {"addresses": 3, "ssh_hosts": 1, "cidrs": "x", "outcome": "ok"}),
        ("discover_run", {"addresses": 3, "ssh_hosts": True, "cidrs": [], "outcome": "ok"}),
        ("host_import_failed", {"addr": "192.0.2.11", "step": "connect", "why": 5}),
        ("host_imported", []),
    ],
)
def test_bad_payload_is_cannot_tell(store, tmp_path, kind, payload):
    cfg = world(store, tmp_path / "cfg")
    store.ledger_append(kind, None, payload)
    with pytest.raises((TypeError, ValueError)):
        setup.setup(cfg, store, NOW)


@pytest.mark.parametrize("blob", ['[{"type": "ed25519"}]', "[1]", "{}", '[{"sha256": "x"}]',
                                  '[{"type": 1, "sha256": "x"}]', "not json"])  # fmt: skip
def test_malformed_discovered_keys_is_cannot_tell(store, tmp_path, blob):
    cfg = world(store, tmp_path / "cfg")
    discovered(store, "192.0.2.10")
    with store.transaction() as c:
        c.execute("UPDATE discovered SET host_keys = ?", (blob,))
    with pytest.raises((TypeError, ValueError)) as ei:
        setup.setup(cfg, store, NOW)
    assert not isinstance(ei.value, KeyError)


def test_ok_run_without_address_count_is_value_error_or_type_error(store, tmp_path):
    cfg = world(store, tmp_path / "cfg")
    store.ledger_append("discover_run", None, {"cidrs": [], "outcome": "ok"})
    with pytest.raises((TypeError, ValueError)):
        setup.setup(cfg, store, NOW)


def test_unknown_run_outcome_cannot_tell(store, tmp_path):
    cfg = world(store, tmp_path / "cfg")
    store.ledger_append("discover_run", None, {"cidrs": [], "addresses": 3, "outcome": "maybe"})
    with pytest.raises(ValueError):
        setup.setup(cfg, store, NOW)


def test_bad_import_user_type_cannot_tell(store, tmp_path):
    cfg = world(store, tmp_path / "cfg")
    store.ledger_append("host_imported", "web1", {"host": "web1", "addr": "192.0.2.10", "user": 5})
    with pytest.raises(TypeError):
        setup.setup(cfg, store, NOW)


def test_imported_without_host_has_no_host(store, tmp_path):
    cfg = world(store, tmp_path / "cfg")
    store.ledger_append("host_imported", None, {"addr": "192.0.2.10", "user": "alex-example"})
    rows = setup.setup(cfg, store, NOW)["imports"]
    assert rows[0]["ok"] is True and rows[0]["host"] is None


@pytest.mark.parametrize("col", ["supported", "ssh"])
def test_discovered_supported_and_ssh_must_be_bool(store, tmp_path, col):
    cfg = world(store, tmp_path / "cfg")
    discovered(store, "192.0.2.10")
    with store.transaction() as c:
        c.execute(f"UPDATE discovered SET {col} = 'yes'")
    with pytest.raises(ValueError):
        setup.setup(cfg, store, NOW)
