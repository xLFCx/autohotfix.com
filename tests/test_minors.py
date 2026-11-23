# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Final-review minors: timestamp format, missing cfg_dir, insecure modes."""

import json
import os
import stat
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from autohotfix.approve import approve, bootstrap, rollback_to
from autohotfix.config.load import ConfigError, load_config
from autohotfix.state.store import Store

FIX = Path(__file__).parent / "config" / "fixtures"
TS_LEN = len("2026-11-23T00:00:00.000000+00:00")


def _full() -> dict:
    return json.loads((FIX / "valid_full.json").read_text())


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "state.db")
    yield s
    s.close()


@pytest.fixture
def cfg(tmp_path, store):
    d = tmp_path / "cfg"
    d.mkdir(mode=0o700)
    bootstrap(d, _full(), "op", store)
    return d


def _is_store_format(ts: str) -> bool:
    return (
        len(ts) == TS_LEN
        and ts.endswith("+00:00")
        and datetime.fromisoformat(ts).utcoffset() == timedelta(0)
    )


def test_approved_at_uses_store_timestamp_format(cfg, store):
    pid = store.add_proposal("w", "web1", "hosts[web1].reboot", "never", {})
    approve(store, cfg, [pid], "a", 1)
    rollback_to(cfg, 1, "b", store, base_version=2)
    for n in (1, 2, 3):
        assert _is_store_format(json.loads((cfg / f"v{n}.json").read_text())["approved_at"])
    assert all(_is_store_format(r.at) for r in store.ledger())


def test_approve_and_rollback_on_missing_dir_are_configerror(tmp_path, store):
    missing = tmp_path / "nope"
    pid = store.add_proposal("w", "web1", "hosts[web1].reboot", "never", {})
    with pytest.raises(ConfigError):
        approve(store, missing, [pid], "a", 1)
    with pytest.raises(ConfigError):
        rollback_to(missing, 1, "b", store, base_version=1)
    assert not missing.exists()
    assert store.get_proposal(pid).status == "open"


def test_bootstrap_creates_missing_dir_0700(tmp_path, store):
    d = tmp_path / "new" / "cfg"
    assert bootstrap(d, _full(), "op", store) == 1
    assert stat.S_IMODE(os.stat(d).st_mode) == 0o700


def test_bootstrap_tightens_existing_dir(tmp_path, store):
    d = tmp_path / "cfg"
    d.mkdir()
    d.chmod(0o755)
    bootstrap(d, _full(), "op", store)
    assert stat.S_IMODE(os.stat(d).st_mode) == 0o700


def test_approve_tightens_existing_dir(cfg, store):
    cfg.chmod(0o755)
    pid = store.add_proposal("w", "web1", "hosts[web1].reboot", "never", {})
    approve(store, cfg, [pid], "a", 1)
    assert stat.S_IMODE(os.stat(cfg).st_mode) == 0o700


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604, 0o660, 0o666])
def test_load_config_refuses_group_or_other_access(tmp_path, mode):
    p = tmp_path / "c.json"
    p.write_text((FIX / "valid_min.json").read_text())
    p.chmod(mode)
    with pytest.raises(ConfigError) as ei:
        load_config(p)
    assert "insecure mode" in ei.value.problem and oct(mode)[2:] in ei.value.problem


@pytest.mark.parametrize("mode", [0o600, 0o400])
def test_load_config_accepts_owner_only(tmp_path, mode):
    p = tmp_path / "c.json"
    p.write_text((FIX / "valid_min.json").read_text())
    p.chmod(mode)
    assert load_config(p).version == 1


def test_readme_states_scope():
    text = (Path(__file__).parent.parent / "README.md").read_text().lower()
    for word in ("pip", "npm", "apt", "stale", "kernel reboot"):
        assert word in text, word
