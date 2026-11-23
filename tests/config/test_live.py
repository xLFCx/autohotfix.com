# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""I3: the version in the file name must match the document. I4: load_live."""

import json
from pathlib import Path

import pytest

import autohotfix.config as config_pkg
from autohotfix.approve import approve, bootstrap
from autohotfix.config.load import ConfigError
from autohotfix.config.write import current_version, load_live, scan_versions
from autohotfix.state.store import Store

FIX = Path(__file__).parent / "fixtures"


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
    d.mkdir()
    bootstrap(d, _full(), "op", store)
    return d


def _put(path: Path, text: str) -> None:
    path.write_text(text)
    path.chmod(0o600)


def test_renamed_copy_is_corrupt(cfg):
    _put(cfg / "v5.json", (cfg / "v1.json").read_text())  # says "version": 1
    cur, bad = scan_versions(cfg)
    assert cur == 1
    assert len(bad) == 1 and bad[0][0].name == "v5.json"
    assert "5" in bad[0][1] and "1" in bad[0][1]
    assert current_version(cfg) == 1


def test_renamed_copy_does_not_become_the_approve_base(cfg, store):
    _put(cfg / "v5.json", (cfg / "v1.json").read_text())
    pid = store.add_proposal("w", "web1", "hosts[web1].reboot", "never", {})
    assert approve(store, cfg, [pid], "a", base_version=1) == 6
    assert any(r.kind == "config_corrupt" for r in store.ledger())


def test_load_live_returns_newest(cfg, store):
    pid = store.add_proposal("w", "web1", "hosts[web1].reboot", "never", {})
    approve(store, cfg, [pid], "a", 1)
    n, c = load_live(cfg)
    assert n == 2 and c.version == 2 and c.hosts[0].reboot == "never"


def test_load_live_exported_from_package():
    assert config_pkg.load_live is load_live


def test_load_live_empty_dir_did_not_run(tmp_path):
    with pytest.raises(ConfigError):
        load_live(tmp_path)


def test_load_live_missing_dir_did_not_run(tmp_path):
    with pytest.raises(ConfigError):
        load_live(tmp_path / "nope")


def test_load_live_corrupt_newest_refuses_not_falls_back(cfg):
    _put(cfg / "v2.json", "{trunc")
    with pytest.raises(ConfigError) as ei:
        load_live(cfg)
    assert ei.value.file.endswith("v2.json")


def test_load_live_version_mismatch_refuses(cfg):
    _put(cfg / "v2.json", (cfg / "v1.json").read_text())
    with pytest.raises(ConfigError) as ei:
        load_live(cfg)
    assert ei.value.file.endswith("v2.json") and ei.value.json_path == "$.version"


def test_rollback_to_mismatched_target_refused(cfg, store):
    from autohotfix.approve import rollback_to

    pid = store.add_proposal("w", "web1", "hosts[web1].reboot", "never", {})
    approve(store, cfg, [pid], "a", 1)
    _put(cfg / "v1.json", (cfg / "v2.json").read_text())  # v1 now claims version 2
    with pytest.raises(ConfigError):
        rollback_to(cfg, 1, "b", store, base_version=2)
