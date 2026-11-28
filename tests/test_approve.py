# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
import json
import multiprocessing as mp
import os
import stat
from pathlib import Path

import pytest

from autohotfix.approve import PersonRefused, VersionConflict, approve, bootstrap, rollback_to
from autohotfix.config.load import ConfigError, load_config
from autohotfix.config.write import config_dir_versions, current_version, write_version
from autohotfix.state import pairing
from autohotfix.state.store import Store

FIX = Path(__file__).parent / "config" / "fixtures"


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


def _kinds(store, kind):
    return [r for r in store.ledger() if r.kind == kind]


def test_bootstrap_writes_v1(tmp_path, store):
    d = tmp_path / "c"
    d.mkdir()
    assert bootstrap(d, _full(), "op", store) == 1
    assert config_dir_versions(d) == [1]
    c = load_config(d / "v1.json")
    assert c.version == 1 and c.approved_by == "op"
    sid = pairing.dir_id(d)  # decision 0059 r1: the row records the pair's id
    assert _kinds(store, "config_bootstrap")[0].payload == {"version": 1, "state_id": sid}


def test_bootstrap_refuses_second(cfg, store):
    with pytest.raises(ValueError):
        bootstrap(cfg, _full(), "op", store)
    assert config_dir_versions(cfg) == [1]


def test_bootstrap_refuses_when_corrupt_exists(tmp_path, store):
    d = tmp_path / "c"
    d.mkdir()
    (d / "v1.json").write_text("{trunc")
    with pytest.raises(ValueError):
        bootstrap(d, _full(), "op", store)


def test_bootstrap_invalid_writes_nothing(tmp_path, store):
    d = tmp_path / "c"
    d.mkdir()
    doc = _full()
    doc["hosts"][0]["units"][0]["pickup"] = "bounce"
    with pytest.raises(ConfigError):
        bootstrap(d, doc, "op", store)
    assert config_dir_versions(d) == []
    assert not [p for p in d.iterdir() if p.name.startswith(".tmp")]


def _raw_proposal(store, host_id, path, value):
    """Insert an open proposal bypassing add_proposal's checks (defence-in-depth tests)."""
    cur = store._conn.execute(
        "INSERT INTO proposals (created_at, source, host_id, path, value, evidence) "
        "VALUES ('2026-11-23T00:00:00.000000+00:00', 'raw', ?, ?, ?, '{}')",
        (host_id, path, json.dumps(value)),
    )
    return cur.lastrowid


def _pickup_prop(store, value="reload", path="hosts[web1].units[app-web.service].pickup"):
    return store.add_proposal("watcher", "web1", path, value, {})


def test_approve_applies_and_bumps(cfg, store):
    pid = _pickup_prop(store)
    n = approve(store, cfg, [pid], "alice", base_version=1)
    assert n == 2
    c = load_config(cfg / "v2.json")
    unit = next(u for u in c.hosts[0].units if u.name == "app-web.service")
    assert (unit.pickup.kind, unit.pickup.cmd, unit.pickup.secs) == ("reload", None, None)
    assert c.version == 2 and c.approved_by == "alice"
    assert store.open_proposals() == []
    row = _kinds(store, "config_approved")[0]
    assert row.payload["version"] == 2 and row.payload["proposal_ids"] == [pid]
    assert row.payload["diff"] == [
        {
            "path": "hosts[web1].units[app-web.service].pickup",
            "old": "graceful:apachectl graceful",
            "new": "reload",
        }
    ]
    assert json.loads((cfg / "v1.json").read_text())["version"] == 1


def test_approve_creates_missing_final_key(cfg, store):
    pid = store.add_proposal("w", "web2", "hosts[web2].reboot_group", "grp", {})
    approve(store, cfg, [pid], "a", 1)
    doc = json.loads((cfg / "v2.json").read_text())
    assert doc["hosts"][1]["reboot_group"] == "grp"
    assert _kinds(store, "config_approved")[0].payload["diff"][0]["old"] is None


def test_approved_at_has_offset(cfg, store):
    approve(store, cfg, [_pickup_prop(store)], "a", 1)
    at = json.loads((cfg / "v2.json").read_text())["approved_at"]
    assert at.endswith(("+00:00", "Z"))


def test_selectors_vhosts_trees_web(cfg, store):
    ids = [
        store.add_proposal("w", "web1", "hosts[web1].trees[/srv/app].enabled", False, {}),
        store.add_proposal(
            "w", "web1", "hosts[web1].web[apache].vhosts[site.example.lan].tree", "/srv/site", {}
        ),
        store.add_proposal(
            "w", "web1", "hosts[web1].web[apache].reload", "systemctl reload apache2", {}
        ),
    ]
    approve(store, cfg, ids, "a", 1)
    doc = json.loads((cfg / "v2.json").read_text())
    h = doc["hosts"][0]
    assert h["trees"][0]["enabled"] is False
    assert h["web"][0]["vhosts"][1]["tree"] == "/srv/site"


def test_plain_dotted_path_global(cfg, store):
    pid = store.add_proposal("w", None, "global.min_release_age_h", 72, {})
    approve(store, cfg, [pid], "a", 1)
    assert json.loads((cfg / "v2.json").read_text())["global"]["min_release_age_h"] == 72


@pytest.mark.parametrize(
    "path",
    [
        "hosts[nosuch].reboot",  # selector matches nothing
        "hosts[web1].nosuch.reboot",  # missing intermediate
        "hosts[web1].windows[x].tz",  # selector on non-selector list / non-list
        "global[x].reboot_parallel",  # selector on a dict
        "version",
        "approved_by",
        "approved_at",
        "schema",
        "hosts[web1].units[app-web.service].pickup[x]",  # selector on final
        "hosts[web1.reboot",  # malformed
        "",
    ],
)
def test_bad_paths_raise_configerror_and_change_nothing(cfg, store, path):
    # raw row: add_proposal refuses unparseable paths, but approve must still defend itself
    pid = _raw_proposal(store, None, path, "x")
    with pytest.raises(ConfigError) as ei:
        approve(store, cfg, [pid], "a", 1)
    assert ei.value.json_path == path
    assert ei.value.file.endswith("v1.json")
    assert config_dir_versions(cfg) == [1]
    assert len(store.open_proposals()) == 1


def test_selector_dot_in_key_is_opaque(cfg, store):
    # key contains dots; must not be split
    pid = store.add_proposal(
        "w", "web1", "hosts[web1].units[app-worker.service].pickup", "restart", {}
    )
    approve(store, cfg, [pid], "a", 1)
    doc = json.loads((cfg / "v2.json").read_text())
    assert doc["hosts"][0]["units"][1]["pickup"] == "restart"


def test_race_second_approval_conflicts(cfg, store):
    a = _pickup_prop(store)
    b = store.add_proposal("w", "web1", "hosts[web1].reboot", "never", {})
    assert approve(store, cfg, [a], "a", 1) == 2
    with pytest.raises(VersionConflict) as ei:
        approve(store, cfg, [b], "b", 1)
    assert ei.value.current == 2
    assert config_dir_versions(cfg) == [1, 2]
    assert [p.id for p in store.open_proposals()] == [b]


def _racer(args):
    db, cfg, pid, barrier = args
    s = Store(Path(db))
    try:
        barrier.wait()
        try:
            return ("ok", approve(s, Path(cfg), [pid], f"p{pid}", 1))
        except VersionConflict as e:
            return ("conflict", e.current)
    finally:
        s.close()


def test_multiprocess_race_exactly_one_wins(tmp_path):
    db = tmp_path / "s.db"
    s = Store(db)
    d = tmp_path / "cfg"
    d.mkdir()
    bootstrap(d, _full(), "op", s)
    n = 4
    ctx = mp.get_context("spawn")
    paths = [
        "hosts[web1].reboot_group",
        "hosts[web1].sudo",
        "hosts[web2].reboot_group",
        "global.reboot_parallel",
    ]
    vals = ["g", False, "g2", 3]
    hids = ["web1", "web1", "web2", None]
    pids = [s.add_proposal("w", h, p, v, {}) for h, p, v in zip(hids, paths, vals)]
    s.close()
    barrier = ctx.Manager().Barrier(n)
    with ctx.Pool(n) as pool:
        res = pool.map(_racer, [(str(db), str(d), pid, barrier) for pid in pids])
    kinds = sorted(r[0] for r in res)
    assert kinds == ["conflict"] * (n - 1) + ["ok"]
    assert all(r[1] == 2 for r in res)
    assert config_dir_versions(d) == [1, 2]
    s = Store(db)
    assert len(s.open_proposals()) == n - 1
    assert len(_kinds(s, "config_approved")) == 1
    s.close()


def test_invalid_result_writes_nothing(cfg, store):
    pid = _pickup_prop(store, value="bounce")
    with pytest.raises(ConfigError):
        approve(store, cfg, [pid], "a", 1)
    assert config_dir_versions(cfg) == [1]
    assert [p.id for p in store.open_proposals()] == [pid]
    assert sorted(p.name for p in cfg.iterdir() if p.name != ".approve.lock") == [
        "state-id",
        "v1.json",
    ]  # decision 0059: the bootstrap's pair id


def test_corrupt_newest_falls_back(cfg, store):
    approve(store, cfg, [_pickup_prop(store)], "a", 1)
    good = (cfg / "v2.json").read_text()
    (cfg / "v3.json").write_text(good[: len(good) // 2])
    assert current_version(cfg) == 2
    assert config_dir_versions(cfg) == [1, 2, 3]


def test_approve_after_corrupt_newest_never_overwrites_it(cfg, store):
    approve(store, cfg, [_pickup_prop(store)], "a", 1)
    (cfg / "v3.json").write_text("{trunc")
    pid = store.add_proposal("w", "web1", "hosts[web1].reboot", "never", {})
    assert approve(store, cfg, [pid], "a", base_version=2) == 4
    assert (cfg / "v3.json").read_text() == "{trunc"
    assert load_config(cfg / "v4.json").version == 4
    rows = _kinds(store, "config_corrupt")
    assert (
        len(rows) == 1 and rows[0].payload["file"].endswith("v3.json") and rows[0].payload["error"]
    )


def test_base_checked_against_loadable_not_corrupt(cfg, store):
    (cfg / "v2.json").write_text("{trunc")
    pid = _pickup_prop(store)
    with pytest.raises(VersionConflict) as ei:
        approve(store, cfg, [pid], "a", base_version=2)
    assert ei.value.current == 1


def test_non_version_names_ignored(cfg):
    for n in ["v2.json.bak.x", ".tmp-abc", "v2.json~", "v01.json", "vx.json", "v.json", "v2.jsonl"]:
        (cfg / n).write_text("junk")
    assert config_dir_versions(cfg) == [1]
    assert current_version(cfg) == 1


def test_current_version_empty_is_none(tmp_path):
    assert current_version(tmp_path) is None


def test_current_version_does_not_write_ledger(cfg, store):
    (cfg / "v2.json").write_text("{trunc")
    before = len(store.ledger())
    current_version(cfg)
    assert len(store.ledger()) == before


def test_rollback_creates_new_version(cfg, store):
    approve(store, cfg, [_pickup_prop(store)], "a", 1)
    assert rollback_to(cfg, 1, "bob", store, base_version=2) == 3
    v1 = json.loads((cfg / "v1.json").read_text())
    v3 = json.loads((cfg / "v3.json").read_text())
    meta = ("version", "approved_by", "approved_at")
    assert {k: v for k, v in v1.items() if k not in meta} == {
        k: v for k, v in v3.items() if k not in meta
    }
    assert v3["version"] == 3 and v3["approved_by"] == "bob"
    assert json.loads((cfg / "v2.json").read_text())["version"] == 2
    assert _kinds(store, "config_rollback")[0].payload == {
        "from_version": 2,
        "to_content_of": 1,
        "new_version": 3,
    }


def test_rollback_unknown_or_corrupt_target(cfg, store):
    with pytest.raises(LookupError):
        rollback_to(cfg, 9, "b", store, base_version=1)
    (cfg / "v2.json").write_text("{trunc")
    with pytest.raises(ConfigError):
        rollback_to(cfg, 2, "b", store, base_version=1)
    assert config_dir_versions(cfg) == [1, 2]


def test_files_are_0600(cfg, store):
    approve(store, cfg, [_pickup_prop(store)], "a", 1)
    rollback_to(cfg, 1, "b", store, base_version=2)
    for n in ("v1.json", "v2.json", "v3.json", ".approve.lock"):
        assert stat.S_IMODE(os.stat(cfg / n).st_mode) == 0o600, n


def test_no_temp_files_left(cfg, store):
    approve(store, cfg, [_pickup_prop(store)], "a", 1)
    assert not [p for p in cfg.iterdir() if p.name.startswith(".tmp")]


def test_write_version_refuses_existing(cfg):
    doc = json.loads((cfg / "v1.json").read_text())
    before = (cfg / "v1.json").read_text()
    with pytest.raises(FileExistsError):
        write_version(cfg, doc)
    assert (cfg / "v1.json").read_text() == before
    assert not [p for p in cfg.iterdir() if p.name.startswith(".tmp")]


@pytest.mark.parametrize("case", ["missing", "notopen", "dup", "samepath", "empty"])
def test_bad_proposal_sets(cfg, store, case):
    a = _pickup_prop(store)
    b = store.add_proposal("w", "web1", "hosts[web1].reboot", "never", {})
    store.set_proposal_status([b], "rejected", "x")
    c = store.add_proposal("w", "web1", "hosts[web1].sudo", False, {})
    # add_proposal cannot produce two open rows on one path any more; approve still refuses
    d = _raw_proposal(store, "web1", "hosts[web1].sudo", True)
    ids, exc = {
        "missing": ([a, 9999], LookupError),
        "notopen": ([a, b], ValueError),
        "dup": ([a, a], ValueError),
        "samepath": ([a, d, c], ValueError),
        "empty": ([], ValueError),
    }[case]
    with pytest.raises(exc):
        approve(store, cfg, ids, "a", 1)
    assert config_dir_versions(cfg) == [1]
    assert a in [p.id for p in store.open_proposals()]


# -- I1: approve claims proposals atomically with the link --------------------


def test_approve_superseded_proposal_refused(cfg, store):
    a = _pickup_prop(store)
    b = _pickup_prop(store, value="restart")  # supersedes a
    with pytest.raises(ValueError):
        approve(store, cfg, [a], "x", 1)
    assert config_dir_versions(cfg) == [1]
    assert store.get_proposal(a).status == "superseded"
    assert store.get_proposal(b).status == "open"


def test_reject_after_approve_refused(cfg, store):
    a = _pickup_prop(store)
    approve(store, cfg, [a], "x", 1)
    with pytest.raises(ValueError):
        store.set_proposal_status([a], "rejected", "y")
    assert store.get_proposal(a).status == "approved"


def test_concurrent_add_during_approve_waits_for_claim(cfg, store, tmp_path, monkeypatch):
    import threading
    import time

    import autohotfix.approve as ap

    a = _pickup_prop(store)
    real = ap.write_version
    seen = {}

    def adder():
        s2 = Store(tmp_path / "state.db")
        try:
            seen["id"] = _pickup_prop(s2, value="restart")
        finally:
            s2.close()

    def slow_write(d, doc):
        t = threading.Thread(target=adder)
        t.start()
        time.sleep(0.3)
        seen["blocked"] = t.is_alive()  # the add must wait for approve's claim
        seen["thread"] = t
        return real(d, doc)

    monkeypatch.setattr(ap, "write_version", slow_write)
    assert approve(store, cfg, [a], "x", 1) == 2
    seen["thread"].join(10)
    assert seen["blocked"] is True
    assert store.get_proposal(a).status == "approved"
    assert store.get_proposal(seen["id"]).status == "open"
    assert len(_kinds(store, "config_approved")) == 1


def test_link_failure_rolls_back_claim(cfg, store, monkeypatch):
    import autohotfix.approve as ap

    a = _pickup_prop(store)

    def boom(d, doc):
        raise OSError("disk full")

    monkeypatch.setattr(ap, "write_version", boom)
    with pytest.raises(OSError):
        approve(store, cfg, [a], "x", 1)
    assert store.get_proposal(a).status == "open"
    assert _kinds(store, "config_approved") == []
    store.add_proposal("w", "web1", "hosts[web1].reboot", "never", {})  # store still usable


def test_stale_rollback_conflicts(cfg, store):
    approve(store, cfg, [_pickup_prop(store)], "a", 1)  # now at v2
    with pytest.raises(VersionConflict) as ei:
        rollback_to(cfg, 1, "b", store, base_version=1)  # board still showed v1
    assert ei.value.current == 2
    assert config_dir_versions(cfg) == [1, 2]
    assert _kinds(store, "config_rollback") == []


def test_rollback_base_version_is_required(cfg, store):
    with pytest.raises(TypeError):
        rollback_to(cfg, 1, "b", store)  # type: ignore[call-arg]


def test_mixed_person_and_machine_approve_refused_whole(cfg, store):
    """decision 0060 r6: one machine proposal plus one person proposal outside the allowed
    paths, approved together, are refused whole: no new version, both stay open."""
    a = _pickup_prop(store)
    b = store.add_proposal("person", "web1", "hosts[web1].addr", "192.0.2.99", {"base_version": 1})
    with pytest.raises(PersonRefused) as e:
        approve(store, cfg, [a, b], "a", 1)
    assert e.value.pid == b
    assert config_dir_versions(cfg) == [1]
    assert {p.id for p in store.open_proposals()} == {a, b}
    assert not _kinds(store, "config_approved")
