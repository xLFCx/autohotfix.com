# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""A stale inventory proposal can never undo an operator's edit (final review I3, decision
0054 r7): proposals record the config version they merged against, approve refuses an older
one, and a value found equal to the config supersedes the open proposal at that path."""

from __future__ import annotations

import json

import pytest

from autohotfix import cli
from autohotfix.approve import StaleProposal, approve, bootstrap
from autohotfix.config.write import config_lock, load_live, write_version
from autohotfix.inventory.propose import host_values, write
from autohotfix.inventory.trees import FoundTree
from autohotfix.state.store import Store
from tests.inventory.test_propose import FIX, _ev

FOUND = (FoundTree("/srv/new", "pip", "newown", "requirements.txt", True, ""),)


@pytest.fixture
def world(tmp_path):
    s = Store(tmp_path / "state.db")
    d = tmp_path / "cfg"
    d.mkdir()
    bootstrap(d, json.loads(FIX.read_text()), "op", s)
    yield s, d, tmp_path / "state.db"
    s.close()


def _hand_edit(d, edit) -> int:
    """The operator's own next version (README Onboarding)."""
    n, _ = load_live(d)
    doc = json.loads((d / f"v{n}.json").read_text())
    doc |= {"version": n + 1, "approved_by": "op", "approved_at": "2026-11-27T10:00:00Z"}
    edit(doc)
    with config_lock(d):
        write_version(d, doc)
    return n + 1


def _approve_argv(state, d, base, *ids):
    return ["proposals", "approve", "--state", str(state), "--config-dir", str(d),
            "--base-version", str(base), "--by", "op", *map(str, ids)]  # fmt: skip


def test_equal_on_rerun_supersedes_the_old_proposal(world, capsys):
    """Run 1 proposes the units; the operator writes them by hand with a graceful pickup and
    a precheck; run 2 merges onto that edit (fill-only), finds it equal and supersedes run 1's
    proposal, which can then no longer be approved over the edit."""
    store, d, state = world
    _, cfg = load_live(d)
    hid = cfg.hosts[0].id
    v = host_values(FOUND, {"/srv/new": ("new.service",)})
    (pid,) = write(store, cfg, hid, {"units": v["units"]}, _ev(v))
    assert store.get_proposal(pid).evidence["base_version"] == 1
    mine = {"name": "new.service", "pickup": "graceful:systemctl reload new", "precheck": "true"}

    def edit(doc):
        h = next(x for x in doc["hosts"] if x["id"] == hid)
        h["units"] = [*h.get("units", []), mine]

    assert _hand_edit(d, edit) == 2
    _, cfg2 = load_live(d)
    units = [{"name": u.name, "pickup": "restart"} for u in cfg2.hosts[0].units]  # run 2 finds
    assert write(store, cfg2, hid, {"units": units}, {"units": {"fact": 1}}) == []
    assert store.get_proposal(pid).status == "superseded"
    assert cli.main(_approve_argv(state, d, 2, pid)) == 2
    assert "is not open (status 'superseded')" in capsys.readouterr().err
    assert sorted(p.name for p in d.glob("v*.json")) == ["v1.json", "v2.json"]


def test_a_stale_base_is_refused_exit_5(world, capsys):
    """Run 1 proposes against v1; any later version makes it stale: exit 5, nothing written,
    the proposal stays open; a re-run proposes against the new version and approves."""
    store, d, state = world
    _, cfg = load_live(d)
    hid = cfg.hosts[0].id
    v = host_values(FOUND, {})  # a tree no unit imports: approvable on its own
    (pid,) = write(store, cfg, hid, {"trees": v["trees"]}, _ev(v))
    _hand_edit(d, lambda doc: doc["hosts"][0].__setitem__("low_risk_during_watch", True))
    assert cli.main(_approve_argv(state, d, 2, pid)) == 5
    err = capsys.readouterr().err
    assert err == (f"autohotfix: proposal {pid} was made against config version 1, config is "
                   "at 2: re-run inventory\n")  # fmt: skip
    assert store.get_proposal(pid).status == "open"
    assert not (d / "v3.json").exists()
    _, cfg2 = load_live(d)
    (again,) = write(store, cfg2, hid, {"trees": v["trees"]}, _ev(v))
    assert store.get_proposal(pid).status == "superseded"
    assert cli.main(_approve_argv(state, d, 2, again)) == 0, capsys.readouterr().err


@pytest.mark.parametrize("evidence", [{}, {"base_version": None}, {"base_version": True}])
def test_an_inventory_proposal_without_a_current_base_is_stale(world, evidence):
    store, d, _ = world
    _, cfg = load_live(d)
    hid = cfg.hosts[0].id
    pid = store.add_proposal("inventory", hid, f"hosts[{hid}].os", "debian-13", evidence)
    with pytest.raises(StaleProposal, match="re-run inventory"):
        approve(store, d, [pid], "op", 1)
    assert store.get_proposal(pid).status == "open"


def test_other_sources_need_no_base(world):
    store, d, _ = world
    _, cfg = load_live(d)
    hid = cfg.hosts[0].id
    pid = store.add_proposal("import", hid, f"hosts[{hid}].os", "debian-13", {"by": "op"})
    assert approve(store, d, [pid], "op", 1) == 2
