# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Vulnerable packages in `run_once` (engine/_run_cve.py; decisions 0064 and 0065). The fakes
of tests/engine/test_run.py, a fake lane that also lists every installed package, and a fake
OSV fetcher; a real Store and a real config directory in tmp. Nothing contacts a host or the
network."""

from __future__ import annotations

import copy
from datetime import timedelta

import pytest

from autohotfix.engine.decide import Decision
from autohotfix.lanes.protocol import Installed, InventoryFailed
from autohotfix.lanes.result import LaneResult
from autohotfix.registry import pypi_releases
from autohotfix.registry.fetch import FetchError
from autohotfix.versions.scheme import NPM
from tests.engine.test_run import (
    LOOSE,
    NOW,
    OLD,
    PKG_HOLD_WHY,
    SVC,
    YOUNG,
    Env,
    FakeLane,
    _doc,
    _host,
    _lane_res,
    _pkg_hold,
    _summary,
)
from tests.engine.test_run_watch import _inv, _watch_host

TREE = "/srv/app"
GHSA = "GHSA-aaaa-bbbb-cccc"
PYSEC = "PYSEC-2099-1"
CVE = "CVE-2099-0001"
GHSA_LABEL = f"{GHSA} ({CVE})"
RIPE_AT = (NOW - timedelta(hours=2) + timedelta(hours=24)).isoformat(timespec="seconds")


def _vdoc(vid, name, events, alias=None, eco="PyPI"):
    doc = {
        "id": vid,
        "affected": [
            {
                "package": {"ecosystem": eco, "name": name},
                "ranges": [{"type": "ECOSYSTEM", "events": events}],
            }
        ],
    }
    if alias is not None:
        doc["aliases"] = [alias]
    return doc


def _fixed(vid, name, fixed, alias=None, eco="PyPI"):
    return _vdoc(vid, name, [{"introduced": "0"}, {"fixed": fixed}], alias, eco)


def _body(versions):
    return {
        "releases": {v: [{"upload_time_iso_8601": t, "yanked": False}] for v, t in versions.items()}
    }


class FakeOsv:
    """A fake OSV Fetcher: `hits` maps (name, version) to ids, `docs` holds the details."""

    def __init__(self):
        self.hits: dict[tuple[str, str], list[str]] = {}
        self.docs: dict[str, dict] = {}
        self.fail: str | None = None
        self.posts: list[tuple[str, dict]] = []
        self.gets: list[str] = []

    def post_json(self, url, body, timeout):
        self.posts.append((url, copy.deepcopy(body)))
        if self.fail is not None:
            raise FetchError(url, self.fail)
        return {
            "results": [
                {
                    "vulns": [
                        {"id": i} for i in self.hits.get((q["package"]["name"], q["version"]), [])
                    ]
                }
                for q in body["queries"]
            ]
        }

    def get_json(self, url, timeout):
        self.gets.append(url)
        return copy.deepcopy(self.docs[url.rsplit("/", 1)[1]])


class CveLane(FakeLane):
    """FakeLane plus `installed_all` (every package of the tree) and per-name verdicts."""

    osv_ecosystem = "PyPI"

    def __init__(self, kind="pip"):
        super().__init__({})
        self.kind = kind
        if kind == "npm":
            self.osv_ecosystem = "npm"
            self.scheme = NPM
        self.all: dict[tuple[str, str], list[Installed]] = {}
        self.all_fail: set[tuple[str, str]] = set()
        self.verdicts: dict[str, Decision] = {}

    def installed_all(self, runner, tree):
        if (runner.host, tree.path) in self.all_fail:
            raise InventoryFailed("lock has workspace paths")
        return tuple(
            sorted(self.all.get((runner.host, tree.path), ()), key=lambda i: (i.name, i.where))
        )

    def preview(self, runner, tree, row, fetcher, now, min_age_h, waivers):
        self.previews.append(row)
        name, new = row.named[0]
        d = self.verdicts.get(name)
        if d is not None:
            return LaneResult("did_not_run", True, d, (), (), ())
        return _lane_res(name, new)


class CveEnv(Env):
    def __init__(self, tmp, doc, kind="pip"):
        super().__init__(tmp, doc)
        self.lane = CveLane(kind)
        self.osv = FakeOsv()

    def ctx(self, **kw):
        base = {"osv_fetcher": self.osv, "lanes": {self.lane.kind: self.lane}}
        return super().ctx(**(base | kw))

    def pkg(self, name, version, versions, direct=True, tree=TREE, where=""):
        """One installed package: listed by installed_all, and by direct_installed if direct."""
        self.lane.all.setdefault(("web1", tree), []).append(Installed(name, version, where, direct))
        if direct:
            self.lane.inv.setdefault(("web1", tree), {})[name] = version
        if versions is not None:
            self.fetcher.bodies[name] = _body(versions)

    def vuln(self, name, version, doc):
        self.osv.hits.setdefault((name, version), []).append(doc["id"])
        self.osv.docs[doc["id"]] = doc


def _cve_doc(trees=(TREE,), cve=None, breaker=None):
    doc = _doc([_host("web1", "192.0.2.10", list(trees))], breaker=breaker)
    if cve is not None:
        doc["global"]["cve"] = cve
    return doc


@pytest.fixture
def mk(tmp_path):
    n = iter(range(1000))

    def make(doc=None, kind="pip"):
        d = tmp_path / f"env{next(n)}"
        d.mkdir()
        doc = doc or _cve_doc()
        if kind == "npm":
            for t in doc["hosts"][0]["trees"]:
                t["kind"], t["manifest"] = "npm", "package.json"
        return CveEnv(d, doc, kind)

    return make


def _rows(rep, name):
    return [r for r in rep.rows if r.name == name and r.tree not in ("apt", "stale", "reboot")]


# ---- direct packages (0065 r2) ----


def test_direct_row_annotated_fixes(mk):
    """decision 0065 r1, r2: the direct target fixes the vulnerability; the row carries
    `vulns` and its why ends `; fixes <ids>`. The target is unchanged (decision 0001)."""
    env = mk()
    env.pkg("examplelib", "2.3.0", {"2.3.0": OLD, "2.3.1": OLD})
    env.vuln("examplelib", "2.3.0", _fixed(GHSA, "examplelib", "2.3.1", CVE))
    rep = env.run()
    (row,) = _rows(rep, "examplelib")
    assert row.status == "apply_now" and row.target == "2.3.1"
    assert row.vulns == (GHSA_LABEL,)
    assert f"; fixes {GHSA_LABEL}" in row.why
    assert [c[2:4] for c in env.changes] == [("examplelib", "2.3.1")]
    assert rep.outcome == "passed"


def test_direct_target_short_of_fix_names_waive_age_command(mk):
    """decision 0065 r2, decision 0066: the target (the newest ripe release) does not reach
    the fix, which is only younger than the floor: the why names the hand command."""
    env = mk()
    env.pkg("examplelib", "2.2.0", {"2.2.0": OLD, "2.2.5": OLD, "2.3.1": YOUNG})
    env.vuln("examplelib", "2.2.0", _fixed(GHSA, "examplelib", "2.3.1"))
    rep = env.run()
    (row,) = _rows(rep, "examplelib")
    assert row.status == "apply_now" and row.target == "2.2.5" and row.vulns == (GHSA,)
    cmd = (
        "autohotfix lane pip --host web1 --tree /srv/app --pkg examplelib==2.3.1 --waive-age"
        " --by … --reason … (decision 0066)"
    )
    assert f"; {GHSA} fixed in 2.3.1, eligible at {RIPE_AT}; now only by hand: {cmd}" in row.why
    assert "fixes" not in row.why


def test_direct_major_only_fix_major_row_names_ids(mk):
    """decision 0065 r2, decision 0007: the fix exists only in a major; the major row names
    the ids and nothing is installed."""
    env = mk()
    env.pkg("examplelib", "2.3.0", {"2.3.0": OLD, "3.0.0": OLD})
    env.vuln("examplelib", "2.3.0", _fixed(GHSA, "examplelib", "3.0.0", CVE))
    rep = env.run()
    (row,) = _rows(rep, "examplelib")
    assert row.status == "major" and row.target == "3.0.0"
    assert GHSA_LABEL in row.why and row.vulns == (GHSA_LABEL,)
    assert env.changes == []


def test_no_fixed_release_row_is_held_upstream(mk):
    """decisions 0065 r2, 0081: a direct package with no other row and no known fix is
    `held_upstream` (waiting on upstream, not on a person), the why unchanged, and `unfixed`
    names the vulnerabilities; it is not did_not_run (decision 0039)."""
    env = mk()
    env.pkg("examplelib", "2.3.0", {"2.3.0": OLD})
    env.vuln("examplelib", "2.3.0", _vdoc(PYSEC, "examplelib", [{"introduced": "0"}]))
    rep = env.run()
    (row,) = _rows(rep, "examplelib")
    assert row.status == "held_upstream" and row.vulns == (PYSEC,)
    assert row.why == f"known vulnerability {PYSEC}; no fixed release"
    assert row.unfixed == (PYSEC,)
    assert rep.outcome == "passed" and env.changes == []


def test_partial_unfixed_recorded(mk):
    """decision 0081: an update row whose why ends `no fixed release for X` keeps its status
    and records `unfixed == (X,)`; the fixed one is not in it."""
    env = mk()
    env.pkg("examplelib", "2.3.0", {"2.3.0": OLD, "2.3.1": OLD})
    env.vuln("examplelib", "2.3.0", _fixed(GHSA, "examplelib", "2.3.1"))
    env.vuln("examplelib", "2.3.0", _vdoc(PYSEC, "examplelib", [{"introduced": "0"}]))
    (row,) = _rows(env.run(), "examplelib")
    assert row.status == "apply_now" and row.unfixed == (PYSEC,)
    assert f"; no fixed release for {PYSEC}" in row.why
    env.pkg("examplecore", "2.3.0", {"2.3.0": OLD, "2.3.1": OLD}, direct=False)
    env.vuln("examplecore", "2.3.0", _fixed(GHSA, "examplecore", "2.3.1"))
    env.vuln("examplecore", "2.3.0", _vdoc(PYSEC, "examplecore", [{"introduced": "0"}]))
    (row,) = _rows(env.run(), "examplecore")
    assert row.status == "apply_now" and row.unfixed == (PYSEC,)
    assert f"; no fixed release for {PYSEC}" in row.why


def test_fixable_row_has_no_unfixed(mk):
    """decision 0081: a row whose vulnerabilities all have a fixed release records none."""
    env = mk()
    env.pkg("examplelib", "2.3.0", {"2.3.0": OLD, "2.3.1": OLD})
    env.vuln("examplelib", "2.3.0", _fixed(GHSA, "examplelib", "2.3.1"))
    (row,) = _rows(env.run(), "examplelib")
    assert row.unfixed == ()


def test_direct_unfixed_beside_a_fix_names_both(mk):
    """decision 0065 r2: one vulnerability is fixed by the target, the other has no fix."""
    env = mk()
    env.pkg("examplelib", "2.3.0", {"2.3.0": OLD, "2.3.1": OLD})
    env.vuln("examplelib", "2.3.0", _fixed(GHSA, "examplelib", "2.3.1"))
    env.vuln("examplelib", "2.3.0", _vdoc(PYSEC, "examplelib", [{"introduced": "0"}]))
    (row,) = _rows(env.run(), "examplelib")
    assert row.vulns == (GHSA, PYSEC)
    assert f"; fixes {GHSA}; no fixed release for {PYSEC}" in row.why


def test_fixes_only_on_rows_that_will_install(mk):
    """decision 0065 r2: "fixes" is said only by a row that installs (apply_now here); a
    major row that installs nothing never says it."""
    env = mk()
    env.pkg("examplelib", "2.3.0", {"2.3.0": OLD, "3.0.0": OLD})
    env.vuln("examplelib", "2.3.0", _fixed(GHSA, "examplelib", "3.0.0", CVE))
    (row,) = _rows(env.run(), "examplelib")
    assert row.status == "major" and "fixes" not in row.why
    assert f"3.0.0 would fix {GHSA_LABEL}" in row.why


def test_direct_refused_row_says_would_fix(mk):
    """decision 0065 r2: a refused direct row installs nothing: `<target> would fix <ids>`."""
    env = mk()
    env.pkg("examplelib", "2.3.0", {"2.3.0": OLD, "2.3.1": OLD})
    env.vuln("examplelib", "2.3.0", _fixed(GHSA, "examplelib", "2.3.1"))
    why = "blocked by examplecore 1.0.0's pin (examplelib<2.3.1) (decision 0009)"
    env.lane.verdicts["examplelib"] = Decision("refuse", why, None, ())
    (row,) = _rows(env.run(), "examplelib")
    assert row.status == "refused" and "fixes" not in row.why
    assert row.why.endswith(f"; 2.3.1 would fix {GHSA}")


def test_outside_window_row_says_would_fix(mk):
    """decision 0065 r2: a row placed outside the window installs nothing this run."""
    env = mk(_doc([_host("web1", "192.0.2.10", [SVC], window=("02:00", "06:00"))]))
    env.pkg("examplelib", "2.3.0", {"2.3.0": OLD, "2.3.1": OLD}, tree=SVC)
    env.vuln("examplelib", "2.3.0", _fixed(GHSA, "examplelib", "2.3.1"))
    (row,) = _rows(env.run(), "examplelib")
    assert row.status == "outside_window" and "fixes" not in row.why
    assert f"; 2.3.1 would fix {GHSA}" in row.why and env.changes == []


# ---- transitive pip packages (0065 r3) ----


def _with_parent(env):
    env.pkg("examplelib", "2.0.0", {"2.0.0": OLD})  # direct, clean, up to date: no row


def test_transitive_pip_fix_row_smallest_fixing_release(mk):
    """decision 0065 r3: a vulnerable package the manifest does not name is fixed with the
    SMALLEST same-major ripe release that fixes it, previewed and applied like a direct row."""
    env = mk()
    _with_parent(env)
    env.pkg("examplecore", "2.3.0", {"2.3.0": OLD, "2.3.1": OLD, "2.4.0": OLD}, direct=False)
    env.vuln("examplecore", "2.3.0", _fixed(GHSA, "examplecore", "2.3.1", CVE))
    rep = env.run()
    (row,) = _rows(rep, "examplecore")
    assert row.status == "apply_now" and row.target == "2.3.1" and row.installed == "2.3.0"
    assert row.vulns == (GHSA_LABEL,) and f"fixes {GHSA_LABEL}" in row.why
    assert [p.named for p in env.lane.previews] == [(("examplecore", "2.3.1"),)]
    assert [c[:4] for c in env.changes] == [("web1", TREE, "examplecore", "2.3.1")]
    assert _rows(rep, "examplelib") == [] and rep.outcome == "passed"


def test_transitive_young_fix_wait_row(mk):
    """decision 0065 r3, decision 0066: the only fixing release is younger than the floor: a
    wait row with the hand command, and no preview."""
    env = mk()
    _with_parent(env)
    env.pkg("examplecore", "2.3.0", {"2.3.0": OLD, "2.3.1": YOUNG}, direct=False)
    env.vuln("examplecore", "2.3.0", _fixed(GHSA, "examplecore", "2.3.1"))
    rep = env.run()
    (row,) = _rows(rep, "examplecore")
    assert row.status == "wait" and row.target == "2.3.1" and row.when == RIPE_AT
    assert "--pkg examplecore==2.3.1 --waive-age --by … --reason … (decision 0066)" in row.why
    assert row.why.startswith(f"{GHSA} fixed in 2.3.1, eligible at {RIPE_AT}")
    assert env.lane.previews == [] and env.changes == []


def test_run_never_waives_age(mk):
    """decisions 0066, 0011: `run` passes no waiver, so the young transitive fix of Task 8
    stays a wait row, with no preview and no change; only the hand command waives."""
    env = mk()
    _with_parent(env)
    env.pkg("examplecore", "2.3.0", {"2.3.0": OLD, "2.3.1": YOUNG}, direct=False)
    env.vuln("examplecore", "2.3.0", _fixed(GHSA, "examplecore", "2.3.1"))
    rep = env.run()
    (row,) = _rows(rep, "examplecore")
    assert row.status == "wait" and row.target == "2.3.1"
    assert env.lane.previews == [] and env.changes == []


def test_transitive_major_only_fix_is_major_row(mk):
    """decision 0065 r3, decision 0007: a fix only in a major is a major row, never applied."""
    env = mk()
    _with_parent(env)
    env.pkg("examplecore", "2.3.0", {"2.3.0": OLD, "3.0.0": OLD}, direct=False)
    env.vuln("examplecore", "2.3.0", _fixed(GHSA, "examplecore", "3.0.0"))
    (row,) = _rows(env.run(), "examplecore")
    assert row.status == "major" and row.target == "3.0.0" and GHSA in row.why
    assert env.changes == []


def test_transitive_no_fix_needs_you(mk):
    """decision 0065 r3: no known fix for a transitive package: a needs_you row."""
    env = mk()
    _with_parent(env)
    env.pkg("examplecore", "2.3.0", None, direct=False)
    env.vuln("examplecore", "2.3.0", _vdoc(PYSEC, "examplecore", [{"introduced": "0"}]))
    (row,) = _rows(env.run(), "examplecore")
    assert row.status == "held_upstream" and row.unfixed == (PYSEC,)
    assert row.why == f"known vulnerability {PYSEC}; no fixed release"


def test_transitive_fix_outside_parent_range_is_held(mk):
    """decision 0065 r3, decision 0009, decision 0081: the pip preview's dependents step finds
    the fix outside the parent's range: the row is `held_upstream` with "blocked by …" and no
    change runs."""
    env = mk()
    _with_parent(env)
    env.pkg("examplecore", "2.3.0", {"2.3.0": OLD, "2.3.1": OLD}, direct=False)
    env.vuln("examplecore", "2.3.0", _fixed(GHSA, "examplecore", "2.3.1"))
    why = "blocked by examplelib 2.0.0's pin (examplecore<2.3.1) (decision 0009)"
    env.lane.verdicts["examplecore"] = Decision("held_upstream", why, None, ())
    rep = env.run()
    (row,) = _rows(rep, "examplecore")
    assert row.status == "held_upstream" and row.why.startswith(why) and row.vulns == (GHSA,)
    assert "fixes" not in row.why and f"2.3.1 would fix {GHSA}" in row.why
    assert env.changes == []


def test_transitive_release_lookup_failure_is_did_not_run(mk):
    """decision 0004: a release list that cannot be read is did_not_run, never "no fix"."""
    env = mk()
    _with_parent(env)
    env.pkg("examplecore", "2.3.0", None, direct=False)  # no body: the fake fetcher raises
    env.vuln("examplecore", "2.3.0", _fixed(GHSA, "examplecore", "2.3.1"))
    rep = env.run()
    (row,) = _rows(rep, "examplecore")
    assert row.status == "did_not_run" and row.why.endswith("(decision 0004)")
    assert rep.outcome == "did_not_run"


def test_transitive_on_blocked_tree_is_needs_human(mk):
    """decision 0023, decision 0065 r3: an open needs-human result on the tree: the
    transitive row is needs_human too, never previewed."""
    env = mk(_cve_doc(breaker=LOOSE))
    env.pkg("examplelib", "2.0.0", {"2.0.0": OLD, "2.0.1": OLD})
    env.pkg("examplecore", "2.3.0", {"2.3.0": OLD, "2.3.1": OLD}, direct=False)
    env.vuln("examplecore", "2.3.0", _fixed(GHSA, "examplecore", "2.3.1"))
    env.outcomes["examplelib"] = ("failed", True)
    env.run()
    env.changes.clear()
    env.lane.previews.clear()
    rep = env.run()
    (row,) = _rows(rep, "examplecore")
    assert row.status == "needs_human" and "ack it first" in row.why
    assert "fixes" not in row.why and f"; 2.3.1 would fix {GHSA}" in row.why
    assert env.lane.previews == [] and env.changes == []


def test_npm_transitive_needs_you_with_lock_path(mk):
    """decision 0065 r4: a vulnerable npm package the manifest does not name is never
    automatic: a needs_you row keyed by the package name, why naming its lock path."""
    env = mk(kind="npm")
    where = "node_modules/examplelib/node_modules/left-pad-example"
    env.lane.inv[("web1", TREE)] = {}
    env.pkg("left-pad-example", "1.0.0", None, direct=False, where=where)
    env.vuln("left-pad-example", "1.0.0", _fixed(GHSA, "left-pad-example", "1.0.1", eco="npm"))
    rep = env.run()
    (row,) = _rows(rep, "left-pad-example")
    assert row.status == "needs_you" and row.vulns == (GHSA,)
    assert (
        row.why == f"{where} 1.0.0 has {GHSA}; fixed in 1.0.1: update the package that requires it"
    )
    assert env.lane.previews == [] and env.changes == []
    assert env.osv.posts[0][1]["queries"][0]["package"] == {
        "ecosystem": "npm",
        "name": "left-pad-example",
    }


def test_npm_transitive_no_fixed_release_is_held_upstream(mk):
    """decisions 0065 r4, 0081: an npm package the manifest does not name, with no fixed
    release, waits on upstream: `held_upstream`, its why unchanged, `unfixed` set."""
    env = mk(kind="npm")
    where = "node_modules/examplelib/node_modules/left-pad-example"
    env.lane.inv[("web1", TREE)] = {}
    env.pkg("left-pad-example", "1.0.0", None, direct=False, where=where)
    doc = _vdoc(GHSA, "left-pad-example", [{"introduced": "0"}], eco="npm")
    env.vuln("left-pad-example", "1.0.0", doc)
    (row,) = _rows(env.run(), "left-pad-example")
    assert row.status == "held_upstream" and row.unfixed == (GHSA,)
    assert row.why == f"{where} 1.0.0 has {GHSA}; no fixed release"
    assert env.lane.previews == [] and env.changes == []


def test_clean_transitive_no_row(mk):
    """decision 0065 r5: a transitive package with no vulnerability gets no row, though OSV
    was asked about it (decision 0064 r1)."""
    env = mk()
    env.pkg("examplelib", "2.0.0", {"2.0.0": OLD, "2.0.1": OLD})
    env.pkg("examplecore", "2.3.0", {"2.3.0": OLD, "2.3.1": OLD}, direct=False)
    rep = env.run()
    assert _rows(rep, "examplecore") == []
    (row,) = _rows(rep, "examplelib")
    assert row.vulns == () and "fixes" not in row.why
    queried = [q["package"]["name"] for _, b in env.osv.posts for q in b["queries"]]
    assert queried == ["examplecore", "examplelib"]


# ---- failure, switch, summary, watch ----


@pytest.mark.parametrize("how", ["osv", "inventory"])
def test_osv_failure_tree_row_did_not_run_updates_still_planned(mk, how):
    """decision 0064 r5, decision 0021 (Review Focus 1): a lookup that failed is one
    did_not_run tree row, never "no vulnerabilities"; the update rows are still planned and
    applied, and the run is did_not_run."""
    env = mk()
    env.pkg("examplelib", "2.0.0", {"2.0.0": OLD, "2.0.1": OLD})
    if how == "osv":
        env.osv.fail = "http 500"
        want = "vulnerability lookup failed: OSV /v1/querybatch: http 500 (decision 0004)"
    else:
        env.lane.all_fail.add(("web1", TREE))
        want = (
            "vulnerability check could not read the tree: lock has workspace paths (decision 0021)"
        )
    rep = env.run()
    tree_rows = [r for r in rep.rows if r.tree == TREE and r.name == ""]
    assert [(r.status, r.why) for r in tree_rows] == [("did_not_run", want)]
    assert [c[2:4] for c in env.changes] == [("examplelib", "2.0.1")]
    assert rep.outcome == "did_not_run"


def test_installed_all_crash_is_unreadable_not_osv(mk, monkeypatch):
    """A crash of `installed_all` (not InventoryFailed) blames the tree, never OSV (plan 12 M4)."""
    env = mk()
    env.pkg("examplelib", "2.0.0", {"2.0.0": OLD, "2.0.1": OLD})

    def boom(runner, tree):
        raise RuntimeError("boom")

    monkeypatch.setattr(env.lane, "installed_all", boom)
    rep = env.run()
    (row,) = [r for r in rep.rows if r.tree == TREE and r.name == ""]
    assert row.status == "did_not_run"
    assert row.why.startswith("vulnerability check could not read the tree: ")
    assert "vulnerability lookup failed" not in row.why
    assert env.osv.posts == []


def test_inventory_failure_has_its_own_wording():
    """decision 0064 r5 amended (plan 12): the unreadable wording and constant."""
    from autohotfix.engine import _run_cve as rc

    assert rc.UNREADABLE_WHY == "vulnerability check could not read the tree"
    assert rc.unreadable("x") == "vulnerability check could not read the tree: x (decision 0021)"


def test_osv_failure_wording_unchanged():
    """decision 0064 r5: OSV failures keep `vulnerability lookup failed: <why> (decision 0004)`."""
    from autohotfix.engine import _run_cve as rc

    assert rc.OSV_WHY == "vulnerability lookup failed"
    assert rc.osv_failed("x") == "vulnerability lookup failed: x (decision 0004)"


def test_cve_disabled_sends_nothing_and_no_vulns(mk):
    """decision 0064 r2: `global.cve.enabled: false` sends nothing and no row mentions
    vulnerabilities."""
    env = mk(_cve_doc(cve={"enabled": False}))
    env.pkg("examplelib", "2.3.0", {"2.3.0": OLD, "2.3.1": OLD})
    env.pkg("examplecore", "2.3.0", {"2.3.0": OLD, "2.3.1": OLD}, direct=False)
    env.vuln("examplelib", "2.3.0", _fixed(GHSA, "examplelib", "2.3.1"))
    env.vuln("examplecore", "2.3.0", _fixed(PYSEC, "examplecore", "2.3.1"))
    rep = env.run()
    assert env.osv.posts == [] and env.osv.gets == []
    assert all(r.vulns == () for r in rep.rows)
    assert all(GHSA not in r.why and PYSEC not in r.why for r in rep.rows)
    assert _rows(rep, "examplecore") == []
    assert all(r["vulns"] == [] for r in _summary(env)["rows"])


def test_summary_rows_carry_vulns(mk):
    """decision 0065 r1, decision 0039: the run_summary ledger row's rows carry `vulns`."""
    env = mk()
    env.pkg("examplelib", "2.3.0", {"2.3.0": OLD, "2.3.1": OLD})
    env.pkg("examplecore", "2.3.0", {"2.3.0": OLD, "2.3.1": OLD}, direct=False)
    env.vuln("examplelib", "2.3.0", _fixed(GHSA, "examplelib", "2.3.1", CVE))
    env.vuln("examplecore", "2.3.0", _fixed(PYSEC, "examplecore", "2.3.1"))
    env.run()
    got = {r["name"]: r["vulns"] for r in _summary(env)["rows"] if r["tree"] == TREE}
    assert got == {"examplelib": [GHSA_LABEL], "examplecore": [PYSEC]}


def test_summary_row_carries_unfixed(mk):
    """decision 0081: every run_summary row carries `unfixed` as a list ([] when none)."""
    env = mk()
    env.pkg("examplelib", "2.3.0", {"2.3.0": OLD, "2.3.1": OLD})
    env.pkg("examplecore", "2.3.0", None, direct=False)
    env.vuln("examplelib", "2.3.0", _fixed(GHSA, "examplelib", "2.3.1", CVE))
    env.vuln("examplecore", "2.3.0", _vdoc(PYSEC, "examplecore", [{"introduced": "0"}]))
    env.run()
    rows = _summary(env)["rows"]
    assert all(isinstance(r["unfixed"], list) for r in rows)
    got = {r["name"]: (r["status"], r["unfixed"]) for r in rows if r["tree"] == TREE}
    assert got == {"examplelib": ("apply_now", []), "examplecore": ("held_upstream", [PYSEC])}


def test_one_osv_memo_for_the_pass(mk):
    """decision 0064 r3: each vulnerability's details are fetched once per run, however many
    trees name it."""
    env = mk(_cve_doc(trees=(TREE, SVC)))
    doc = _fixed(GHSA, "examplecore", "2.3.1")
    for t in (TREE, SVC):
        env.pkg("examplecore", "2.3.0", {"2.3.0": OLD, "2.3.1": OLD}, direct=False, tree=t)
    env.vuln("examplecore", "2.3.0", doc)
    env.run()
    assert len(env.osv.posts) == 2 and len(env.osv.gets) == 1


def test_watch_host_transitive_row_follows_0058(mk):
    """decision 0058 r2, decision 0065 r5: on a host under watch a transitive fix row is
    narrowed like any row: allowed on a unitless tree, `watch` on a tree with a unit."""
    env = mk(_watch_host(_cve_doc(trees=(TREE, SVC))))
    _inv(env, {TREE: [], SVC: ["exampleapp.service"]})
    for t in (TREE, SVC):
        env.pkg("examplecore", "2.3.0", {"2.3.0": OLD, "2.3.1": OLD}, direct=False, tree=t)
    env.vuln("examplecore", "2.3.0", _fixed(GHSA, "examplecore", "2.3.1"))
    rep = env.run()
    got = {r.tree: r.status for r in _rows(rep, "examplecore")}
    assert got == {TREE: "apply_now", SVC: "watch"}
    assert [c[1:4] for c in env.changes] == [(TREE, "examplecore", "2.3.1")]


def test_pip_inventory_disagreement_is_needs_you_never_automatic(mk):
    """decision 0065 r3, decision 0021: the manifest read names a package that the full
    inventory lists as not direct; unclear, so a person reads it: needs_you, no preview."""
    env = mk()
    env.pkg("examplecore", "2.3.0", {"2.3.0": OLD}, direct=False)
    env.lane.inv[("web1", TREE)] = {"examplecore": "2.3.0"}
    env.vuln("examplecore", "2.3.0", _fixed(GHSA, "examplecore", "2.3.1"))
    rep = env.run()
    (row,) = _rows(rep, "examplecore")
    assert row.status == "needs_you" and "inventory reads disagree" in row.why
    assert row.vulns == (GHSA,) and env.lane.previews == [] and env.changes == []


# ---- rows rewritten later keep the ids (ruling T8-W) ----


def test_watch_narrowed_vulnerable_row_still_names_ids(mk):
    """decision 0065 r1, decision 0058: a vulnerable row narrowed to `watch` keeps `vulns`,
    and its rewritten why still names them."""
    env = mk(_watch_host(_cve_doc(trees=(SVC,))))
    _inv(env, {SVC: ["exampleapp.service"]})
    env.pkg("examplelib", "2.3.0", {"2.3.0": OLD, "2.3.1": OLD}, tree=SVC)
    env.vuln("examplelib", "2.3.0", _fixed(GHSA, "examplelib", "2.3.1", CVE))
    (row,) = _rows(env.run(), "examplelib")
    assert row.status == "watch" and row.vulns == (GHSA_LABEL,)
    assert row.why.startswith("waits for sign-off") and GHSA_LABEL in row.why
    assert env.changes == []


def test_unstarted_vulnerable_row_still_names_ids(mk):
    """decision 0065 r1, decision 0023: an earlier change on the tree needs a person, so the
    vulnerable row never starts; its rewritten why still names the ids."""
    env = mk(_cve_doc(breaker=LOOSE))
    env.pkg("examplelib", "2.0.0", {"2.0.0": OLD, "2.0.1": OLD})
    env.pkg("examplecore", "2.3.0", {"2.3.0": OLD, "2.3.1": OLD}, direct=False)
    env.vuln("examplecore", "2.3.0", _fixed(PYSEC, "examplecore", "2.3.1"))
    env.outcomes["examplelib"] = ("failed", True)
    rep = env.run()
    (row,) = _rows(rep, "examplecore")
    assert row.status == "needs_human" and "needs a person" in row.why
    assert row.vulns == (PYSEC,) and f"known vulnerability {PYSEC}" in row.why
    assert [c[2] for c in env.changes] == ["examplelib"]


def test_keep_vuln_text_leaves_clean_rows_alone():
    """decision 0065 r5: a row with no vulnerability keeps the new why unchanged."""
    from autohotfix.engine._run_cve_text import keep_vuln_text
    from autohotfix.engine.schedule import RowPlan

    clean = RowPlan("web1", TREE, "examplelib", "1.0.0", "1.0.1", "apply_now", "x", None)
    assert keep_vuln_text(clean, "new") == "new"
    hit = RowPlan("web1", TREE, "examplelib", "1.0.0", "1.0.1", "apply_now", "x", None, (GHSA,))
    assert keep_vuln_text(hit, "new") == f"new; known vulnerability {GHSA}"


# ---- plan 12 task 3: plan 11 carry ----


def test_npm_alias_of_direct_dep_does_not_annotate_direct_row(mk):
    """decision 0065 r2: an npm alias copy (lock path `node_modules/examplelib-alias`, real
    name `examplelib`) is its own direct package; its vulnerability never annotates the direct
    `examplelib` row, and the alias gets its own needs_you row."""
    env = mk(kind="npm")
    env.pkg("examplelib", "2.0.0", {"2.0.0": OLD}, where="node_modules/examplelib")
    env.pkg(
        "examplelib-alias",
        "1.0.0",
        {"0.9.0": OLD, "1.0.0": OLD},
        where="node_modules/examplelib-alias",
    )
    env.lane.all[("web1", TREE)][1] = Installed(
        "examplelib", "1.0.0", "node_modules/examplelib-alias", True
    )
    env.vuln("examplelib", "1.0.0", _fixed(GHSA, "examplelib", "1.0.1", eco="npm"))
    rep = env.run(releases={"npm": pypi_releases})  # the fake registry body is PyPI-shaped
    assert all(
        r.vulns == () and "known vulnerability" not in r.why for r in _rows(rep, "examplelib")
    )
    (alias,) = _rows(rep, "examplelib-alias")
    assert alias.status == "needs_you" and alias.vulns == (GHSA,)
    # decision 0081: OSV is matched on the alias copy's real name, so its fix is found and it
    # is not read as "no fixed release" (held_upstream, a vuln_unfixed alert later)
    assert alias.unfixed == () and "no fixed release" not in alias.why


def test_osv_failure_keeps_transitive_queue_age(mk):
    """decision 0030, decision 0064 r5: a transitive key stored at t0 keeps its first_seen
    across a run whose OSV lookup failed (the tree could not be judged, so its transitive
    keys are carried, never pruned)."""
    env = mk()
    _with_parent(env)
    env.pkg("examplecore", "2.3.0", {"2.3.0": OLD, "2.3.1": OLD}, direct=False)
    env.vuln("examplecore", "2.3.0", _fixed(GHSA, "examplecore", "2.3.1", CVE))

    def seen():
        s = env.store()
        try:
            with s.transaction() as c:
                return c.execute("SELECT tree, name, first_seen FROM row_seen").fetchall()
        finally:
            s.close()

    env.run(change=lambda *a, **k: (_ for _ in ()).throw(AssertionError("no change")))
    first = seen()
    assert [(t, n) for t, n, _ in first] == [(TREE, "examplecore")]
    env.osv.fail = "http 500"
    env.run(now=lambda: NOW + timedelta(hours=1))
    assert seen() == first
    env.osv.fail = None
    env.run(now=lambda: NOW + timedelta(hours=2))
    assert seen() == first


# ---- decision 0081 r4: a package hold stops the install, never the warning


def test_held_npm_package_not_installed(mk):
    """decision 0081 r4: npm names match lowercased; the held package never reaches the lane
    preview, its row is `held_upstream`; the other direct package still applies."""
    env = mk(kind="npm")
    env.pkg("examplelib", "1.0.0", {"1.0.0": OLD, "1.1.0": OLD})
    env.pkg("otherlib", "1.0.0", {"1.0.0": OLD, "1.1.0": OLD})
    _pkg_hold(env, "ExampleLib", tree=TREE)
    rep = env.run(releases={"npm": pypi_releases})  # the fake fetcher serves PyPI bodies
    assert [p.named for p in env.lane.previews] == [(("otherlib", "1.1.0"),)]
    assert [c[2] for c in env.changes] == ["otherlib"]
    (row,) = _rows(rep, "examplelib")
    assert (row.status, row.target, row.why) == ("held_upstream", "1.1.0", PKG_HOLD_WHY)


def test_held_vulnerable_package_keeps_vulns_and_unfixed(mk):
    """decision 0081 r4, r5: a held vulnerable package installs nothing, but its row keeps
    `vulns` and `unfixed` (the alert reads them) and its why still names them."""
    env = mk()
    env.pkg("examplelib", "2.3.0", {"2.3.0": OLD, "2.3.1": OLD})
    env.vuln("examplelib", "2.3.0", _fixed(GHSA, "examplelib", "2.3.1", CVE))
    env.vuln("examplelib", "2.3.0", _vdoc(PYSEC, "examplelib", [{"introduced": "0"}]))
    _pkg_hold(env, "examplelib", tree=TREE)
    rep = env.run()
    (row,) = _rows(rep, "examplelib")
    assert row.status == "held_upstream" and row.target == "2.3.1"
    assert row.vulns == tuple(sorted((GHSA_LABEL, PYSEC))) and row.unfixed == (PYSEC,)
    assert row.why.startswith(f"{PKG_HOLD_WHY}; 2.3.1 would fix {GHSA_LABEL}")
    assert env.lane.previews == [] and env.changes == []
    stored = next(r for r in _summary(env)["rows"] if r["name"] == "examplelib")
    assert stored["unfixed"] == [PYSEC] and stored["vulns"]


def test_held_transitive_pip_fix_not_installed(mk):
    """decision 0081 r4: a vulnerability fix of a package the manifest does not name is
    held like a routine update: no preview, `held_upstream` with the fix as its target."""
    env = mk()
    _with_parent(env)
    env.pkg("examplecore", "2.3.0", {"2.3.0": OLD, "2.3.1": OLD}, direct=False)
    env.vuln("examplecore", "2.3.0", _fixed(GHSA, "examplecore", "2.3.1", CVE))
    _pkg_hold(env, "ExampleCore", tree=TREE)
    rep = env.run()
    (row,) = _rows(rep, "examplecore")
    assert (row.status, row.target, row.vulns) == ("held_upstream", "2.3.1", (GHSA_LABEL,))
    assert row.why == f"{PKG_HOLD_WHY}; 2.3.1 would fix {GHSA_LABEL}"
    assert env.lane.previews == [] and env.changes == []


class NpmPullInLane(CveLane):
    def __init__(self, extra):
        super().__init__("npm")
        self.extra = extra

    def preview(self, runner, tree, row, fetcher, now, min_age_h, waivers):
        from autohotfix.engine.decide import Change

        self.previews.append(row)
        name, new = row.named[0]
        more = tuple(Change(n, "1.0.0", "2.0.0") for n in self.extra.get(name, ()))
        d = Decision("apply", "all checks passed", None, (Change(name, "1.0.0", new), *more))
        return LaneResult("passed", True, d, (), (), ())

    def changed_names(self, decision):  # as the npm lane: the last lock-path segment
        return frozenset(c.name.rsplit("node_modules/", 1)[-1] for c in decision.changes)


def test_held_npm_package_pulled_in_by_another_candidate_is_not_installed(mk):
    """review r1 #1: an npm decision that changes a held package (by its lock path) besides
    the row's own is `held_upstream`; the lane never applies it."""
    env = mk(kind="npm")
    env.lane = NpmPullInLane({"examplelib": ("node_modules/examplelib/node_modules/heldlib",)})
    env.pkg("examplelib", "1.0.0", {"1.0.0": OLD, "1.1.0": OLD})
    _pkg_hold(env, "HeldLib", tree=TREE)
    rep = env.run(releases={"npm": pypi_releases})
    (row,) = _rows(rep, "examplelib")
    assert row.status == "held_upstream"
    assert row.why == f"would pull in held package heldlib ({PKG_HOLD_WHY})"
    assert env.changes == []


# ---- final review M1 / T4: `read_trees` lists a tree only when its OSV scan RAN ----


@pytest.mark.parametrize("how", ["disabled", "no fetcher"])
def test_read_trees_omits_a_tree_when_cve_checks_are_off(mk, how):
    """decision 0021: with no vulnerability lookup (cve disabled, or no OSV fetcher) the tree
    was not READ for vulnerabilities, so an open vuln_unfixed alert is held back, never
    RECOVERED. The updates still plan and apply."""
    env = mk(_cve_doc(cve={"enabled": False})) if how == "disabled" else mk()
    env.pkg("examplelib", "2.0.0", {"2.0.0": OLD, "2.0.1": OLD})
    env.run(**({"osv_fetcher": None} if how == "no fetcher" else {}))
    assert env.osv.posts == []
    assert [c[2:4] for c in env.changes] == [("examplelib", "2.0.1")]
    assert _summary(env)["read_trees"] == []


def test_read_trees_omits_a_tree_whose_osv_scan_failed_after_its_inventory(mk):
    """T4: the inventory succeeded, the OSV lookup failed: the tree is not in read_trees (the
    positive control: the same tree IS listed once the lookup works)."""
    env = mk()
    env.pkg("examplelib", "2.0.0", {"2.0.0": OLD, "2.0.1": OLD})
    env.osv.fail = "http 500"
    env.run()
    assert [r["status"] for r in _summary(env)["rows"] if r["name"] == ""] == ["did_not_run"]
    assert _summary(env)["read_trees"] == []
    env.osv.fail = None
    env.run()
    assert _summary(env)["read_trees"] == [["web1", TREE]]


@pytest.mark.parametrize("held_by", ["package hold", "pin"])
def test_held_fixable_vulnerability_alerts_end_to_end(mk, held_by):
    """Review Focus 1, final review I1: a FIXABLE vulnerability whose fix is held back, by a
    package hold (a) or another package's pin (b), installs nothing, and the run's own
    summary opens `vuln_unfixed/web1` (high) naming the id: holding stops the install, never
    the warning."""
    from autohotfix.config import load_live
    from autohotfix.notify import alerts as al

    env = mk()
    env.pkg("examplelib", "2.3.0", {"2.3.0": OLD, "2.3.1": OLD})
    env.vuln("examplelib", "2.3.0", _fixed(GHSA, "examplelib", "2.3.1", CVE))
    if held_by == "package hold":
        _pkg_hold(env, "examplelib", tree=TREE)
    else:
        env.lane.verdicts["examplelib"] = Decision(
            "held_upstream", "blocked by examplecore 2.0 requires examplelib<2.3.1", None, ()
        )
    rep = env.run()
    (row,) = _rows(rep, "examplelib")
    assert row.status == "held_upstream" and row.unfixed == () and row.vulns == (GHSA_LABEL,)
    assert env.changes == []
    s = env.store()
    try:
        a = al.derive(s, load_live(env.cfg)[1], NOW).alerts["vuln_unfixed/web1"]
    finally:
        s.close()
    assert a.priority == "high" and f"examplelib: {GHSA_LABEL}" in a.body


@pytest.mark.parametrize("held_by", ["package hold", "pin"])
def test_held_fixable_alert_is_held_back_when_its_row_did_not_run(mk, held_by):
    """Re-review N1, decision 0021: run 1 opens vuln_unfixed/web1 for a held FIXABLE
    vulnerability; in run 2 that package's row is did_not_run (its release lookup failed, or
    its preview did not run) on a tree that WAS read. Nothing re-checked whether the fix is
    still held, so the key is held back: never RECOVERED, and no flap at run 3."""
    from autohotfix.config import load_live
    from autohotfix.notify import alerts as al
    from autohotfix.notify._recovery import held_back, is_held

    env = mk()
    env.pkg("examplelib", "2.3.0", {"2.3.0": OLD, "2.3.1": OLD})
    env.vuln("examplelib", "2.3.0", _fixed(GHSA, "examplelib", "2.3.1", CVE))
    pin = Decision(
        "held_upstream", "blocked by examplecore 2.0 requires examplelib<2.3.1", None, ()
    )
    if held_by == "package hold":
        _pkg_hold(env, "examplelib", tree=TREE)
    else:
        env.lane.verdicts["examplelib"] = pin
    cfg = load_live(env.cfg)[1]

    def derive():
        s = env.store()
        try:
            return al.derive(s, cfg, NOW)
        finally:
            s.close()

    env.run()
    assert "vuln_unfixed/web1" in derive().alerts
    if held_by == "package hold":
        body = env.fetcher.bodies.pop("examplelib")  # the release lookup fails
    else:
        env.lane.verdicts["examplelib"] = Decision("did_not_run", "preview could not run", None, ())
    (row,) = _rows(env.run(), "examplelib")
    assert row.status == "did_not_run" and row.vulns == (GHSA_LABEL,)
    assert _summary(env)["read_trees"] == [["web1", TREE]]  # the tree itself was read
    d = derive()
    assert "vuln_unfixed/web1" not in d.alerts
    assert is_held("vuln_unfixed/web1", held_back(d.alerts, d.covered))
    if held_by == "package hold":
        env.fetcher.bodies["examplelib"] = body
    else:
        env.lane.verdicts["examplelib"] = pin
    env.run()
    assert "vuln_unfixed/web1" in derive().alerts
