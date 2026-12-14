# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`views.held.groups`: the Held upstream section's groups (decision 0081 r3, r4)."""

from __future__ import annotations

from datetime import UTC, datetime

from autohotfix.state.bad_releases import BadRelease
from autohotfix.state.bad_releases import why as bad_why
from autohotfix.state.pkg_holds import PkgHold, why
from autohotfix.views import held

APP = "/srv/exampleapp"
T0 = datetime(2026, 11, 20, 8, 0, tzinfo=UTC)
T1 = datetime(2026, 11, 22, 8, 0, tzinfo=UTC)
UNTIL = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)


def _r(host, name, w, unfixed=(), status="held_upstream", tree=APP, installed="1.0", target="2.0"):
    return {"host": host, "tree": tree, "name": name, "installed": installed, "target": target,
            "status": status, "why": w, "when": None, "vulns": list(unfixed),
            "unfixed": list(unfixed)}  # fmt: skip


def _hold(host="web1", tree=APP, package="foo-bar", reason="upstream bug"):
    return PkgHold(host, tree, package, UNTIL, "op", reason, 7)


def _holds(*hs):
    return {(h.host, h.tree, h.package): h for h in hs}


BLOCK = "blocked by examplecore 2.0 requires examplelib<3"


def test_blocked_rows_group_by_the_blocker_segment():
    rows = [
        _r("web1", "examplelib", BLOCK),
        _r("web2", "examplelib", f"{BLOCK}; known vulnerability CVE-2099-1 has a fix"),
        _r("web1", "otherlib", "blocked by npm ERESOLVE peer x@1"),
        _r("web1", "waiting", "release is 3 h old", status="wait"),  # not held upstream
    ]
    got = held.groups(rows, {}, {})
    assert [(g.kind, g.blocker, len(g.rows)) for g in got] == [
        ("blocked", BLOCK, 2),
        ("blocked", "blocked by npm ERESOLVE peer x@1", 1),
    ]
    assert got[0].clears == "by itself when the pin moves"
    assert got[0].package == "examplelib" and got[0].holds == []


def test_vulnerable_first_then_held_then_blocked_then_most_rows_then_text():
    rows = [
        _r("web1", "a", "blocked by zzz"),
        _r("web1", "b", "blocked by aaa"),
        _r("web2", "c", "blocked by zzz"),
        _r("web1", "foo_bar", why(_hold())),
        _r("web1", "vuln", "known vulnerability CVE-2099-2; no fixed release", ["CVE-2099-2"]),
        _r("web2", "vuln", "known vulnerability CVE-2099-2; no fixed release", ["CVE-2099-2"]),
    ]
    got = held.groups(rows, _holds(_hold()), {})
    assert [(g.kind, g.blocker) for g in got] == [
        ("vulnerable", "no fixed release of vuln yet"),
        ("held", why(_hold())),
        ("blocked", "blocked by zzz"),
        ("blocked", "blocked by aaa"),
    ]
    assert got[0].clears == "by itself when a fixed release appears"
    assert [r["host"] for r in got[0].rows] == ["web1", "web2"]


def test_a_package_hold_is_its_own_group_even_with_no_row():
    """r4: each package hold is listed with its Release, also before any run has a row for it."""
    h = _hold(package="idle")
    (g,) = held.groups([], _holds(h), {})
    assert (g.kind, g.package, g.rows, g.holds) == ("held", "idle", [], [h])
    assert g.blocker == why(h)
    assert g.clears == "at 2026-12-10 12:00 UTC, or Release"
    assert g.since is None


def test_held_rows_join_their_hold_by_key_not_by_why_text():
    """A row matches the hold by (host, tree, normalized package); a vulnerability suffix or an
    apt label in its why does not split the group. Another host's row is not that hold's."""
    h, a = _hold(), _hold(tree="apt", package="libfoo", reason="apt bug")
    rows = [
        _r(
            "web1",
            "Foo_Bar",
            f"{why(h)}; known vulnerability CVE-2099-3; no fixed release",
            ["CVE-2099-3"],
        ),
        _r("web1", "libfoo", f"security update; {why(a)}", tree="apt"),
        _r("web2", "foo-bar", "blocked by elsewhere"),
    ]
    got = held.groups(rows, _holds(h, a), {})
    by = {g.blocker: g for g in got}
    assert [r["name"] for r in by[why(h)].rows] == ["Foo_Bar"]
    assert by[why(h)].kind == "held" and by[why(h)].holds == [h]
    assert [r["name"] for r in by[why(a)].rows] == ["libfoo"]
    assert [r["host"] for r in by["blocked by elsewhere"].rows] == ["web2"]


def test_npm_tree_compares_lowercase_only():
    """kinds names the tree's kind: in an npm tree `foo.bar` is not the hold on `foo-bar`."""
    h = _hold(package="foo-bar")
    rows = [_r("web1", "foo.bar", "blocked by x")]
    got = held.groups(rows, _holds(h), {}, kinds={("web1", APP): "npm"})
    assert {g.blocker: len(g.rows) for g in got} == {why(h): 0, "blocked by x": 1}
    got = held.groups(rows, _holds(h), {}, kinds={("web1", APP): "pip"})
    assert {g.blocker: len(g.rows) for g in got} == {why(h): 1}


def test_a_row_pulling_in_a_held_package_joins_that_hold():
    h = _hold()
    rows = [_r("web1", "dependent", f"would pull in held package foo-bar ({why(h)})")]
    (g,) = held.groups(rows, _holds(h), {})
    assert g.holds == [h] and [r["name"] for r in g.rows] == ["dependent"]


def test_since_is_the_earliest_first_seen():
    rows = [_r("web1", "examplelib", BLOCK), _r("web2", "examplelib", BLOCK)]
    seen = {("web1", APP, "examplelib"): T1, ("web2", APP, "examplelib"): T0}
    (g,) = held.groups(rows, {}, seen)
    assert g.since == "2026-11-20T08:00:00+00:00"


def test_a_row_that_fits_no_group_is_never_dropped():
    """A held_upstream row of a why no rule names (an ended package hold, say) groups by its
    why up to the first "; "."""
    rows = [
        _r("web1", "x", "package hold by op until 2026-11-01 00:00 UTC: old; more"),
        _r("web1", "y", "would pull in held package gone (package hold by op until ...)"),
        _r("web1", "z", "something upstream nobody named; detail"),
    ]
    got = held.groups(rows, {}, {})
    assert sorted(g.blocker for g in got) == [
        "package hold by op until 2026-11-01 00:00 UTC: old",
        "something upstream nobody named",
        "would pull in held package gone (package hold by op until ...)",
    ]
    assert sum(len(g.rows) for g in got) == 3
    assert all(g.kind in ("vulnerable", "held", "blocked") and g.clears for g in got)


def test_vulnerable_group_is_per_package():
    w = "known vulnerability CVE-2099-4; no fixed release"
    rows = [_r("web1", "a", w, ["CVE-2099-4"]), _r("web1", "b", w, ["CVE-2099-4"])]
    got = held.groups(rows, {}, {})
    assert [g.blocker for g in got] == ["no fixed release of a yet", "no fixed release of b yet"]
    assert all(g.kind == "vulnerable" for g in got)


# ---- final review I1/M2: one "is this row vulnerable" test; a vulnerable group sorts first ----


def test_vulnerable_is_any_known_vulnerability_fixable_or_not():
    """I1: a row is vulnerable when it carries any vulnerability id, with a fixed release
    (`vulns`) or without (`unfixed`); an older row with neither key is not."""
    fixable = _r("web1", "a", "w") | {"vulns": ["CVE-2099-7"], "unfixed": []}
    assert held.vulnerable(fixable)
    assert held.vulnerable(_r("web1", "a", "w", ["CVE-2099-8"]))
    assert held.vulnerable({"unfixed": ["CVE-2099-8"]})  # an unfixed id alone counts
    assert not held.vulnerable(_r("web1", "a", "w"))
    assert not held.vulnerable({"host": "web1"})
    assert held.held_vulnerable(fixable)
    assert not held.held_vulnerable(fixable | {"status": "wait"})


def test_a_group_with_a_vulnerable_row_sorts_first_and_lists_its_ids():
    """M2: "vulnerable first" means any group holding a vulnerable row, whatever its kind:
    (a) a package-held package that then gets a fixable CVE, (b) a pin-blocked vulnerable
    package. Each group carries the ids of its rows."""
    h, plain = _hold(), _hold(package="aaa")
    rows = [
        _r("web1", "aaa", why(plain)),
        _r("web2", "aaa", why(plain), tree=APP),
        _r("web1", "x", "blocked by zzz"),
        _r("web2", "x", "blocked by zzz"),
        _r("web1", "y", "blocked by examplecore 2.0 requires y<3; 2.0 fixes CVE-2099-5")
        | {"vulns": ["CVE-2099-5"]},
        _r("web1", "foo_bar", f"{why(h)}; 2.0 would fix CVE-2099-4") | {"vulns": ["CVE-2099-4"]},
    ]
    holds = _holds(h, plain, _hold(host="web2", package="aaa"))
    got = held.groups(rows, holds, {})
    assert [(g.kind, g.package, g.vulns) for g in got] == [
        ("held", "foo-bar", ["CVE-2099-4"]),
        ("blocked", "y", ["CVE-2099-5"]),
        ("held", "aaa", []),
        ("held", "aaa", []),
        ("blocked", "x", []),
    ]
    assert [held.vulnerable_group(g) for g in got] == [True, True, False, False, False]


# ---- decision 0082: bad releases


def _bad(package="opentelemetry-api", version="1.46.0", host="web1", kind="pip"):
    b = BadRelease(kind, package, version, host, APP, "2026-11-24T11:00:00+00:00",
                   "rolled_back", "run-1", 9)  # fmt: skip
    return {(kind, package, version): b}


def test_a_bad_release_groups_its_rows_after_package_holds_before_blocked():
    """decision 0082: one group per bad release, rows joined by the why that names it (also
    a pull-in, also another host), sorted after package holds and before plain pins; Clears
    says how it lifts."""
    bad = _bad()
    w = bad_why(next(iter(bad.values())))
    rows = [_r("web2", "opentelemetry-api", w), _r("web3", "opentelemetry_api", w),
            _r("web2", "web-framework", f"would pull in held package opentelemetry-api ({w})"),
            _r("web2", "examplelib", BLOCK)]  # fmt: skip
    got = held.groups(rows, _holds(_hold()), {}, {}, bad)
    assert [g.kind for g in got] == ["held", "bad", "blocked"]
    g = got[1]
    assert len(g.rows) == 3 and g.clears == held.CLEARS_BAD and len(g.bads) == 1
    assert g.blocker == w and g.package == "opentelemetry-api"


def test_a_bad_release_with_no_row_is_kept_only_where_asked():
    bad = _bad()
    assert [g.kind for g in held.groups([], {}, {}, {}, bad)] == ["bad"]
    assert held.groups([], {}, {}, {}, bad, keep=lambda b: b.host == "web2") == []


def test_another_version_does_not_join_a_bad_release():
    rows = [
        _r("web2", "opentelemetry-api", "bad release: opentelemetry-api 1.47.0 was rolled back")
    ]
    got = held.groups(rows, {}, {}, {}, _bad())
    assert next(g for g in got if g.kind == "bad").rows == []
    assert sum(len(g.rows) for g in got) == 1  # never dropped
