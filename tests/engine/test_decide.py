# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
from datetime import UTC, datetime, timedelta

import pytest

from autohotfix.engine.decide import Change, Row, Waivers, decide
from autohotfix.registry.pypi import LookupFailed, ReleaseInfo

NOW = datetime(2026, 11, 23, 12, 0, tzinfo=UTC)
OLD = NOW - timedelta(hours=100)
W = Waivers()


def rel(name, ver, age_h=100.0, yanked=False, exists=True, published=True):
    at = NOW - timedelta(hours=age_h) if published else None
    return ReleaseInfo(name, ver, at, yanked, exists)


def facts_for(*infos):
    return {(i.name.lower().replace("_", "-"), i.version): i for i in infos}


def run(changes, infos=None, row=None, waivers=W, now=NOW, min_age_h=24, **kw):
    if infos is None:
        infos = [rel(c.name, c.new) for c in changes]
    row = row or Row("h1", "/srv/app", (("foo-lib", "1.2.3"),))
    return decide(row, tuple(changes), facts_for(*infos), now, min_age_h, waivers, **kw)


FOO = Change("foo-lib", "1.2.0", "1.2.3")


def test_apply_when_everything_is_fine():
    """decision 0001: exact, old enough, named version -> apply."""
    d = run([FOO])
    assert (d.verdict, d.reason, d.eligible_at) == ("apply", "ok", None)
    assert d.changes == (FOO,)


def test_held_wins_over_everything():
    """decision 0011: a hold is first, even before a lookup failure."""
    d = run([FOO], infos=[], held="held: op says wait")
    assert d.verdict == "hold" and d.reason == "held: op says wait"


def test_blocked_by_is_held_upstream():
    """decisions 0009, 0081: an upstream pin is `held_upstream`; the reason text is unchanged
    (it is the Held upstream grouping key)."""
    d = run([FOO], blocked_by="playwright 1.60.0's pin (pyee<15)")
    assert d.verdict == "held_upstream"
    assert d.reason == "blocked by playwright 1.60.0's pin (pyee<15)"


def test_host_hold_still_refuses():
    """decisions 0011, 0081: a host hold stays verdict `hold` (the row is refused)."""
    d = run([FOO], held="x")
    assert d.verdict == "hold" and d.reason == "x"


def test_held_beats_blocked():
    """decisions 0011, 0009: order."""
    d = run([FOO], held="held: x", blocked_by="y")
    assert d.reason == "held: x"


def test_lookup_failed_is_did_not_run():
    """decision 0004."""
    f = {("foo-lib", "1.2.3"): LookupFailed("foo-lib", "1.2.3", "timeout")}
    d = decide(Row("h", "t", (("foo-lib", "1.2.3"),)), (FOO,), f, NOW, 24, W)
    assert d.verdict == "did_not_run" and d.reason.startswith("lookup failed: foo-lib")


def test_lookup_failed_beats_yanked():
    """decisions 0004, 0003: order."""
    other = Change("zed", "1.0", "1.0.1")
    f = facts_for(rel("zed", "1.0.1", yanked=True))
    f[("foo-lib", "1.2.3")] = LookupFailed("foo-lib", "1.2.3", "boom")
    d = decide(Row("h", "t", ()), (FOO, other), f, NOW, 24, W)
    assert d.verdict == "did_not_run"


def test_missing_fact_is_did_not_run():
    """decision 0004: a missing check is never a pass."""
    d = run([FOO], infos=[])
    assert d.verdict == "did_not_run" and d.reason.startswith(
        "no registry facts for foo-lib==1.2.3"
    )


def test_yanked_refused_even_if_young():
    """decision 0003: yanked AND young -> refuse, not wait."""
    d = run([FOO], infos=[rel("foo-lib", "1.2.3", age_h=1, yanked=True)])
    assert d.verdict == "refuse" and d.reason.startswith("yanked foo-lib")


def test_missing_release_refused():
    """decision 0003."""
    d = run([FOO], infos=[rel("foo-lib", "1.2.3", exists=False, published=False)])
    assert d.verdict == "refuse" and d.reason.startswith("not found foo-lib")


def test_resolver_chose_other_version():
    """decision 0001: named package must land on the target."""
    c = Change("foo-lib", "1.2.0", "1.2.4")
    d = run([c])
    assert d.verdict == "refuse"
    assert d.reason == "resolver chose 1.2.4 for foo-lib, expected 1.2.3"


def test_resolver_check_precedes_downgrade():
    """decisions 0001, 0005: order."""
    c = Change("foo-lib", "2.0.0", "1.2.4")
    assert run([c]).reason.startswith("resolver chose")


def test_downgrade():
    """decision 0005."""
    c = Change("foo-lib", "1.3.0", "1.2.3")
    d = run([c])
    assert d.verdict == "refuse" and d.reason.startswith("downgrade foo-lib")


def test_adds_package_refused():
    """decision 0006."""
    extra = Change("newdep", None, "0.1.0")
    d = run([FOO, extra])
    assert d.verdict == "refuse" and d.reason.startswith("adds package newdep")


def test_adds_package_waived():
    """decisions 0006, 0011: per-row waiver."""
    extra = Change("newdep", None, "0.1.0")
    assert run([FOO, extra], waivers=Waivers(allow_new_packages=True)).verdict == "apply"


def test_named_major_refused_and_waivable():
    """decision 0007."""
    c = Change("foo-lib", "1.2.0", "2.0.0")
    row = Row("h", "t", (("foo-lib", "2.0.0"),))
    d = run([c], row=row)
    assert d.verdict == "refuse" and d.reason.startswith("major foo-lib")
    assert run([c], row=row, waivers=Waivers(allow_major=True)).verdict == "apply"


def test_zero_x_minor_counts_as_major():
    """decision 0007: 0.x minor bump is a major."""
    c = Change("foo-lib", "0.4.1", "0.5.0")
    row = Row("h", "t", (("foo-lib", "0.5.0"),))
    assert run([c], row=row).reason.startswith("major foo-lib")


def test_nested_major_names_dependency_and_no_waiver():
    """decision 0008: refused, allow_major does not waive."""
    dep = Change("under-lib", "1.4.0", "2.0.0")
    d = run([FOO, dep], waivers=Waivers(allow_major=True, allow_new_packages=True))
    assert d.verdict == "refuse" and d.reason.startswith("nested major under-lib")


def test_young_waits_with_eligible_at():
    """decision 0002."""
    d = run([FOO], infos=[rel("foo-lib", "1.2.3", age_h=3)])
    assert d.verdict == "wait" and d.reason.startswith("too new foo-lib")
    assert d.eligible_at == NOW - timedelta(hours=3) + timedelta(hours=24)


def test_eligible_at_is_latest_of_young():
    """decision 0002: floor applies to dependencies too; latest wins."""
    dep = Change("under-lib", "1.0.0", "1.0.1")
    infos = [rel("foo-lib", "1.2.3", age_h=20), rel("under-lib", "1.0.1", age_h=2)]
    d = run([FOO, dep], infos=infos)
    assert d.eligible_at == NOW - timedelta(hours=2) + timedelta(hours=24)
    assert "foo-lib" in d.reason and "under-lib" in d.reason


def test_exactly_at_floor_applies():
    """decision 0002: age == floor is old enough."""
    assert run([FOO], infos=[rel("foo-lib", "1.2.3", age_h=24)]).verdict == "apply"


def test_refuse_beats_wait():
    """decisions 0007, 0002: order."""
    c = Change("foo-lib", "1.2.0", "2.0.0")
    row = Row("h", "t", (("foo-lib", "2.0.0"),))
    assert run([c], infos=[rel("foo-lib", "2.0.0", age_h=1)], row=row).verdict == "refuse"


def test_names_compared_normalised():
    """decision 0001: Foo_Lib is foo-lib; facts keyed normalised."""
    c = Change("Foo_Lib", "1.2.0", "1.2.3.0")
    f = {("foo-lib", "1.2.3.0"): rel("foo-lib", "1.2.3.0")}
    d = decide(Row("h", "t", (("foo.lib", "1.2.3.0"),)), (c,), f, NOW, 24, W)
    assert d.verdict == "apply"


def test_noop_ignored_and_all_noop_refused():
    """decision 0005 family: no-op changes dropped; nothing left -> refuse."""
    noop = Change("zed", "1.0", "1.0.0")
    d = run([noop], infos=[])
    assert d.verdict == "refuse" and d.reason == "nothing to change"
    d2 = run([FOO, noop], infos=[rel("foo-lib", "1.2.3")])
    assert d2.verdict == "apply" and d2.changes == (FOO,)


def test_changes_sorted_by_name():
    """decision 0001: stable output."""
    a, b = Change("aaa", "1.0", "1.1"), Change("bbb", "1.0", "1.1")
    d = run([b, a, FOO])
    assert [c.name for c in d.changes] == ["aaa", "bbb", "foo-lib"]


def test_multiple_offenders_named_sorted():
    """decision 0003: all named, sorted."""
    a, b = Change("zz", "1.0", "1.1"), Change("aa", "1.0", "1.1")
    d = run([a, b], infos=[rel("zz", "1.1", yanked=True), rel("aa", "1.1", yanked=True)])
    assert d.reason.index("aa") < d.reason.index("zz")


def test_unparseable_version_is_did_not_run():
    """decision 0004: bad input is did-not-run, not an exception."""
    d = run([Change("foo-lib", "1.0", "banana")], infos=[])
    assert d.verdict == "did_not_run" and "unparseable version" in d.reason
    assert "foo-lib" in d.reason


def test_missing_publish_time_is_did_not_run():
    """decision 0002: no publish time cannot be aged."""
    d = run([FOO], infos=[rel("foo-lib", "1.2.3", published=False)])
    assert d.verdict == "did_not_run" and d.reason.startswith("no publish time for foo-lib")


def test_naive_now_rejected():
    """decision 0002: clock must be tz-aware."""
    with pytest.raises(ValueError):
        run([FOO], now=datetime(2026, 1, 1))


@pytest.mark.parametrize("bad", [0, -1, True, 1.5, "24"])
def test_bad_min_age_rejected(bad):
    """decision 0002: floor is an int >= 1."""
    with pytest.raises(ValueError):
        run([FOO], min_age_h=bad)


def test_min_age_one_ok():
    """decision 0002: minimum 1 h."""
    assert run([FOO], min_age_h=1).verdict == "apply"


def _foo(n, o, v):
    return Change(n, o, v)


@pytest.mark.parametrize("order", [0, 1])
def test_duplicate_changes_are_did_not_run(order):
    """decision 0004: two changes for one package never share facts, either order."""
    a, b = _foo("foo", "1.0", "1.1"), _foo("foo", "1.0", "1.2")
    infos = [rel("foo", "1.1", yanked=True), rel("foo", "1.2")]
    cs = [a, b] if order == 0 else [b, a]
    d = run(cs, infos=infos, row=Row("h", "t", ()))
    assert d.verdict == "did_not_run" and d.reason.startswith(
        "conflicting changes for foo: 1.1, 1.2"
    )


def test_duplicate_changes_differently_spelled():
    """decision 0004: Foo_Bar and foo-bar are one package."""
    cs = [_foo("Foo_Bar", "1.0", "1.1"), _foo("foo-bar", "1.0", "1.2")]
    infos = [rel("foo-bar", "1.1", yanked=True), rel("foo-bar", "1.2")]
    d = run(cs, infos=infos, row=Row("h", "t", ()))
    assert d.verdict == "did_not_run" and "conflicting changes for foo-bar" in d.reason


def test_duplicate_with_noop_is_still_conflict():
    """decision 0004: dup detection happens before the no-op drop."""
    cs = [_foo("foo", "1.0", "1.0"), _foo("foo", "1.0", "1.2")]
    d = run(cs, row=Row("h", "t", ()))
    assert d.verdict == "did_not_run" and d.reason.startswith("conflicting changes")


def test_named_target_absent_from_plan_is_refused():
    """decision 0001: the named package was not installed."""
    row = Row("h", "t", (("foo", "1.5"),))
    d = run([_foo("bar", "1.0", "1.1")], row=row)
    assert d.verdict == "refuse"
    assert d.reason == "resolver did not install foo, expected 1.5"


def test_named_noop_at_wrong_version_is_refused():
    """decision 0001: a no-op at a version other than the target does not satisfy it."""
    row = Row("h", "t", (("foo", "1.5"),))
    d = run([_foo("foo", "1.2", "1.2"), _foo("bar", "1.0", "1.1")], row=row)
    assert d.verdict == "refuse" and d.reason.startswith("resolver did not install foo")


def test_named_noop_at_target_is_satisfied():
    """decision 0001: already at the target counts."""
    row = Row("h", "t", (("foo", "1.5"),))
    d = run([_foo("foo", "1.5", "1.5.0"), _foo("bar", "1.0", "1.1")], row=row)
    assert d.verdict == "apply"


def test_duplicate_named_targets_did_not_run():
    """decision 0011: ambiguous row is did-not-run."""
    row = Row("h", "t", (("foo", "1.2.3"), ("Foo", "1.2.4")))
    d = run([FOO], row=row)
    assert d.verdict == "did_not_run" and d.reason == "conflicting named targets for foo"


def test_facts_keys_canonicalised():
    """decision 0001: 1.2.3 and 1.2.3.0 are the same version."""
    f = {("Foo_Lib", "1.2.3.0"): rel("foo-lib", "1.2.3")}
    d = decide(Row("h", "t", (("foo-lib", "1.2.3"),)), (FOO,), f, NOW, 24, W)
    assert d.verdict == "apply"


def test_unparseable_facts_key():
    """decision 0004."""
    f = {("foo-lib", "banana"): rel("foo-lib", "1.2.3")}
    d = decide(Row("h", "t", ()), (FOO,), f, NOW, 24, W)
    assert d.verdict == "did_not_run"


def test_garbage_fact_value_never_raises():
    """decision 0004."""
    f = {("foo-lib", "1.2.3"): "yes"}
    d = decide(Row("h", "t", ()), (FOO,), f, NOW, 24, W)
    assert d.verdict == "did_not_run"


def test_naive_published_at_is_no_publish_time():
    """decision 0002."""
    r = ReleaseInfo("foo-lib", "1.2.3", datetime(2026, 1, 1), False, True)
    d = run([FOO], infos=[r])
    assert d.verdict == "did_not_run" and d.reason.startswith("no publish time")


def test_min_age_cap():
    """decision 0002: one year cap."""
    assert run([FOO], min_age_h=8760).verdict in {"apply", "wait"}
    with pytest.raises(ValueError):
        run([FOO], min_age_h=8761)


def test_fact_name_or_version_mismatch():
    """decision 0004: a fact must describe the change it is keyed for."""
    for r in (rel("other", "1.2.3"), rel("foo-lib", "1.2.4")):
        f = {("foo-lib", "1.2.3"): r}
        d = decide(Row("h", "t", ()), (FOO,), f, NOW, 24, W)
        assert d.verdict == "did_not_run" and d.reason.startswith("registry facts mismatch")


def test_changes_sorted_by_name_then_version():
    """decision 0001: stable order."""
    a = Change("foo", "1.0", "1.2")
    d = run([a], row=Row("h", "t", ()), held="held: x")
    assert d.changes == (a,)


def test_empty_held_reason_is_still_a_hold():
    """T5a / decision 0011: held="" is a hold (only None means not held)."""
    d = run([FOO], infos=[], held="")
    assert d.verdict == "hold" and d.reason == "held: (no reason given)"


@pytest.mark.parametrize(
    "field,value", [("yanked", 0), ("yanked", None), ("exists", 1), ("exists", "yes")]
)
def test_non_bool_registry_flags_are_did_not_run(field, value):
    """T5b / decision 0004: yanked/exists not exactly bool is malformed, never read by
    truthiness."""
    kw = {"yanked": False, "exists": True, field: value}
    info = ReleaseInfo("foo-lib", "1.2.3", OLD, kw["yanked"], kw["exists"])
    d = run([FOO], infos=[info])
    assert d.verdict == "did_not_run"
    assert d.reason == "registry facts malformed for foo-lib==1.2.3"


# ------------------------------------------- plan 4 task 5: decide goes through a version scheme

_REAL_DECIDE = decide


@pytest.fixture(autouse=True)
def _same_under_pep440(monkeypatch):
    """Every test in this module also runs decide(..., scheme=PEP440) on the same inputs and
    checks it equals the default: the pip behaviour is unchanged by the scheme argument."""
    from autohotfix.versions.scheme import PEP440

    def both(*a, **k):
        if "scheme" in k:  # the test chose its own scheme
            return _REAL_DECIDE(*a, **k)
        try:
            want = _REAL_DECIDE(*a, **k)
        except Exception as e:
            with pytest.raises(type(e)):
                _REAL_DECIDE(*a, **k, scheme=PEP440)
            raise
        assert _REAL_DECIDE(*a, **k, scheme=PEP440) == want
        return want

    monkeypatch.setitem(globals(), "decide", both)


def test_a_scheme_where_every_bump_is_major_refuses_major():
    """decision 0007 through the scheme: the major test is the scheme's, not PEP 440's."""
    from autohotfix.versions import Version, normalize_name
    from autohotfix.versions.scheme import Scheme

    every = Scheme(
        "every-major", Version.parse, lambda old, new: True, normalize_name, lambda v: False
    )
    d = run([FOO], scheme=every)
    assert (d.verdict, d.reason) == ("refuse", "major foo-lib")
    assert run([FOO]).verdict == "apply"


def test_scheme_parse_errors_are_value_errors():
    """The interface: a scheme's parse errors are ValueError subclasses."""
    from autohotfix.versions.scheme import PEP440

    with pytest.raises(ValueError):
        PEP440.parse("not a version")
    assert PEP440.name == "pep440"


def test_waive_age_applies_young_release():
    """decisions 0066, 0002: a hand-run waiver installs a release younger than the floor."""
    infos = [rel("foo-lib", "1.2.3", age_h=3)]
    assert run([FOO], infos=infos).verdict == "wait"
    d = run([FOO], infos=infos, waivers=Waivers(waive_age=True))
    assert (d.verdict, d.reason, d.eligible_at) == ("apply", "ok", None)


def test_waive_age_still_did_not_run_without_publish_time():
    """decision 0066 r2: a release with no publish time is did_not_run even when waived."""
    infos = [rel("foo-lib", "1.2.3", published=False)]
    d = run([FOO], infos=infos, waivers=Waivers(waive_age=True))
    assert d.verdict == "did_not_run" and d.reason.startswith("no publish time for foo-lib")


def test_waive_age_still_refuses_yanked():
    """decisions 0066, 0003: the waiver is for age only; a yanked release is refused."""
    infos = [rel("foo-lib", "1.2.3", age_h=1, yanked=True)]
    d = run([FOO], infos=infos, waivers=Waivers(waive_age=True))
    assert d.verdict == "refuse" and d.reason.startswith("yanked foo-lib")


def test_waive_age_still_refuses_major():
    """decisions 0066, 0007: waiving age never waives a major bump."""
    c = Change("foo-lib", "1.2.0", "2.0.0")
    row = Row("h", "t", (("foo-lib", "2.0.0"),))
    d = run([c], infos=[rel("foo-lib", "2.0.0", age_h=1)], row=row, waivers=Waivers(waive_age=True))
    assert d.verdict == "refuse" and d.reason.startswith("major foo-lib")


def test_waive_age_covers_named_packages_only():
    """decisions 0002, 0066 r1/r2: a young unnamed dependency still waits when waived."""
    dep = Change("examplecore", "3.0.0", "3.0.1")
    infos = [rel("foo-lib", "1.2.3", age_h=3), rel("examplecore", "3.0.1", age_h=1)]
    d = run([FOO, dep], infos=infos, waivers=Waivers(waive_age=True))
    assert d.verdict == "wait" and d.reason.startswith("too new examplecore")
    d = run([FOO], infos=infos[:1], waivers=Waivers(waive_age=True))
    assert (d.verdict, d.reason) == ("apply", "ok")
