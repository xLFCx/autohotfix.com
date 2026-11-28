# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Fix math: decision 0064 rule 4 (which `fixed` applies) and decision 0065 rule 3 (smallest
same-major release at least the floor old). Wrong answers install the wrong version."""

from datetime import UTC, datetime, timedelta

from autohotfix.cve import Vuln
from autohotfix.cve.affected import fix_for, fixes, need, smallest_fix, still_affected
from autohotfix.registry.pypi import ReleaseInfo
from autohotfix.versions.scheme import NPM, PEP440

NOW = datetime(2099, 1, 10, tzinfo=UTC)


def ev(*pairs):
    return [{k: v} for k, v in pairs]


def aff(events, name="examplelib", eco="PyPI", rtype="ECOSYSTEM"):
    return {
        "package": {"ecosystem": eco, "name": name},
        "ranges": [{"type": rtype, "events": events}],
    }


def vuln(*affected, i="GHSA-aaaa-bbbb-cccc"):
    return Vuln(i, "CVE-2099-0001", {"id": i, "affected": list(affected)})


def ff(v, installed, scheme=PEP440, eco="PyPI", name="examplelib"):
    return fix_for(v, eco, name, installed, scheme)


def test_single_interval_fix():
    v = vuln(aff(ev(("introduced", "0"), ("fixed", "1.2.0"))))
    assert ff(v, "1.1.0") == "1.2.0"
    assert ff(v, "1.2.0") is None
    assert ff(v, "1.3.0") is None


def test_second_interval_fix():
    v = vuln(
        aff(
            ev(("introduced", "0"), ("fixed", "1.2.0"), ("introduced", "2.0.0"), ("fixed", "2.3.1"))
        )
    )
    assert ff(v, "2.1.0") == "2.3.1"
    assert ff(v, "1.5.0") is None  # between intervals: not affected
    assert ff(v, "0.5") == "1.2.0"


def test_events_are_sorted_by_version():
    v = vuln(
        aff(
            ev(("fixed", "2.3.1"), ("introduced", "2.0.0"), ("fixed", "1.2.0"), ("introduced", "0"))
        )
    )
    assert ff(v, "2.1.0") == "2.3.1"
    assert ff(v, "1.0") == "1.2.0"


def test_last_affected_no_fix():
    v = vuln(aff(ev(("introduced", "0"), ("last_affected", "1.4.0"))))
    assert ff(v, "1.4.0") is None
    assert ff(v, "1.0.0") is None


def test_open_interval_no_fix():
    assert ff(vuln(aff(ev(("introduced", "1.0.0")))), "1.5.0") is None


def test_unparseable_event_no_fix_not_crash():
    assert ff(vuln(aff(ev(("introduced", "0"), ("fixed", "not a version")))), "1.0") is None
    assert ff(vuln(aff(ev(("introduced", "x?"), ("fixed", "2.0")))), "1.0") is None


def test_malformed_shapes_give_no_fix():
    bad = [
        {"id": "x"},
        {"id": "x", "affected": "nope"},
        {"id": "x", "affected": [None, 3, "s"]},
        {
            "id": "x",
            "affected": [{"package": {"ecosystem": "PyPI", "name": "examplelib"}, "ranges": "r"}],
        },
        {"id": "x", "affected": [{"package": "examplelib", "ranges": []}]},
        {"id": "x", "affected": [aff(["junk", 1])]},
        {"id": "x", "affected": [aff([{"introduced": "0", "fixed": "2.0"}])]},
        {"id": "x", "affected": [aff([{"introduced": 0}, {"fixed": 2}])]},
        {"id": "x", "affected": [aff([{"introduced": "0"}, {"limit": "2.0"}, {"fixed": "2.0"}])]},
    ]
    for d in bad:
        assert ff(Vuln("x", None, d), "1.0") is None, d
    assert (
        ff(
            Vuln(
                "x", None, {"id": "x", "affected": [aff(ev(("introduced", "0"), ("fixed", "2.0")))]}
            ),
            "1.0",
        )
        == "2.0"
    )
    assert ff(vuln(aff(ev(("introduced", "0"), ("fixed", "2.0")))), "garbage") is None


def test_fixed_not_after_introduced_is_dropped():
    assert ff(vuln(aff(ev(("introduced", "2.0"), ("fixed", "1.0")))), "2.5") is None


def test_other_package_or_ecosystem_ignored():
    v = vuln(aff(ev(("introduced", "0"), ("fixed", "9.0")), name="examplecore"))
    assert ff(v, "1.0") is None
    v = vuln(aff(ev(("introduced", "0"), ("fixed", "9.0")), eco="npm"))
    assert ff(v, "1.0") is None


def test_name_normalised():
    v = vuln(aff(ev(("introduced", "0"), ("fixed", "1.2.0")), name="EXAMPLE.lib"))
    assert ff(v, "1.0", name="example-lib") == "1.2.0"
    assert ff(v, "1.0", name="EXAMPLE.lib") == "1.2.0"


def test_fixes_from_two_affected_entries_take_the_one_containing_installed():
    v = vuln(
        aff(ev(("introduced", "0"), ("fixed", "1.2.0"))),
        aff(ev(("introduced", "2.0.0"), ("fixed", "2.3.1"))),
    )
    assert ff(v, "1.0") == "1.2.0"
    assert ff(v, "2.1") == "2.3.1"
    assert ff(v, "1.5") is None


def test_containing_interval_without_fix_wins_over_a_fix_elsewhere():
    v = vuln(
        aff(ev(("introduced", "0"), ("fixed", "1.2.0"))),
        aff(ev(("introduced", "0"), ("last_affected", "1.9.0"))),
    )
    assert ff(v, "1.0") is None


def test_git_range_ignored():
    v = vuln(aff(ev(("introduced", "0"), ("fixed", "1.2.0")), rtype="GIT"))
    assert ff(v, "1.0") is None


def test_semver_scheme_for_npm():
    v = vuln(aff(ev(("introduced", "0"), ("fixed", "1.2.0")), eco="npm", rtype="SEMVER"))
    assert ff(v, "1.0.0", NPM, "npm") == "1.2.0"
    assert ff(v, "1.2.0-beta.1", NPM, "npm") == "1.2.0"  # a prerelease of the fix is below it
    assert ff(v, "1.2.0", NPM, "npm") is None
    assert ff(v, "1.0.0", NPM, "PyPI") is None


def test_need_highest_fix_and_unfixed_listed():
    a = vuln(aff(ev(("introduced", "0"), ("fixed", "1.2.0"))), i="GHSA-aaaa-bbbb-cccc")
    b = vuln(aff(ev(("introduced", "0"), ("fixed", "1.10.0"))), i="PYSEC-2099-1")
    c = vuln(aff(ev(("introduced", "0"), ("last_affected", "1.5"))), i="PYSEC-2099-2")
    assert need((a, b, c), "PyPI", "examplelib", "1.0", PEP440) == ("1.10.0", (c,))
    assert need((c,), "PyPI", "examplelib", "1.0", PEP440) == (None, (c,))
    assert need((), "PyPI", "examplelib", "1.0", PEP440) == (None, ())


A = vuln(
    aff(ev(("introduced", "0"), ("fixed", "1.2.0"), ("introduced", "1.3.0"), ("fixed", "1.3.2")))
)
B = vuln(aff(ev(("introduced", "0"), ("fixed", "1.3.1"))), i="PYSEC-2099-1")


def test_fixes():
    def f(vs, t):
        return fixes(vs, "PyPI", "examplelib", t, PEP440)

    assert f((A,), "1.2.0") and not f((A,), "1.3.0") and f((A,), "1.3.2")
    assert not f((), "1.3.2")
    assert not f((A,), "bad")
    # two vulns: B's fix 1.3.1 sits inside A's reintroduced range
    assert not f((A, B), "1.3.1") and f((A, B), "1.3.2")


def test_unreadable_range_still_affected():
    bad = vuln(aff(ev(("introduced", "bogus!"))))
    assert still_affected((bad,), "PyPI", "examplelib", "1.0", PEP440) == (bad,)
    assert still_affected((bad,), "PyPI", "examplecore", "1.0", PEP440) == ()
    assert still_affected((A,), "PyPI", "examplelib", "junk", PEP440) == (A,)


def test_unreadable_range_plus_readable_fix_is_no_fix():
    v = vuln(aff(ev(("introduced", "bogus!"))), aff(ev(("introduced", "0"), ("fixed", "1.5"))))
    assert ff(v, "1.3") is None
    # another package's or a GIT unreadable range does not veto
    v = vuln(
        aff(ev(("introduced", "bogus!")), name="examplecore"),
        aff(ev(("introduced", "bogus!")), rtype="GIT"),
        aff(ev(("introduced", "0"), ("fixed", "1.5"))),
    )
    assert ff(v, "1.3") == "1.5"
    # a matching entry whose ranges are not a list vetoes
    odd = {"package": {"ecosystem": "PyPI", "name": "examplelib"}, "ranges": "r"}
    assert ff(vuln(odd, aff(ev(("introduced", "0"), ("fixed", "1.5")))), "1.3") is None


NV = ((), "PyPI", "examplelib")  # no vulns: nothing filters candidates


def rel(version, age_h, yanked=False, published=True):
    at = NOW - timedelta(hours=age_h) if published else None
    return ReleaseInfo("examplelib", version, at, yanked, True)


def test_smallest_fix_ripe_young_major():
    rels = [
        rel("1.1.0", 500),
        rel("1.2.0", 100),
        rel("1.2.1", 2),
        rel("1.3.0", 100),
        rel("2.0.0", 900),
    ]
    assert smallest_fix("1.1.0", rels, PEP440, NOW, 48, "1.2.0", *NV) == ("1.2.0", None, None)
    # nothing ripe: the smallest young one and when it ripens
    rels2 = [rel("1.1.0", 500), rel("1.2.0", 10), rel("1.3.0", 5), rel("2.0.0", 900)]
    young = ("1.2.0", NOW - timedelta(hours=10) + timedelta(hours=48))
    assert smallest_fix("1.1.0", rels2, PEP440, NOW, 48, "1.2.0", *NV) == (None, young, None)
    # need beyond every same-major release: only a major reaches it
    assert smallest_fix("1.1.0", rels, PEP440, NOW, 48, "1.9.0", *NV) == (None, None, "2.0.0")
    assert smallest_fix("1.1.0", rels, PEP440, NOW, 48, "3.0.0", *NV) == (None, None, None)


def test_smallest_fix_skips_yanked_and_prerelease():
    rels = [
        rel("1.2.0", 100, yanked=True),
        rel("1.2.1rc1", 100),
        rel("1.2.2", 100, published=False),
        rel("1.3.0", 100),
    ]
    assert smallest_fix("1.1.0", rels, PEP440, NOW, 48, "1.2.0", *NV) == ("1.3.0", None, None)
    only_bad = rels[:3]
    assert smallest_fix("1.1.0", only_bad, PEP440, NOW, 48, "1.2.0", *NV) == (None, None, None)
    assert smallest_fix("junk", rels, PEP440, NOW, 48, "1.2.0", *NV) == (None, None, None)
    assert smallest_fix("1.1.0", rels, PEP440, NOW, 48, "junk", *NV) == (None, None, None)


def test_smallest_fix_semver_prerelease():
    rels = [
        ReleaseInfo("examplelib", "1.2.0-beta.1", NOW - timedelta(hours=999), False, True),
        ReleaseInfo("examplelib", "1.2.0", NOW - timedelta(hours=999), False, True),
    ]
    assert smallest_fix("1.0.0", rels, NPM, NOW, 48, "1.2.0-beta.0", (), "npm", "examplelib") == (
        "1.2.0",
        None,
        None,
    )


def test_need_never_mutates_doc():
    v = vuln(aff(ev(("introduced", "0"), ("fixed", "1.2.0"))))
    import copy

    before = copy.deepcopy(v.doc)
    ff(v, "1.0")
    assert v.doc == before


def test_smallest_fix_skips_reintroduced_range():
    rels = [rel("1.1.0", 900), rel("1.2.0", 900, yanked=True), rel("1.3.0", 900), rel("1.3.2", 900)]
    args = (PEP440, NOW, 48, "1.2.0", (A,), "PyPI", "examplelib")
    assert smallest_fix("1.1.0", rels, *args) == ("1.3.2", None, None)
    young = rels[:3] + [rel("1.3.2", 5)]
    assert smallest_fix("1.1.0", young, *args) == (
        None,
        ("1.3.2", NOW - timedelta(hours=5) + timedelta(hours=48)),
        None,
    )
    assert smallest_fix("1.1.0", rels[:3], *args) == (None, None, None)


def test_smallest_fix_two_vulns():
    rels = [rel("1.1.0", 900), rel("1.3.1", 900), rel("1.3.2", 900)]
    args = (PEP440, NOW, 48, "1.3.1", (A, B), "PyPI", "examplelib")
    assert smallest_fix("1.1.0", rels, *args) == ("1.3.2", None, None)


def test_smallest_fix_major_also_filtered():
    c = vuln(
        aff(
            ev(("introduced", "0"), ("fixed", "2.0.0"), ("introduced", "2.0.0"), ("fixed", "2.1.0"))
        )
    )
    rels = [rel("1.1.0", 900), rel("2.0.0", 900), rel("2.1.0", 900)]
    args = (PEP440, NOW, 48, "2.0.0", (c,), "PyPI", "examplelib")
    assert smallest_fix("1.1.0", rels, *args) == (None, None, "2.1.0")
