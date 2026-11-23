# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
import dataclasses
import random

import pytest

from autohotfix.versions import InvalidVersion, Version, is_major_bump, normalize_name

V = Version.parse


def test_equal_ignores_trailing_zeros_and_hashes_alike():
    assert V("1.0") == V("1.0.0") == V("1.0.0.0")
    assert hash(V("1.0")) == hash(V("1.0.0"))
    d = {V("1.0"): "x"}
    assert d[V("1.0.0")] == "x"
    assert V("1.0") != V("1.0.1")


@pytest.mark.parametrize(
    "lo,hi",
    [
        ("1.0a1", "1.0b1"),
        ("1.0b1", "1.0rc1"),
        ("1.0rc1", "1.0"),
        ("1.0", "1.0.post1"),
        ("1.0.dev1", "1.0a1"),
        ("1.0a1.dev1", "1.0a1"),
        ("1.0.post1.dev1", "1.0.post1"),
        ("1.0", "1.0.post1.dev1"),
        ("2.0", "1!0.1"),
        ("1.0", "1.0+local"),
        ("1.0+abc", "1.0+5"),
        ("1.0+5", "1.0+6"),
        ("1.0+5", "1.0+5.1"),
        ("1.0+local", "1.0.post1"),
        ("1.9", "1.10"),
        ("1.0a2", "1.0a10"),
    ],
)
def test_order_pairs(lo, hi):
    assert V(lo) < V(hi)
    assert V(hi) > V(lo)
    assert V(lo) <= V(hi)
    assert V(hi) >= V(lo)
    assert V(lo) != V(hi)


def test_local_ordering_examples():
    assert V("1.0+local") > V("1.0")
    assert V("1.0+5") > V("1.0+abc")


def test_sorting_shuffled_list():
    expected = [
        "1.0.dev1",
        "1.0a1.dev1",
        "1.0a1",
        "1.0b1",
        "1.0rc1.dev1",
        "1.0rc1",
        "1.0",
        "1.0+abc",
        "1.0+5",
        "1.0.post1.dev1",
        "1.0.post1",
        "1.1",
        "2.0",
        "1!0.1",
        "1!1.0",
    ]
    items = [V(s) for s in expected]
    for seed in range(5):
        shuffled = items[:]
        random.Random(seed).shuffle(shuffled)
        assert sorted(shuffled) == items


@pytest.mark.parametrize(
    "raw,norm",
    [
        ("1.0", "1.0"),
        ("1.0.0.0", "1.0.0.0"),
        ("v1.0", "1.0"),
        ("V1.0", "1.0"),
        ("  1.0  ", "1.0"),
        ("1.0-1", "1.0.post1"),
        ("1.0alpha1", "1.0a1"),
        ("1.0Alpha1", "1.0a1"),
        ("1.0-alpha.1", "1.0a1"),
        ("1.0_beta_2", "1.0b2"),
        ("1.0c1", "1.0rc1"),
        ("1.0pre1", "1.0rc1"),
        ("1.0preview1", "1.0rc1"),
        ("1.0RC1", "1.0rc1"),
        ("1.0a", "1.0a0"),
        ("1.0.post", "1.0.post0"),
        ("1.0.dev", "1.0.dev0"),
        ("1.0rev2", "1.0.post2"),
        ("1.0-r2", "1.0.post2"),
        ("1.0.post1", "1.0.post1"),
        ("1.0-post1", "1.0.post1"),
        ("1.0.dev3", "1.0.dev3"),
        ("1.0a1.post2.dev3", "1.0a1.post2.dev3"),
        ("1!2.0", "1!2.0"),
        ("1.0+abc.5", "1.0+abc.5"),
        ("1.0+ABC-5_x", "1.0+abc.5.x"),
        ("1.0+local", "1.0+local"),
    ],
)
def test_normalisation(raw, norm):
    assert str(V(raw)) == norm
    assert V(norm) == V(raw)


def test_fields():
    v = V("2!1.2.3rc4.post5.dev6+x.7")
    assert v.epoch == 2
    assert v.release == (1, 2, 3)
    assert v.pre == ("rc", 4)
    assert v.post == 5
    assert v.dev == 6
    assert v.local == "x.7"
    v = V("1.0")
    assert (v.epoch, v.pre, v.post, v.dev, v.local) == (0, None, None, None, None)


def test_frozen():
    with pytest.raises(dataclasses.FrozenInstanceError):
        V("1.0").epoch = 1  # type: ignore[misc]


def test_huge_segment():
    v = V("1.99999999999999999999")
    assert v.release == (1, 99999999999999999999)
    assert v > V("1.9999999999999999999")


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "   ",
        "1..0",
        "latest",
        "1.0.",
        ".1",
        "1.0+",
        "1.0+a..b",
        "1.0+a!",
        "1.0a1b2",
        "1.0.foo",
        "!1.0",
        "1!",
        "1.0 1",
        "1.0-",
        "1.0.post1.post2",
        "1.0.dev1.dev2",
        "1.*",
        "1.0١",
        "vv1.0",
    ],
)
def test_invalid(bad):
    with pytest.raises(InvalidVersion):
        V(bad)


def test_invalid_non_str():
    with pytest.raises(InvalidVersion):
        V(None)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "old,new,expected",
    [
        ("1.9", "2.0", True),
        ("1.2", "1.3", False),
        ("0.4", "0.5", True),
        ("0.4.1", "0.4.2", False),
        ("0.0.3", "0.0.4", False),
        ("0", "0.1", True),
        ("0.0", "0.1", True),
        ("1!1.0", "1.0", True),
        ("1.0", "1!1.0", True),
        ("1.0", "1.0", False),
        ("2.0", "1.9", False),
        ("0.5", "0.4", False),
        ("0.9", "1.0", True),
        ("1.0", "1.0.1", False),
        ("1", "2", True),
    ],
)
def test_is_major_bump(old, new, expected):
    assert is_major_bump(V(old), V(new)) is expected


def test_normalize_name():
    assert normalize_name("Example_Pkg.Name") == "example-pkg-name"
    assert normalize_name("a--b__c..d-_.e") == "a-b-c-d-e"
    assert normalize_name("X") == "x"
    assert normalize_name("ab") == "ab"


@pytest.mark.parametrize("bad", ["", "-a", "a-", ".a", "a_", "a b", "a/b", "a@b", "é", "a\n"])
def test_normalize_name_invalid(bad):
    with pytest.raises(ValueError):
        normalize_name(bad)


def test_absurdly_long_local_segment_is_invalid_not_a_crash():
    with pytest.raises(InvalidVersion):
        V("1.0+" + "9" * 5000)
